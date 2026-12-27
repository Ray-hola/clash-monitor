"""Local Santa rules for official Claude executables only (no global policy change)."""
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import threading
import time

CTL = Path('/Applications/Santa.app/Contents/MacOS/santactl')
TEAM = 'Q6L2SF6YDW'
CLI = 'com.anthropic.claude-code'
DESKTOP = 'com.anthropic.claudefordesktop'
IDENTITIES = (CLI, DESKTOP, DESKTOP + '.helper', 'com.anthropic.claude.ios-sim',
              'chrome-native-host', 'app-cu-helper', 'claude-ssh-askpass', 'permission-fixer',
              'disclaimer', 'chrome_crashpad_handler', 'ShipIt', 'app_shim_loader',
              'spawn-helper', 'github-mcp-server')
TAG = 'Clash Monitor Claude v1'
ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': '/var/root', 'LC_ALL': 'C'}
MAIN = Path('Claude.app/Contents/MacOS/Claude')


def root(uid):
    if type(uid) is not int or not 500 <= uid < 2500:
        raise ValueError('用户编号异常')
    return Path('/private/var') / f'ClashMonitor-{uid}'


def configured(uid):
    return os.path.lexists(root(uid))


def public(uid):
    base = root(uid)
    return base.with_name(base.name + '-verified-cli')


def validate_public(uid):
    path = public(uid)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o755 or path.resolve(strict=True) != path):
        raise ValueError('只读 CLI 目录权限异常')
    return path


def validate_root(uid):
    folder = root(uid)
    info = folder.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 60000 + uid
            or stat.S_IMODE(info.st_mode) != 0o770 or folder.resolve(strict=True) != folder):
        raise ValueError('Santa 专用目录权限异常')
    return folder


def rules(uid):
    # A path rule by itself would allow any caller to launch the staged copy.
    # Its parent is non-traversable by the ordinary user, even for new files.
    expr = f'euid == {uid} && path.startsWith("{root(uid)}/")'
    # tccd runs as the ordinary user and must resolve the signed executable.
    # The second root is immutable to users, and its executables are root:gid 0754.
    cli = f'euid == {uid} && (path.startsWith("{root(uid)}/") || path.startsWith("{public(uid)}/"))'
    return [{'rule_type': 'SIGNINGID', 'identifier': f'{TEAM}:{identity}', 'policy': 'CEL',
             'cel_expr': cli if identity == CLI else expr, 'comment': TAG,
             'custom_msg': '请通过 Clash Monitor 或 claude-guard 启动 Claude。'}
            for identity in IDENTITIES]


def run(*args):
    p = subprocess.run([str(CTL), *args], capture_output=True, text=True, timeout=8, env=ENV)
    if p.returncode:
        raise ValueError('Santa 命令失败 ' + (p.stderr or p.stdout).strip()[:300])
    return p.stdout


def validate_tool():
    if not CTL.is_file() or CTL.resolve(strict=True) != CTL:
        raise ValueError('未找到 Santa 官方组件')
    for p in (CTL, *list(CTL.parents)[:3]):
        info = p.stat()
        if info.st_uid or info.st_mode & 0o022:
            raise ValueError('Santa 安装目录所有权异常')
    req = 'anchor apple generic and certificate leaf[subject.OU] = "ZMCG7MLDV9" and identifier "com.northpolesec.santa.ctl"'
    result = subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '-R=' + req, str(CTL)],
                            capture_output=True, env=ENV, timeout=8)
    if result.returncode:
        raise ValueError('Santa 控制工具签名无效')


class PolicyConflict(ValueError):
    """Responding daemon whose policy Clash Monitor must not change."""


def status():
    try:
        data = json.loads(run('status', '--json'))
        daemon = data['daemon']
    except (KeyError, TypeError, ValueError) as e:
        raise ValueError('Santa 未响应，请检查端点安全扩展和完全磁盘访问权限') from e
    if daemon.get('mode') != 'Monitor':
        raise PolicyConflict('Santa 不是 Monitor 模式，保留原策略')
    if daemon.get('static_rules') or data.get('sync', {}).get('server') or data.get('sync', {}).get('enabled'):
        raise PolicyConflict('Santa 受外部策略管理，保留原策略')
    return data


def exported():
    # Never persist exports containing someone else's rules or print them to logs.
    with tempfile.TemporaryDirectory(dir='/private/var/root') as d:
        path = Path(d) / 'rules.json'
        run('rule', '--export', str(path))
        rows = json.loads(path.read_text())['rules']
        return [{k.lower(): v for k, v in row.items()} for row in rows]


def missing(uid, rows, *, migrate=False):
    wanted = {item['identifier']: item for item in rules(uid)}
    for row in rows:
        if row['rule_type'].upper() != 'SIGNINGID' or row['identifier'] not in wanted:
            continue
        if (migrate and row['identifier'] == TEAM + ':' + CLI
                and row['policy'].upper() == 'CEL' and row.get('comment') == TAG
                and row.get('cel_expr') == f'euid == {uid} && path.startsWith("{root(uid)}/")'):
            continue
        spec = wanted.pop(row['identifier'])
        if (row['policy'].upper() != 'CEL' or row.get('cel_expr') != spec['cel_expr']
                or row.get('comment') != TAG):
            raise ValueError('发现不同的 Santa 规则，未覆盖 ' + row['identifier'])
    return list(wanted.values())


def audit(uid):
    validate_root(uid)
    validate_public(uid)
    validate_tool()
    counts = status()['rule_types']
    if counts['binary_rules'] or counts['cdhash_rules']:
        raise ValueError('发现优先级更高的 Santa 文件策略，需要重新核验')
    if counts['signingid_rules'] < len(IDENTITIES) or missing(uid, exported()):
        raise ValueError('Santa 的 Claude 启动限制不完整')
    return '已核验 %d 条 Claude 签名规则' % len(IDENTITIES)


def install(uid):
    if os.geteuid() != 0 or os.stat('/dev/console').st_uid != uid:
        raise ValueError('只支持当前登录用户')
    validate_tool()
    data = status()
    # santactl exits 1 on an empty policy store. Only skip export when
    # the daemon explicitly reports zero signing-ID rules.
    rows = [] if data['rule_types']['signingid_rules'] == 0 else exported()
    add = missing(uid, rows, migrate=True)
    if data['rule_types']['binary_rules'] or data['rule_types']['cdhash_rules']:
        raise ValueError('Santa 已有优先级更高的文件规则，需要先核对冲突')
    folder = root(uid)
    if not configured(uid):
        folder.mkdir(mode=0o700)
        os.chown(folder, 0, 60000 + uid)
        os.chmod(folder, 0o770)
    validate_root(uid)
    if not os.path.lexists(public(uid)):
        public(uid).mkdir(mode=0o700)
        public(uid).chmod(0o755)
    validate_public(uid)
    if add:
        with tempfile.TemporaryDirectory(dir='/private/var/root') as d:
            path = Path(d) / 'add.json'
            path.write_text(json.dumps(dict(rules=add)))
            # Import is additive. Never use --clean, --clean-all or team-wide rules.
            run('rule', '--import', str(path))
    return audit(uid)


class Auditor:
    """Run the optional XPC checks outside the time-critical PF heartbeat."""
    def __init__(self, uid):
        self.uid = uid
        self.result = (0, False, '等待核验 Santa 规则')
        if configured(uid):
            threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                message = audit(self.uid)
                self.result = (time.monotonic(), True, message)
            except Exception as exc:
                self.result = (time.monotonic(), False, str(exc)[:240])
            time.sleep(15)

    def sample(self):
        if not configured(self.uid):
            return None
        stamp, ok, detail = self.result
        if stamp and time.monotonic() - stamp > 32:
            return dict(ok=False, detail='Santa 规则核验超时')
        return dict(ok=ok, detail=detail)

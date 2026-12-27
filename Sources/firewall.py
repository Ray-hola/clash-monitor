#!/usr/bin/python3
"""Scoped PF policy and fixed application launcher. No persistent root daemon."""
import argparse
import ctypes
import grp
import json
import os
import pathlib
import pwd
import re
import select
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import asyncio

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import vpn_check
import firewall_watch


class VPNPreflightError(RuntimeError):
    def __init__(self, report):
        self.report = report
        super().__init__(report.get('reason', 'VPN 必检未通过'))


def rules(port, gid):
    if not 1 <= port <= 65535 or not 60000 <= gid < 65000:
        raise ValueError('invalid firewall identity')
    return ('pass out quick on lo0 proto tcp from any to 127.0.0.1 port %d group %d keep state\n'
            'block return out quick proto { tcp udp } from any to any group %d\n') % (port, gid, gid)


def pf(*args, data=None):
    p = subprocess.run(['/sbin/pfctl', *args], input=data, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)
    if p.returncode:
        raise RuntimeError('PF 操作失败：' + p.stderr.strip()[-500:])
    return p.stdout + p.stderr


def kernel_groups():
    # macOS Python getgroups() may call getgrouplist(user), rather than getgroups(2).
    libc = ctypes.CDLL(None, use_errno=True)
    count = libc.getgroups(0, None)
    if count < 0:
        raise OSError(ctypes.get_errno(), "getgroups")
    groups = (ctypes.c_uint32 * count)()
    if libc.getgroups(count, groups) < 0:
        raise OSError(ctypes.get_errno(), "getgroups")
    return list(groups)


def drop_identity(account, gid):
    # Clear supplementary groups as well: retaining staff permits setegid escape.
    os.setgroups([gid])
    os.setgid(gid)
    os.setuid(account.pw_uid)
    if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (account.pw_uid, account.pw_uid, gid, gid):
        raise RuntimeError('无法设置受保护进程身份')
    if set(kernel_groups()) - {gid}:
        raise RuntimeError('无法清除附加组身份')
    os.environ.update(HOME=account.pw_dir, USER=account.pw_name, LOGNAME=account.pw_name)


def apply_policy(gid, port, anchor):
    root_rules = pf('-sr')
    if 'anchor "com.apple/*"' not in root_rules:
        raise RuntimeError('缺少标准 com.apple/* 锚点，无法安全安装局部规则')
    if any(line.startswith(('pass ', 'block ')) for line in root_rules.splitlines()):
        raise RuntimeError('已有自定义顶层防火墙规则，无法确认限制有效')
    policy = rules(port, gid)
    pf('-n', '-a', anchor, '-f', '-', data=policy)
    pf('-a', anchor, '-f', '-', data=policy)
    if 'Status: Enabled' not in pf('-s', 'info'):
        pf('-E')


def child_args(action, account, gid, port):
    # setuid alone leaves an administrator-launched child in the root audit
    # session: Chrome/Electron then cannot decrypt or save login tokens. asuser
    # restores the user's bootstrap AND audit session before we drop credentials.
    # It execs in place, preserving the PID and our exec-confirmation pipe.
    return ['/bin/launchctl', 'asuser', str(account.pw_uid),
            '/usr/bin/python3', '-I', str(pathlib.Path(__file__).resolve()), action,
            '--uid', str(account.pw_uid), '--gid', str(gid), '--port', str(port)]


def login_session_state():
    """Read session/keychain availability only; never read or unlock an item."""
    security = ctypes.CDLL('/System/Library/Frameworks/Security.framework/Security')
    security.SessionGetInfo.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
                                       ctypes.POINTER(ctypes.c_uint32)]
    security.SessionGetInfo.restype = ctypes.c_int32
    session, attributes = ctypes.c_uint32(), ctypes.c_uint32()
    status = security.SessionGetInfo(0xffffffff, ctypes.byref(session), ctypes.byref(attributes))
    keychain = ctypes.c_void_p()
    flags = ctypes.c_uint32()
    security.SecKeychainCopyDefault.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    security.SecKeychainCopyDefault.restype = ctypes.c_int32
    key_status = security.SecKeychainCopyDefault(ctypes.byref(keychain))
    if key_status == 0 and keychain.value:
        try:
            security.SecKeychainGetStatus.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
            security.SecKeychainGetStatus.restype = ctypes.c_int32
            key_status = security.SecKeychainGetStatus(keychain, ctypes.byref(flags))
        finally:
            core = ctypes.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')
            core.CFRelease.argtypes = [ctypes.c_void_p]
            core.CFRelease(keychain)
    elif key_status == 0:
        key_status = -25307  # No usable keychain reference.
    return dict(session_status=status, session_id=session.value,
                session_attributes=attributes.value, keychain_status=key_status,
                keychain_flags=flags.value)


def require_login_session():
    state = login_session_state()
    attributes = state['session_attributes']
    if state['session_status'] != 0 or not attributes & 0x10 or attributes & 1:
        raise RuntimeError('未进入用户桌面登录会话，已取消启动以保护现有登录资料')
    if state['keychain_status'] != 0 or state['keychain_flags'] & 7 != 7:
        raise RuntimeError('登录钥匙串当前未解锁或不可读写，已取消启动；请先在 macOS 中解锁钥匙串，勿重置浏览器资料')
    return state


def run_child(action, account, gid, port, payload=None):
    p = subprocess.run(child_args(action, account, gid, port), input=json.dumps(payload or {}),
                       text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40)
    try:
        result = json.loads(p.stdout)
    except ValueError:
        raise RuntimeError('隔离自检没有返回有效结果：' + p.stderr[-300:])
    if p.returncode or not result.get('ok'):
        if result.get('vpn'):
            raise VPNPreflightError(result['vpn'])
        raise RuntimeError(result.get('error', '隔离自检失败'))
    return result


def can_connect(host, port):
    try:
        with socket.create_connection((host, port), 0.5):
            return True
    except OSError:
        return False


def probe_identity(account, gid, port):
    payload = json.load(sys.stdin)
    drop_identity(account, gid)
    checks = {}
    for name, operation in [('setgid', lambda: os.setgid(account.pw_gid)),
                            ('setegid', lambda: os.setegid(account.pw_gid)),
                            ('setgroups', lambda: os.setgroups([account.pw_gid])),
                            ('setuid_root', lambda: os.setuid(0))]:
        try:
            operation()
        except PermissionError:
            checks[name + '_denied'] = True
        else:
            raise RuntimeError('进程能够切换身份绕过规则：' + name)
    checks['gateway_expected'] = can_connect('127.0.0.1', port) == payload['expect_gate']
    if payload.get('echo'):
        with socket.create_connection(('127.0.0.1', port), 1) as s:
            s.sendall(b'gateway-only')
            checks['gateway_roundtrip'] = s.recv(12) == b'gateway-only'
    for label, host, endpoint in payload['blocked']:
        checks[label] = not can_connect(host, endpoint)
    for family, host, endpoint in [(socket.AF_INET, '127.0.0.1', payload['udp4']),
                                   (socket.AF_INET6, '::1', payload['udp6'])]:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            try:
                s.sendto(b'cfc-denied', (host, endpoint))
            except OSError:
                pass
    # A fresh descendant must inherit credentials and remain unable to connect.
    code = ('import os,socket,json,sys,ctypes; '
            's=socket.socket(); s.settimeout(.5); '
            'r=s.connect_ex(("127.0.0.1",int(sys.argv[1]))); '
            'libc=ctypes.CDLL(None); n=libc.getgroups(0,None); g=(ctypes.c_uint32*n)(); libc.getgroups(n,g); '
            'print(json.dumps([os.getgid(),os.getegid(),list(g),r]))')
    p = subprocess.run(['/usr/bin/python3', '-I', '-c', code, str(payload['blocked'][0][2])],
                       text=True, capture_output=True, timeout=3)
    real, effective, groups, result = json.loads(p.stdout)
    checks['descendant_inherits_block'] = real == effective == gid and not set(groups) - {gid} and result != 0
    if not all(checks.values()):
        raise RuntimeError('实际网络隔离未通过：' + json.dumps(checks))
    return dict(ok=True, checks=checks)


def check_filter(account, gid, port, blocked_port, expect_gate=True, echo=False, internet=False):
    if not can_connect('127.0.0.1', blocked_port):
        raise RuntimeError('自检对照端口不可达，不能据此判断防火墙有效')
    sockets = []
    try:
        ipv6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sockets.append(ipv6)
        ipv6.bind(('::1', 0))
        ipv6.listen(8)
        if not can_connect('::1', ipv6.getsockname()[1]):
            raise RuntimeError('IPv6 对照端口不可达')
        receivers = []
        for family, host in [(socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')]:
            receiver = socket.socket(family, socket.SOCK_DGRAM)
            sockets.append(receiver)
            receiver.bind((host, 0))
            receiver.settimeout(0.3)
            with socket.socket(family, socket.SOCK_DGRAM) as sender:
                sender.sendto(b'baseline', (host, receiver.getsockname()[1]))
            if receiver.recv(32) != b'baseline':
                raise RuntimeError('UDP 对照失败')
            receivers.append(receiver)
        blocked = [('other_local_tcp', '127.0.0.1', blocked_port),
                   ('ipv6_tcp', '::1', ipv6.getsockname()[1])]
        from managed_mihomo import PORT
        for core_port in (7893, PORT):
            if port != core_port and can_connect('127.0.0.1', core_port):
                blocked.append((f'proxy_port_{core_port}_bypass', '127.0.0.1', core_port))
        if internet and can_connect('1.1.1.1', 443):
            blocked.append(('external_tcp', '1.1.1.1', 443))
        result = run_child('_probe', account, gid, port, dict(expect_gate=expect_gate,
            echo=echo, blocked=blocked, udp4=receivers[0].getsockname()[1], udp6=receivers[1].getsockname()[1]))
        for label, receiver in zip(['udp4_blocked', 'udp6_blocked'], receivers):
            try:
                receiver.recv(64)
            except socket.timeout:
                result['checks'][label] = True
            else:
                raise RuntimeError('UDP 流量绕过网关：' + label)
        return result['checks']
    finally:
        for s in sockets:
            s.close()


def app_arguments(account, port, target, profile=None):
    home = pathlib.Path(account.pw_dir)
    if target == 'chrome':
        binary = pathlib.Path('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
        dedicated_profile = home / 'Library/Application Support/ClashChrome/Profile'
    elif target == 'chromium':
        from guard import chromium_paths
        binary, dedicated_profile = chromium_paths(home)
    elif target == 'claude':
        from claude_runtime import stage_desktop
        candidates = [pathlib.Path('/Applications/Claude.app/Contents/MacOS/Claude'),
                      home / 'Applications/Claude.app/Contents/MacOS/Claude',
                      home / 'Downloads/Claude.app/Contents/MacOS/Claude']
        installed = None if os.path.lexists(home / 'Library/Application Support/ClashForClaude/DesktopUpdates/current') else next(
            (p for p in candidates if p.is_file()), None)
        binary = stage_desktop(installed)
    else:
        raise ValueError('未知应用')
    if binary is None or not binary.is_file():
        raise ValueError('未找到应用程序')
    proxy = 'http://127.0.0.1:%d' % port
    args = [str(binary), '--proxy-server=' + proxy, '--proxy-bypass-list=<-loopback>',
            '--disable-quic', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp']
    if target in ('chrome', 'chromium'):
        # Claude rejects host-resolver overrides; PF independently blocks its DNS.
        args += ['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1']
        args += ['--user-data-dir=' + str(profile or dedicated_profile),
                 '--no-first-run', '--disable-background-networking', '--disable-sync']
        if profile:
            args += ['--headless=new', '--dump-dom', 'https://claude.ai/robots.txt']
        elif target == 'chrome':
            args += ['--restore-last-session', '--new-window', 'https://claude.ai']
        else:
            from proxy_panel import extension_path
            panel = extension_path(binary)
            if (panel / 'manifest.json').is_file():
                args += ['--load-extension=' + str(panel)]
            args += ['--restore-last-session']
    return binary, args, proxy


def exec_application(account, gid, port, target, status_fd):
    try:
        drop_identity(account, gid)
        require_login_session()
        binary, args, proxy = app_arguments(account, port, target)
        if target == 'chromium':
            from guard import chromium_paths
            from proxy_panel import configure_panel
            configure_panel(binary, chromium_paths(pathlib.Path(account.pw_dir))[1])
        support = pathlib.Path(account.pw_dir) / 'Library/Application Support/ClashForClaude'
        log = os.open(support / 'applications.log', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.dup2(log, 1)
        os.dup2(log, 2)
        os.close(log)
        env = vpn_check.application_environment(os.environ, port)
        os.chdir(account.pw_dir)
        os.set_inheritable(status_fd, False)  # EOF proves exec, rather than fork alone.
        if target == 'claude':
            from desktop_update import version
            os.write(status_fd, ('desktop=' + version(binary.parents[2]) + '\n').encode('ascii'))
        os.execve(binary, args, env)
    except Exception as e:
        os.write(status_fd, str(e).encode()[:1000])
        os._exit(127)


def launch(account, gid, port, target):
    # This fresh check runs AFTER the administrator dialog, before any app exec.
    # Its fixed probe child has the ordinary user's group and can reach the
    # verified 7893 entry while the application gateway remains fail-closed.
    preflight = run_child('_vpn', account, gid, port)
    read_fd, write_fd = os.pipe()
    p = None
    try:
        p = subprocess.Popen(child_args('_exec', account, gid, port) +
            ['--target', target, '--status-fd', str(write_fd)], pass_fds=(write_fd,),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)
        os.close(write_fd)
        write_fd = None
        desktop_version = exec_status(read_fd, target)
        time.sleep(0.7)
        if p.poll() is not None:
            raise RuntimeError('应用执行后立即退出，请检查 applications.log')
        return dict(pid=p.pid, vpn=preflight['vpn'], desktop_version=desktop_version)
    except Exception:
        if p and p.poll() is None:
            p.terminate()
        raise
    finally:
        os.close(read_fd)
        if write_fd is not None:
            os.close(write_fd)


def exec_status(fd, target):
    # A version line alone does not prove exec. Always wait for close-on-exec
    # EOF and reject any subsequent execve error, including a split write.
    deadline = time.monotonic() + (45 if target == 'claude' else 8)
    data = b''
    while len(data) < 1200:
        if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
            raise RuntimeError('应用执行确认超时')
        block = os.read(fd, 1200 - len(data))
        if not block:
            if target == 'claude':
                match = re.fullmatch(rb'desktop=([0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9})\n', data)
                if match:
                    return match[1].decode('ascii')
            elif not data:
                return None
            break
        data += block
    raise RuntimeError(data.decode(errors='replace') or '无法确认桌面版启动结果')


def smoke_chrome(account, gid, port):
    drop_identity(account, gid)
    require_login_session()
    with tempfile.TemporaryDirectory(prefix='cfc-firewall-smoke-') as profile:
        binary, args, proxy = app_arguments(account, port, 'chrome', profile)
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            time.sleep(0.6)
            rows = [line.split() for line in subprocess.check_output(
                ['/bin/ps', '-axo', 'pid=,ppid=,gid=,rgid='], text=True).splitlines() if line.strip()]
            tracked = {p.pid}
            for _ in rows:
                before = len(tracked)
                tracked.update(int(r[0]) for r in rows if int(r[1]) in tracked)
                if len(tracked) == before:
                    break
            identities = [r for r in rows if int(r[0]) in tracked]
            out, err = p.communicate(timeout=25)
            inherited = bool(identities) and all(int(r[2]) == int(r[3]) == gid for r in identities)
            loaded = p.returncode == 0 and b'user-agent' in out.lower()
            if not loaded or not inherited:
                raise RuntimeError('Chrome 实际页面或子进程身份检查失败：' + err.decode(errors='replace')[-400:])
            return dict(ok=True, page_loaded=loaded, identity_inherited=inherited, processes_checked=len(identities))
        finally:
            if p.poll() is None:
                p.terminate()
                p.communicate(timeout=5)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            data = self.request.recv(64)
            if data:
                self.request.sendall(data)
        except OSError:
            pass


def selftest(account, gid, anchor):
    try:
        grp.getgrgid(gid)
    except KeyError:
        pass
    else:
        raise ValueError('隔离测试组号已被占用')
    in_use = subprocess.check_output(['/bin/ps', '-axo', 'gid=,rgid='], text=True, timeout=2)
    if str(gid) in in_use.split():
        raise ValueError('已有进程使用隔离测试组号')
    if 'Status: Enabled' not in pf('-s', 'info'):
        raise ValueError('自检不会改变系统 PF 启停状态')
    anchor += '-' + str(os.getpid())
    servers = [socketserver.ThreadingTCPServer(('127.0.0.1', 0), Echo) for _ in range(2)]
    for server in servers:
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
    port, denied = [s.server_address[1] for s in servers]
    try:
        apply_policy(gid, port, anchor)
        baseline = firewall_watch.signature(anchor)
        live = check_filter(account, gid, port, denied, echo=True, internet=True)
        firewall_watch.verify(anchor, baseline)
        # No child is alive while mutating this isolated test anchor.
        pf('-a', anchor, '-F', 'rules')
        try:
            firewall_watch.verify(anchor, baseline)
        except ValueError as error:
            if '锚点已清空' not in str(error):
                raise
        else:
            raise RuntimeError('未检测到测试规则丢失')
        apply_policy(gid, port, anchor)
        firewall_watch.verify(anchor, baseline)
        servers[0].shutdown()
        servers[0].server_close()
        closed = check_filter(account, gid, port, denied, expect_gate=False, internet=True)
        return dict(ok=True, live=live, gateway_closed=closed, anchor_loss_and_restore=True)
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        pf('-a', anchor, '-F', 'rules')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['prepare', 'launch', 'verify', 'selftest', '_probe', '_exec', '_smoke', '_vpn', '_code'])
    parser.add_argument('--uid', type=int, required=True)
    parser.add_argument('--port', type=int, default=1)
    parser.add_argument('--blocked-port', type=int)
    parser.add_argument('--gid', type=int)
    parser.add_argument('--target', choices=['chrome', 'chromium', 'claude'])
    parser.add_argument('--status-fd', type=int)
    parser.add_argument('--gateway-pid', type=int)
    parser.add_argument('--watch-token')
    parser.add_argument('--enable-santa', action='store_true')
    parser.add_argument('--verify-isolation', action='store_true')
    args = parser.parse_args()
    if os.geteuid() != 0 or not 500 <= args.uid < 2500:
        raise ValueError('需要 macOS 管理员授权及有效的本机用户')
    account = pwd.getpwuid(args.uid)
    isolated = args.action in ('selftest', 'verify')
    gid = (62000 if isolated else 60000) + args.uid
    if args.action.startswith('_'):
        if args.gid not in (60000 + args.uid, 62000 + args.uid):
            raise ValueError('无效的自检身份')
        gid = args.gid
    try:
        grp.getgrgid(gid)
    except KeyError:
        pass
    else:
        raise ValueError('防火墙组号已被占用，拒绝影响其他进程')
    rules(args.port, gid)
    anchor = 'com.apple/clashforclaude-%s%d' % ('selftest-' if isolated else '', args.uid)
    if args.action == '_vpn':
        drop_identity(account, account.pw_gid)
        require_login_session()
        from guard import inspect_tun, inspect_entry
        try:
            device = inspect_tun()
            inspect_entry()
            report = asyncio.run(vpn_check.bounded_check(device, args.port))
            if report.get('ok'):
                if inspect_tun() != device:
                    report = vpn_check.failure('检测后 TUN 设备发生变化，拒绝启动')
                inspect_entry()
        except Exception:
            report = vpn_check.failure('无法确认实际 TUN 或专用代理路径，拒绝启动')
        result = dict(ok=report.get('ok') is True, vpn=report, error=report['reason'])
    elif args.action == '_code':
        drop_identity(account, gid)
        require_login_session()
        # Never accept terminal input, arguments or credentials as an administrator.
        from claude_cli import serve
        serve(args.gateway_pid, args.port)
        return
    elif args.action == '_probe':
        result = probe_identity(account, gid, args.port)
    elif args.action == '_exec':
        exec_application(account, gid, args.port, args.target, args.status_fd)
        return
    elif args.action == '_smoke':
        result = smoke_chrome(account, gid, args.port)
    elif args.action == 'selftest':
        result = selftest(account, gid, anchor)
    else:
        if args.action == 'prepare' and args.target == 'chromium':
            from managed_mihomo import assert_port_available, start_for_gateway
            assert_port_available()
        try:
            apply_policy(gid, args.port, anchor)
            baseline = firewall_watch.signature(anchor)
            checks = check_filter(account, gid, args.port, args.blocked_port)
            firewall_watch.verify(anchor, baseline)
            result = dict(ok=True, gid=gid, checks=checks)
            if args.action == 'prepare' and args.verify_isolation:
                result['isolation'] = selftest(account, 62000 + args.uid,
                                               f'com.apple/clashforclaude-selftest-{args.uid}')
                firewall_watch.verify(anchor, baseline)
                result['isolation']['production_unchanged'] = True
            import santa_policy
            if args.action == 'prepare' and args.enable_santa:
                result['santa'] = santa_policy.install(args.uid)
            elif args.action == 'launch' and args.target == 'claude' and santa_policy.configured(args.uid):
                result['santa'] = santa_policy.audit(args.uid)
                # Bootstrap a cache that has not been bound yet. An existing
                # enrollment is maintained asynchronously, even mid-download.
                if not (santa_policy.root(args.uid) / 'desktop-code').exists():
                    import claude_published
                    claude_published.prepare(args.uid, pathlib.Path(account.pw_dir))
            if args.action == 'prepare' and args.target == 'chromium':
                start_for_gateway(args.uid, args.gateway_pid)
            if args.action == 'prepare' and args.watch_token:
                firewall_watch.start(args.uid, args.gateway_pid, args.watch_token, baseline)
                # The gateway pins this PID and checks its effective group on registration.
                launcher = subprocess.Popen(child_args('_code', account, gid, args.port) +
                    ['--gateway-pid', str(args.gateway_pid)], stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                result['code_pid'] = launcher.pid
            elif args.action == 'launch':
                result.update(launch(account, gid, args.port, args.target))
            elif args.action == 'verify':
                result['chrome_test'] = run_child('_smoke', account, gid, args.port)
        finally:
            if isolated:
                pf('-a', anchor, '-F', 'rules')
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        result = {'ok': False, 'error': str(e)}
        if isinstance(e, VPNPreflightError):
            result['vpn'] = e.report
        print(json.dumps(result, ensure_ascii=False))
        sys.exit(1)

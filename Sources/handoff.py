"""Signature-checked, compatible releases only. The existing gate owns every open stream."""
import asyncio
import ctypes
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

import delivery
import desktop_update as desktop
import resident
from desktop_update import UpdateError
if Path(__file__).resolve().parent.name == 'Sources':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import monitor_retention as retention

MAIN = 'Clash Monitor.app'
RESOURCES = Path(MAIN) / 'Contents/Resources'
HERE = Path(__file__).resolve().parent
APPS = ('Claude Gateway.app', 'Clash Monitor Checks.app', MAIN)


def native_digest(path):
    # The linker can issue a new LC_UUID for identical code and the ad-hoc signature
    # then differs too. Verify it first. Never change the signed executable on disk.
    subprocess.run(['/usr/bin/codesign', '--verify', '--strict', path],
                   check=True, timeout=10, capture_output=True)
    data = bytearray(path.read_bytes())
    magic, cpu, _, _, count, size = struct.unpack_from('<6I', data)
    if magic != 0xfeedfacf or cpu != 0x0100000c or count > 256 or 32 + size > len(data):
        raise UpdateError('原生组件格式不兼容')
    offset = 32
    end = len(data)
    found_uuid = False
    for _ in range(count):
        cmd, length = struct.unpack_from('<II', data, offset)
        if length < 8 or offset + length > 32 + size:
            raise UpdateError('原生组件头部异常')
        if cmd == 0x1b:
            if found_uuid or length != 24:
                raise UpdateError('原生组件标识异常')
            found_uuid = True
            data[offset + 8:offset + 24] = bytes(16)
        elif cmd == 0x1d:
            start, length_sig = struct.unpack_from('<II', data, offset + 8)
            if length != 16 or end != len(data) or start < size + 32 or start + length_sig != len(data):
                raise UpdateError('原生组件签名范围异常')
            end = start
        offset += length
    if offset != size + 32 or end == len(data):
        raise UpdateError('原生组件签名记录不完整')
    return hashlib.sha256(data[:end]).digest()


def fingerprint(resources):
    # Restrict live changes to the console, static assets and the transfer worker.
    # A change in any long-lived policy, helper, trust root or native check is deferred.
    files = [p for p in resources.glob('*.py') if p.name != 'relay.py']
    files.extend([resources / 'release_signers', resources / 'Claude Code.command',
                  resources.parent / 'MacOS/cfc-checks', resources.parent / 'Frameworks/CMStatus.dylib'])
    return {p.name: native_digest(p) if p.name == 'cfc-checks' else hashlib.sha256(p.read_bytes()).digest()
            for p in files}


def unpack(archive, version, stage, check):
    prefix = f'Clash-Monitor-{version}-macOS-arm64'
    with zipfile.ZipFile(io.BytesIO(archive)) as package:
        entries = package.infolist()
        if len(entries) > 1024 or sum(e.file_size for e in entries) > 160 << 20:
            raise UpdateError('更新包大小异常')
        for entry in entries:
            check()
            parts = entry.filename.removesuffix('/').split('/')
            mode = entry.external_attr >> 16
            if (parts[0] != prefix or entry.orig_filename != entry.filename or any(
                    p in ('', '.', '..') or '\\' in p or ':' in p for p in parts)
                    or entry.flag_bits & 1 or mode & 0o7000 or stat.S_ISLNK(mode)):
                raise UpdateError('更新包路径或权限异常')
            if entry.is_dir() or len(parts) == 2 and parts[1] in (
                    'SOURCE.txt', 'INSTALL.md', 'Rust-Notices.html', 'Third-Party-Notices.txt'):
                continue
            if len(parts) < 3 or parts[1] not in APPS or not stat.S_ISREG(mode):
                raise UpdateError('更新包含有意外组件')
            target = stage.joinpath(*parts[1:])
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            with target.open('xb') as dst:
                dst.write(package.read(entry))
            target.chmod(0o755 if mode & 0o111 else 0o644)
    if retention.signed_version(stage) != version:
        raise UpdateError('更新组件版本不一致')
    check()


def swap(first, second):
    libc = ctypes.CDLL(None, use_errno=True)
    exchange = libc.renamex_np
    exchange.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
    if exchange(os.fsencode(first), os.fsencode(second), 2):
        raise OSError(ctypes.get_errno(), '应用原子切换失败')


class Transaction:
    """Keep the displaced bundles intact until the replacement console acknowledges."""
    def __init__(self, home, support, old, new):
        self.apps = home / 'Applications'
        self.root = support / 'backups'
        self.old, self.new = old, new
        self.changed = []
        self.stage = None

    def prepare(self, archive, baseline, check):
        if (desktop.number(self.new) <= desktop.number(self.old)
                or retention.signed_version(self.apps) != self.old
                or fingerprint(self.apps / RESOURCES) != baseline):
            raise UpdateError('安装版本已变化，保持现有网关')
        self.root.mkdir(exist_ok=True, mode=0o700)
        if (self.root.resolve(strict=True) != self.root or self.root.stat().st_uid != os.getuid()
                or self.apps.stat().st_dev != self.root.stat().st_dev):
            raise UpdateError('无法确认安全回滚目录')
        if any(self.root.glob('.handoff-*')):
            raise UpdateError('有待核对的旧切换记录，请先检查备份')
        self.stage = Path(tempfile.mkdtemp(prefix='.handoff-', dir=self.root))
        unpack(archive, self.new, self.stage, check)
        if fingerprint(self.stage / RESOURCES) != baseline:
            raise UpdateError('新版涉及常驻保护组件，请在方便中断时手动升级。现有连接未变')
        worker = self.stage / RESOURCES / 'relay.py'
        spec = importlib.util.spec_from_file_location('clash_monitor_transfer', worker)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if module.API != 1 or not asyncio.iscoroutinefunction(module.transfer):
            raise UpdateError('转发组件不兼容')
        return module.transfer

    def activate(self, check):
        if retention.signed_version(self.apps) != self.old or retention.signed_version(self.stage) != self.new:
            raise UpdateError('安装内容在切换前已改变')
        for name in APPS:
            check()
            swap(self.apps / name, self.stage / name)
            self.changed.append(name)
        if retention.signed_version(self.apps) != self.new:
            raise UpdateError('切换后验证失败')

    def commit(self, check):
        if tuple(self.changed) != APPS or retention.signed_version(self.stage, backup=True) != self.old:
            raise UpdateError('回滚备份未通过检查')
        target = self.root / time.strftime('%Y%m%d-%H%M%S-install')
        if os.path.lexists(target):
            raise UpdateError('请稍后重试更新')
        check()
        self.stage.rename(target)
        self.stage = None
        self.changed.clear()

    def rollback(self):
        while self.changed:
            name = self.changed[-1]
            swap(self.stage / name, self.apps / name)
            self.changed.pop()
        if self.stage:
            shutil.rmtree(self.stage)
            self.stage = None


def launch_console(path):
    subprocess.run(['/usr/bin/open', '-n', '-g', path], check=True, timeout=10)


async def probe(transfer):
    chunks = iter((b'a', b'b', b''))
    seen = []
    async def read(limit):
        return next(chunks)
    async def write(data):
        seen.append(data)
        return bool(data)
    await asyncio.wait_for(transfer(read, write), 1)
    if seen != [b'a', b'b', b'']:
        raise UpdateError('新版双向转发自检失败')


class Center:
    def __init__(self, app, home, support, emit):
        self.app, self.home, self.support, self.emit = app, home, support, emit
        self.core = app.release_checks.version
        self.active = self.core
        self.baseline = None
        if HERE == home / 'Applications' / RESOURCES:
            try:
                self.baseline = fingerprint(HERE)
            except (OSError, ValueError, struct.error, subprocess.SubprocessError):
                desktop.LOG.warning('无法建立原生组件基线，已停用在线切换')
        self.automatic = False
        self.task = None
        self.attempt = None
        self.confirm = None
        self.previous_clients = set()
        self.stopping = False
        self.santa = dict(phase='idle')
        self.santa_check = None
        self.checked = 0

    def permitted(self, require_santa=True):
        a = self.app
        return (not self.stopping and a.quit is not None and not a.quit.is_set() and a.gate.permitted() and a.audit_current()
                and (not require_santa or a.santa_state()['ok']))

    def snapshot(self):
        return dict(service=self.core, transfer=self.active, pid=os.getpid(),
                    santa=self.santa, busy=bool(self.task and not self.task.done()))

    def context(self, require_santa=True):
        gen = self.app.gate.generation
        def check():
            if self.app.gate.generation != gen or not self.permitted(require_santa):
                raise UpdateError('保护状态或路径变化，已停止更新')
        check()
        return self.app.gate.server.sockets[0].getsockname()[1], check

    def tick(self, manual=False):
        ctl = self.app.release_checks
        if not self.permitted(False):
            return
        if (manual or (ctl.interval and time.time() - self.checked >= ctl.interval)) and (
                self.santa_check is None or self.santa_check.done()) and not self.busy():
            self.checked = time.time()
            self.santa_check = asyncio.create_task(self.check_santa())
        if (self.baseline and self.automatic and ctl.interval and self.app.console and resident.clients and not ctl.jobs
                and ctl.monitor['phase'] == 'available' and self.permitted()
                and self.attempt != ctl.monitor.get('latest') and not self.busy()):
            self.start('monitor-apply')

    def busy(self):
        return bool(self.task and not self.task.done())

    async def check_santa(self):
        try:
            port, check = self.context(self.app.santa_required)
            installed = await asyncio.to_thread(delivery.santa_installed)
            latest = await asyncio.to_thread(delivery.santa_latest, port, check)
            check()
            available = not installed or tuple(map(int, installed.split('.'))) < tuple(map(int, latest.split('.')))
            self.santa = dict(phase='available' if available else 'current', original=installed,
                              latest=latest, detail='有可用版本' if available else '已是最新版本')
        except Exception as exc:
            self.santa = dict(phase='failed', detail=desktop.update_error(exc))

    def start(self, action):
        if not self.busy():
            self.task = asyncio.create_task(self.run(action))

    async def run(self, action):
        ctl = self.app.release_checks
        if action == 'santa-install':
            if self.santa_check and not self.santa_check.done():
                await self.santa_check
            try:
                port, check = self.context(self.app.santa_required)
                installed = await asyncio.to_thread(delivery.santa_installed)
                if installed and self.santa.get('latest') and self.santa['latest'] != delivery.SANTA_PIN:
                    raise UpdateError('新发布版本还未固定安装包校验值，请核对官方版本')
                if installed and tuple(map(int, installed.split('.'))) >= tuple(map(int, delivery.SANTA_PIN.split('.'))):
                    raise UpdateError('已有相同或更高版本，无需重复安装')
                def idle():
                    if installed and (self.app.gate.connections or self.app.code_sessions or any(
                            self.app.alive(t) for t in self.app.executables)):
                        raise UpdateError('有受保护会话，请在会话结束后升级 Santa')
                idle()
                if not installed and self.app.santa_required:
                    raise UpdateError('既有保护需要修复，请从官方安装包恢复 Santa')
                self.santa = dict(phase='downloading', original=installed, detail='通过受保护网关下载官方安装包 ' + delivery.SANTA_PIN)
                path = await asyncio.to_thread(delivery.santa_package, port, self.support, check, None)
                check()
                if await asyncio.to_thread(delivery.santa_installed) != installed:
                    raise UpdateError('Santa 安装状态已更改')
                check()
                idle()
                await asyncio.to_thread(subprocess.run, ['/usr/bin/open', path], check=True, timeout=10)
                self.santa = dict(phase='prepared', original=installed, detail='已验证官方签名，请在系统安装器中确认')
            except Exception as exc:
                self.santa = dict(phase='failed', original=self.santa.get('original', ''), detail=desktop.update_error(exc))
            return

        version = ctl.monitor.get('latest')
        if not version or not self.baseline or not self.app.console:
            ctl.monitor = dict(phase='failed', original=self.active, detail='仅支持从标准位置安装并启动的常驻版本')
            return
        self.attempt = version
        change = Transaction(self.home, self.support, self.active, version)
        try:
            port, check = self.context()
            if desktop.number(version) <= desktop.number(self.active):
                raise UpdateError('请重新检查更新')
            ctl.monitor = dict(phase='downloading', original=self.active, latest=version, detail='正在核对发布签名并下载…')
            archive = await asyncio.to_thread(delivery.monitor, port, version, check, None)
            ctl.monitor.update(phase='verifying', detail='核对安装包和常驻组件兼容性')
            worker = await asyncio.to_thread(change.prepare, archive, self.baseline, check)
            await probe(worker)
            check()
            self.previous_clients = set(resident.clients)
            if not self.previous_clients:
                raise UpdateError('请保持控制台开启以完成交接')
            await asyncio.to_thread(change.activate, check)
            check()
            self.confirm = (version, asyncio.Event())
            ctl.monitor.update(detail='等待新控制台连接，网关保持在线')
            await asyncio.to_thread(launch_console, change.apps / MAIN)
            await asyncio.wait_for(self.confirm[1].wait(), 18)
            await asyncio.sleep(1)
            check()
            if len(self.confirm) != 3 or self.confirm[2] not in resident.clients:
                raise UpdateError('新控制台未保持连接')
            await asyncio.to_thread(change.commit, check)
            self.app.gate.worker = worker
            self.active = ctl.version = version
            ctl.monitor = dict(phase='current', original=version, latest=version, detail='已切换，新旧连接共用断网保护')
            self.emit('replace', version=version)
            try:
                await asyncio.to_thread(retention.prune, self.home, change.apps)
            except Exception:
                desktop.LOG.warning('暂时无法确认旧备份，跳过清理')
        except Exception as exc:
            try:
                await asyncio.to_thread(change.rollback)
                detail = desktop.update_error(exc)
                if self.confirm:
                    self.emit('replace', version=self.active)
            except Exception:
                detail = '回滚文件复核异常，请保留控制台和备份，勿重启网关'
            ctl.monitor = dict(phase='failed', original=self.active, latest=version, detail=detail)
            desktop.LOG.warning('Clash Monitor 更新未切换 · %s', detail)
        finally:
            self.confirm = None
            self.previous_clients.clear()

    def acknowledge(self, sender, version):
        if (self.confirm and version == self.confirm[0] and sender not in self.previous_clients
                and sender in resident.clients and self.permitted()):
            self.confirm = (*self.confirm[:2], sender)
            self.confirm[1].set()

    async def stop(self):
        self.stopping = True
        if self.confirm:
            self.confirm[1].set()
        if self.santa_check:
            self.santa_check.cancel()
        if self.task:
            await asyncio.gather(self.task, return_exceptions=True)

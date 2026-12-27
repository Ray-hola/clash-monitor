"""Non-blocking release checks. Only the console may request an install or rollback."""
import asyncio
from pathlib import Path
import plistlib
import time

import desktop_update as desktop


def bundle_version():
    info = Path(__file__).resolve().parents[1] / 'Info.plist'
    try:
        value = plistlib.loads(info.read_bytes())
        if value.get('CFBundleIdentifier') == 'local.clashforclaude.app':
            version = value['CFBundleShortVersionString']
            desktop.number(version)
            return version
    except (OSError, ValueError, KeyError, plistlib.InvalidFileException):
        pass
    return ''


class Checks:
    def __init__(self, updater):
        self.desktop = updater
        self.version = bundle_version()
        self.monitor = dict(phase='idle', original=self.version)
        self.jobs = {}
        self.interval = 0  # Wait for the app's persisted preference.
        self.checked = {}
        self.failures = {}
        self.stopped = False

    def configure(self, hours):
        if hours not in ('0', '6', '24', '168'):
            raise ValueError('不支持的检查频率')
        self.interval = int(hours) * 3600

    def next_time(self, name):
        if not self.interval:
            return None
        if name not in self.checked:
            return 0
        delay = {1: 900, 2: 3600}.get(self.failures.get(name), self.interval)
        return self.checked[name] + delay

    def snapshot(self):
        return {key: dict(checked=self.checked.get(key), due=self.next_time(key))
                for key in ('desktop', 'monitor')}

    def permitted(self, app):
        return (not self.stopped and app.gate.permitted() and app.audit_current()
                and app.santa_state()['ok'])

    def tick(self, app, support, lookup, *, manual=False):
        if self.stopped or not (manual or self.interval):
            return
        now = time.time()
        for key in ('desktop', 'monitor'):
            if key in self.jobs or (not manual and now < self.next_time(key)):
                continue
            try:
                if not self.permitted(app):
                    return
                if key == 'desktop':
                    if ((self.desktop.task and not self.desktop.task.done()) or
                            (app.desktop_confirmation and not app.desktop_confirmation.done())):
                        continue
                    binary = lookup()
                    # Explicitly exclude preparation and rollback on every scheduled path.
                    self.desktop.start(app, support, binary.parents[2] if binary else None, False)
                    job = self.desktop.task
                else:
                    port = app.gate.server.sockets[0].getsockname()[1]
                    self.monitor = dict(phase='checking', original=self.version, detail='正在查询 GitHub 正式版…')
                    job = asyncio.create_task(self.lookup_monitor(app, port, app.gate.generation))
                self.jobs[key] = job
                job.add_done_callback(lambda _, name=key: self.finished(name))
            except Exception as exc:
                # An optional version service must never stop the gateway's status loop.
                desktop.LOG.warning('无法启动更新检查 · %s · %s', key, type(exc).__name__)
                if key == 'desktop':
                    self.desktop.state = dict(phase='failed', detail='无法确认受管桌面版或 Santa 保护')
                else:
                    self.monitor = dict(phase='failed', original=self.version, detail='暂时无法检查发布版本')
                self.finished(key)

    async def lookup_monitor(self, app, port, generation):
        def check():
            if generation != app.gate.generation or not self.permitted(app):
                raise desktop.UpdateError('网关或启动保护变化，已停止检查')
        try:
            if not self.version:
                raise desktop.UpdateError('未能读取 Clash Monitor 安装版本')
            latest = await asyncio.to_thread(desktop.monitor_release, port, check)
            check()
            if not latest:
                phase, detail = 'empty', 'GitHub 仓库暂无正式发布'
            elif desktop.number(latest) > desktop.number(self.version):
                phase, detail = 'available', f'发现新版本 {latest}'
            else:
                phase, detail = 'current', '当前已是最新或更高版本'
            self.monitor = dict(phase=phase, detail=detail, original=self.version, latest=latest or '')
        except Exception as exc:
            self.monitor = dict(phase='failed', original=self.version, detail=desktop.update_error(exc))
        desktop.LOG.info('Clash Monitor 版本检查 · %s', self.monitor['detail'])

    def finished(self, key):
        self.jobs.pop(key, None)
        self.checked[key] = time.time()
        state = self.desktop.state if key == 'desktop' else self.monitor
        if state['phase'] == 'failed' and not (key == 'desktop' and self.desktop.cancelled):
            self.failures[key] = self.failures.get(key, 0) + 1
        else:
            self.failures[key] = 0

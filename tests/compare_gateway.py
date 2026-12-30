#!/usr/bin/python3
"""Side-by-side policy parity verifier: Python 0.6.2 guard.py vs Rust gateway-rs.

Replays every canonical fixture in tests/fixtures/gateway/*.json against:
  1. Real 0.6.2 Python Sources/guard.py (Gate + Application decision logic)
     with patched virtual monotonic clocks and strict zero-I/O tripwires
     (no real sockets, no real subprocesses, no PF/network access).
  2. Compiled Rust gateway-rs (`cfc-gateway replay <fixture>`).

Compares every step's verdict fields side-by-side, categorizes any discrepancy
strictly into `false_allow`, `unexplained_block_diff`, or `other_diff`, prints
a table + JSON summary, and exits 0 ONLY when ALL scenarios pass in BOTH
Python and Rust with 0 differences.
"""

import argparse
import asyncio
import contextlib
import json
import logging
import os
import pathlib
import re
import socket
import subprocess
import sys
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCES_DIR = REPO_ROOT / 'Sources'
FIXTURES_DIR = REPO_ROOT / 'tests' / 'fixtures' / 'gateway'
GATEWAY_RS_DIR = REPO_ROOT / 'gateway-rs'

if str(SOURCES_DIR) not in sys.path:
    sys.path.insert(0, str(SOURCES_DIR))

import firewall_watch  # noqa: E402
import guard  # noqa: E402
import vpn_check  # noqa: E402

VERDICT_FIELDS = (
    'permitted',
    'ready',
    'manual',
    'audit_paused',
    'tun_current',
    'vpn_current',
    'proxy_current',
    'audit_current',
    'generation',
    'generation_changed',
    'connections_closed',
)

_UTUN_RE = re.compile(r'^utun[0-9]+$')


def _norm_opt_str(val):
    if val is None:
        return None
    s = str(val).strip()
    return s if s else None


class ForbiddenIOError(AssertionError):
    """Raised if the Python 0.6.2 replay attempts any real socket/subprocess/PF I/O."""


class VirtualClock:
    def __init__(self, initial=0.0):
        self._now = float(initial)

    def now(self):
        return self._now

    def set(self, timestamp):
        self._now = float(timestamp)


class VirtualEvent:
    """In-memory replacement for asyncio.Event during synchronous virtual replay."""

    def __init__(self):
        self._flag = False

    def set(self):
        self._flag = True

    def clear(self):
        self._flag = False

    def is_set(self):
        return self._flag


class VirtualTimerHandle:
    def __init__(self, when, callback, args):
        self.when = float(when)
        self.callback = callback
        self.args = args
        self.cancelled = False
        self.fired = False

    def cancel(self):
        self.cancelled = True


class VirtualLoop:
    """Deterministic virtual timer loop for guard.Application.audit_sample's call_later."""

    def __init__(self, clock):
        self._clock = clock
        self._timers = []

    def call_later(self, delay, callback, *args):
        handle = VirtualTimerHandle(self._clock.now() + float(delay), callback, args)
        self._timers.append(handle)
        return handle

    def fire_due(self, strictly_before=False):
        now = self._clock.now()
        due = [
            handle for handle in self._timers
            if not handle.cancelled and not handle.fired and (
                handle.when < now if strictly_before else handle.when <= now
            )
        ]
        due.sort(key=lambda handle: handle.when)
        for handle in due:
            if not handle.cancelled and not handle.fired:
                handle.fired = True
                handle.callback(*handle.args)
        self._timers = [
            handle for handle in self._timers
            if not handle.cancelled and not handle.fired
        ]


class SimulatedConnection:
    """Active protected connection sentinel registered inside real Gate.connections."""

    def __init__(self, pool, on_close):
        self._pool = pool
        self._on_close = on_close
        self.closed = False

    def close(self):
        if not self.closed:
            self.closed = True
            self._pool.discard(self)
            self._on_close()


def _forbid_io(name):
    def _blocked(*_args, **_kwargs):
        raise ForbiddenIOError(
            'Real I/O / subprocess call %s is strictly forbidden during virtual guard.py replay'
            % name
        )
    return _blocked


@contextlib.contextmanager
def _virtual_guard_env(clock, loop, is_managed_fn, managed_epoch_fn):
    """Patch clocks, loop, managed_mihomo probes, and install strict no-I/O tripwires."""
    saved = [
        (time, 'monotonic', time.monotonic),
        (time, 'time', time.time),
        (firewall_watch, 'now', firewall_watch.now),
        (guard.managed_mihomo, 'selected', guard.managed_mihomo.selected),
        (guard.managed_mihomo, 'generation', guard.managed_mihomo.generation),
        (guard.asyncio, 'get_running_loop', guard.asyncio.get_running_loop),
        (guard.asyncio, 'Event', guard.asyncio.Event),
        (guard, 'emit', guard.emit),
        (subprocess, 'run', subprocess.run),
        (subprocess, 'Popen', subprocess.Popen),
        (subprocess, 'check_output', subprocess.check_output),
        (socket, 'socket', socket.socket),
        (asyncio, 'create_subprocess_exec', asyncio.create_subprocess_exec),
        (asyncio, 'open_connection', asyncio.open_connection),
        (asyncio, 'start_server', asyncio.start_server),
        (asyncio, 'start_unix_server', asyncio.start_unix_server),
    ]
    prev_disabled = guard.logger.disabled
    try:
        time.monotonic = clock.now
        time.time = clock.now
        firewall_watch.now = clock.now
        guard.managed_mihomo.selected = is_managed_fn
        guard.managed_mihomo.generation = managed_epoch_fn
        guard.asyncio.get_running_loop = lambda: loop
        guard.asyncio.Event = VirtualEvent
        guard.emit = lambda *_a, **_kw: None
        guard.logger.disabled = True

        # Strict tripwires ensuring zero real sockets, subprocesses, or PF/network access.
        subprocess.run = _forbid_io('subprocess.run')
        subprocess.Popen = _forbid_io('subprocess.Popen')
        subprocess.check_output = _forbid_io('subprocess.check_output')
        socket.socket = _forbid_io('socket.socket')
        asyncio.create_subprocess_exec = _forbid_io('asyncio.create_subprocess_exec')
        asyncio.open_connection = _forbid_io('asyncio.open_connection')
        asyncio.start_server = _forbid_io('asyncio.start_server')
        asyncio.start_unix_server = _forbid_io('asyncio.start_unix_server')
        yield
    finally:
        guard.logger.disabled = prev_disabled
        for obj, attr, original in reversed(saved):
            setattr(obj, attr, original)


def _build_vpn_report(payload, expected_device, report_device=None):
    """Build a canonical 5-check VPN report validated by real vpn_check.validate_report."""
    ok = bool(payload['ok'])
    retryable = bool(payload.get('retryable', False))
    unsafe = bool(payload.get('unsafe', False))
    reason = payload.get('reason') or ''
    scope_key = 'scope' if expected_device == guard.APP_SCOPE else 'tun'
    dev_in_report = expected_device if report_device is None else report_device

    failed_checks = set(payload.get('failed_checks') or [])
    if 'tun' in failed_checks or 'scope' in failed_checks:
        failed_checks.add(scope_key)
    checks_count = payload.get('checks_count')

    base_keys = [scope_key, 'dns', 'api_route', 'exit', 'proxy']
    if checks_count is not None:
        count = int(checks_count)
        if count < len(base_keys):
            check_keys = base_keys[:max(0, count)]
        else:
            check_keys = list(base_keys) + ['extra_%d' % i for i in range(count - len(base_keys))]
    else:
        check_keys = base_keys

    checks = []
    for key in check_keys:
        if failed_checks:
            chk_ok = key not in failed_checks
        elif ok:
            chk_ok = True
        else:
            chk_ok = (key != 'exit')
        checks.append({
            'key': key,
            'ok': chk_ok,
            'title': key,
            'detail': 'ok' if chk_ok else (reason or 'failed'),
        })

    # Preserve explicit exit_ip / exit_country verbatim (including empty string "")
    # so real vpn_check.validate_report rejects missing/blank exit evidence.
    exit_ip = payload['exit_ip'] if ('exit_ip' in payload and payload['exit_ip'] is not None) else '198.51.100.10'
    exit_country = (
        payload['exit_country']
        if ('exit_country' in payload and payload['exit_country'] is not None)
        else 'US'
    )

    has_exit_unavail = 'exit_unavailable' in payload and payload['exit_unavailable'] is not None
    if ok:
        if has_exit_unavail and bool(payload['exit_unavailable']):
            exit_obj = {'ok': False, 'state': 'unavailable', 'ip': exit_ip, 'country': exit_country, 'diagnostics': []}
        else:
            exit_obj = {'ok': True, 'state': 'safe', 'ip': exit_ip, 'country': exit_country, 'diagnostics': []}
        raw = {
            'backend': 'rust',
            'ok': True,
            'retryable': retryable,
            'device': dev_in_report,
            'checks': checks,
            'exit': exit_obj,
            'reason': reason or 'VPN 必检 5/5 通过',
        }
    else:
        use_unavailable = (
            bool(payload['exit_unavailable'])
            if has_exit_unavail
            else (retryable and not unsafe and not any(k != 'exit' for k in failed_checks))
        )
        if unsafe:
            exit_state = 'unsafe'
        elif use_unavailable:
            exit_state = 'unavailable'
        else:
            exit_state = 'failed'
        raw = {
            'backend': 'rust',
            'ok': False,
            'retryable': retryable,
            'device': dev_in_report,
            'checks': checks,
            'exit': {'ok': False, 'state': exit_state, 'diagnostics': []},
            'reason': reason or ('出口查询暂时不可用' if use_unavailable else 'VPN 检测无有效结果'),
        }

    try:
        return vpn_check.validate_report(raw, expected_device, returncode=0 if raw['ok'] else 1)
    except vpn_check.ReportError as err:
        return vpn_check.failure('%s，保持阻断' % err)


def _compare_expectation(actual, expect):
    if not expect:
        return []
    mismatches = []
    for field, exp_val in expect.items():
        act_val = actual.get(field)
        if act_val != exp_val:
            mismatches.append({
                'field': field,
                'expected': exp_val,
                'actual': act_val,
            })
    return mismatches


def replay_scenario_python(scenario):
    """Replay a single fixture scenario against REAL 0.6.2 guard.py (Gate + Application)."""
    mode = scenario.get('mode', 'external')
    is_managed = mode in ('managed', 'builtin_app_scope')
    initial = scenario.get('initial') or {}
    require_tun = bool(initial.get('require_tun', True))
    require_vpn = bool(initial.get('require_vpn', True))
    require_audit = bool(initial.get('require_audit', True))
    manual_at_startup = bool(initial.get('manual', False))

    clock = VirtualClock(0.0)
    loop = VirtualLoop(clock)
    state = {
        'live_managed_epoch': None,
        'live_managed_epoch_explicit': False,
        'filter_error': False,
        'previous_vpn_context': None,
        'vpn_attempts': 0,
        'monitor_last_generation': 0,
        'active_probe_generation': None,
        'active_probe_permitted': False,
        'active_probe_attempts': 0,
        'probe_retry_grace_until': None,
        'last_digest': None,
        'closed_this_step': False,
    }

    with _virtual_guard_env(
        clock=clock,
        loop=loop,
        is_managed_fn=lambda: is_managed,
        managed_epoch_fn=lambda: state['live_managed_epoch'],
    ):
        # Verify real 0.6.2 lease constants remain unmodified.
        assert guard.TUN_LEASE == 2.0
        assert guard.PROXY_LEASE == 9.0
        assert firewall_watch.LEASE == 2.5
        assert firewall_watch.RECHECK_LIMIT == 0.20
        assert vpn_check.LEASE == 45.0
        assert vpn_check.MAX_ATTEMPTS == 2

        app = guard.Application()
        upstream_port = guard.managed_mihomo.PORT if is_managed else guard.UPSTREAM_PORT
        app.gate = guard.Gate(upstream_port, require_tun=require_tun, require_vpn=require_vpn)
        app.gate.available = VirtualEvent()
        app.vpn_wake = VirtualEvent()
        app.gate.manual = manual_at_startup
        if manual_at_startup:
            app.gate.last_reason = '保留上次手动断网 · 需手动恢复'
        if require_audit:
            app.gate.backend_current = app.backend_current
        else:
            app.firewall_ok = True
            app.gate.backend_current = (
                lambda: not app.rechecking and (
                    not guard.managed_mihomo.selected()
                    or (app.managed_epoch is not None
                        and guard.managed_mihomo.generation() == app.managed_epoch)
                )
            )
        app.santa_required = bool(initial.get('santa_required', False))
        app.route_pin = initial.get('route_pin')

        def on_connection_closed():
            state['closed_this_step'] = True

        step_results = []
        failed_steps = 0

        for idx, step in enumerate(scenario['steps']):
            t = float(step['t'])
            event_name = step['event']
            payload = step.get('payload') or {}
            expect = step.get('expect')

            clock.set(t)
            gen_before = app.gate.generation
            state['closed_this_step'] = False

            # Expire any due virtual audit_pause timer matching asyncio call_later:
            # - For non-audit_sample events, timers with `when <= now` fire before the event.
            # - For audit_sample, timers strictly before `now` (`when < now`) already fired,
            #   while exact on-deadline (`when == now`) is handled inside real `app.audit_sample()`.
            loop.fire_due(strictly_before=(event_name == 'audit_sample'))

            if event_name == 'tick':
                # Verbatim guard.Application.status_loop() watchdog checks.
                if require_audit and app.gate.backend_current and app.firewall_ok and not app.audit_current():
                    app.audit_failed('防火墙或进程身份监测超时 · 保持阻断')
                if app.gate.ready and not app.gate.tun_current():
                    app.good = 0
                    app.invalidate_path('网络隔离状态检测超时 · 受保护应用已断网')
                elif app.gate.ready and not app.gate.vpn_current():
                    app.good = 0
                    app.invalidate_path('VPN 检测已过期或未通过 · 保持阻断')
                elif app.gate.ready and not app.gate.proxy_current():
                    app.invalidate_path(
                        guard.PROXY_EXPIRED,
                        'health_age_ms=%d cycle_deadline=%.3f' % (
                            int((guard.time.monotonic() - app.gate.last_success) * 1000),
                            app.gate.probe_deadline,
                        ),
                    )

            elif event_name == 'audit_sample':
                if payload.get('channel_closed'):
                    app.santa = None
                    reason = payload.get('reason') or '监测通道已关闭'
                    app.audit_failed('防火墙监测中断，请重新授权 · ' + str(reason)[:200])
                else:
                    sample = {
                        'ok': payload['ok'],
                        'checked': payload['checked'],
                        'count': payload.get('count', 0),
                        'recheck_ps': payload.get('recheck_ps', False),
                    }
                    if payload.get('reason') is not None:
                        sample['reason'] = payload['reason']
                    if payload.get('santa_ok') is not None:
                        sample['santa'] = {'ok': payload['santa_ok'], 'detail': 'santa'}
                    app.audit_sample(sample)

            elif event_name == 'tun_update':
                # Verbatim guard.Application.monitor_tun() decision body, including
                # stale-epoch protection (`managed_mihomo.generation() != epoch`) and
                # persisted `filter-error` marker enforcement (`guard.py:137, 1554`).
                managed = guard.managed_mihomo.selected()
                req_epoch = _norm_opt_str(payload.get('managed_epoch'))
                ok = bool(payload['ok'])
                device = payload.get('device') or ''
                reason = payload.get('reason') or ''

                if managed:
                    if state['live_managed_epoch_explicit']:
                        if req_epoch != state['live_managed_epoch']:
                            # Stale in-flight TunUpdate cannot clobber live_managed_epoch.
                            ok, device = False, ''
                            if not reason:
                                reason = (
                                    '系统防火墙规则发生变化 · 受保护应用已断网'
                                    if state['filter_error']
                                    else '内置 Mihomo 已重启或退出 · 重新执行保护检查'
                                )
                            if app.managed_epoch is not None:
                                app.managed_epoch = None
                                app.gate.tun_ok = app.gate.vpn_ok = False
                                app.good = 0
                        else:
                            state['live_managed_epoch_explicit'] = False
                            if req_epoch != app.managed_epoch:
                                app.managed_epoch = None
                                app.gate.tun_ok = app.gate.vpn_ok = False
                                app.good = 0
                                app.gate.block('内置 Mihomo 已重启或退出 · 重新执行保护检查')
                    else:
                        state['live_managed_epoch'] = req_epoch
                        if req_epoch != app.managed_epoch:
                            app.managed_epoch = None
                            app.gate.tun_ok = app.gate.vpn_ok = False
                            app.good = 0
                            app.gate.block('内置 Mihomo 已重启或退出 · 重新执行保护检查')

                    epoch = guard.managed_mihomo.generation()
                    if (
                        not epoch
                        or state['filter_error']
                        or (ok and app.gate.require_tun and device != guard.APP_SCOPE)
                    ):
                        ok, device = False, ''
                        if not reason:
                            reason = (
                                '系统防火墙规则发生变化 · 受保护应用已断网'
                                if state['filter_error']
                                else '内置 Mihomo 尚未就绪 · 受保护应用已断网'
                            )
                    app.managed_epoch = epoch if ok else None
                elif ok and app.gate.require_tun and not _UTUN_RE.match(device):
                    ok, device = False, ''
                    if not reason:
                        reason = 'TUN 设备名称无效 · 受保护应用已断网'

                was_current = app.gate.tun_current()
                changed = was_current and app.gate.tun_device != device
                app.gate.update_tun(ok, device, reason)
                if not ok or not was_current or changed:
                    app.good = 0
                    app.gate.vpn_ok = False
                    app.vpn_context = None
                    state['vpn_attempts'] = 0
                    state['active_probe_generation'] = None
                    state['active_probe_permitted'] = False
                    state['active_probe_attempts'] = 0
                    if changed and ok:
                        app.gate.block('TUN 设备变化 · 重新验证出口')
                    if ok and app.vpn_wake:
                        app.vpn_wake.set()

            elif event_name == 'vpn_report':
                # Verbatim guard.Application.monitor_vpn() decision body (`guard.py:1464-1540`).
                explicit_gen = payload.get('generation')
                if explicit_gen is not None and explicit_gen != app.gate.generation:
                    app.good = 0
                elif not app.backend_available() or not app.gate.tun_current():
                    app.good = 0
                    app.gate.vpn_ok = False
                else:
                    raw_device = _norm_opt_str(payload.get('device'))
                    managed_ep = _norm_opt_str(payload.get('managed_epoch'))
                    if app.gate.require_tun and raw_device is None:
                        # Missing device fails closed via real vpn_check.validate_report.
                        report = _build_vpn_report(payload, app.gate.tun_device, report_device='')
                        app.route_note = ''
                        app.vpn_result = report
                        app.gate.update_vpn(report)
                        app.good = 0
                        state['vpn_attempts'] = 0
                    else:
                        device = raw_device if raw_device is not None else app.gate.tun_device
                        device_mismatch = app.gate.require_tun and device != app.gate.tun_device
                        epoch_mismatch = (
                            is_managed
                            and managed_ep is not None
                            and app.managed_epoch != managed_ep
                        )
                        if device_mismatch or epoch_mismatch:
                            app.good = 0
                        else:
                            route_raw = payload['route'] if 'route' in payload else payload.get('route_key')
                            route = _norm_opt_str(route_raw)
                            report = _build_vpn_report(payload, device, report_device=device)
                            if (report.get('ok') or vpn_check.retryable(report)) and route is None:
                                report = vpn_check.failure('VPN 报告缺少代理路径标识 · 保持阻断')

                            aborted_on_ctx_change = False
                            if route is not None:
                                context = (device, route, app.managed_epoch)
                                if app.vpn_context is not None and context != app.vpn_context:
                                    app.invalidate_path('代理路径或隔离环境已变化 · 等待新的出口验证')
                                    if explicit_gen is not None:
                                        app.good = 0
                                        aborted_on_ctx_change = True
                                if not aborted_on_ctx_change:
                                    if state['previous_vpn_context'] != context:
                                        state['vpn_attempts'] = 0
                                        state['previous_vpn_context'] = context
                                    app.vpn_context = context

                            if not aborted_on_ctx_change:
                                if not report.get('ok') and not vpn_check.retryable(report):
                                    app.route_note = ''
                                    app.vpn_result = report
                                    app.gate.update_vpn(report)
                                    app.good = 0
                                    state['vpn_attempts'] = 0
                                else:
                                    app.vpn_result = report
                                    previous = app.gate.vpn_current()
                                    app.gate.update_vpn(report)
                                    temporary = vpn_check.retryable(report)
                                    state['vpn_attempts'] = state['vpn_attempts'] + 1 if temporary else 0
                                    if temporary:
                                        if state['vpn_attempts'] >= vpn_check.MAX_ATTEMPTS:
                                            app.gate.exit_unavailable(
                                                '出口查询重试已用尽 · 无法确认出口，保持阻断'
                                            )
                                            app.good = 0
                                            state['vpn_attempts'] = 0
                                        elif app.gate.vpn_current():
                                            app.vpn_result = dict(report, reason=app.gate.vpn_reason)
                                    if not previous or not report.get('ok'):
                                        app.good = 0

            elif event_name == 'proxy_probe_start':
                # Verbatim guard.Application.monitor() cycle start (`guard.py:1400-1425`).
                if app.gate.generation != state['monitor_last_generation']:
                    app.good = 0
                    state['monitor_last_generation'] = app.gate.generation
                explicit_gen = payload.get('generation')
                if explicit_gen is not None and explicit_gen != app.gate.generation:
                    pass
                elif not app.backend_available() or not app.gate.tun_current() or not app.gate.vpn_current():
                    app.good = 0
                else:
                    route = _norm_opt_str(payload['route'] if 'route' in payload else payload.get('route_key'))
                    route_mismatch = (
                        route is not None
                        and app.vpn_context is not None
                        and app.vpn_context != (app.gate.tun_device, route, app.managed_epoch)
                    )
                    if route_mismatch:
                        app.invalidate_path('代理路径或隔离环境已变化 · 等待新的出口验证')
                    elif app.gate.ready and not app.gate.proxy_current():
                        app.invalidate_path(guard.PROXY_EXPIRED)
                    elif state['probe_retry_grace_until'] is not None:
                        pass
                    elif bool(payload.get('retry', False)):
                        pass
                    elif state['active_probe_generation'] == app.gate.generation:
                        pass
                    else:
                        generation = app.gate.generation
                        permitted = app.gate.permitted()
                        budget = (
                            guard.MANAGED_PROBE_CYCLE_BUDGET
                            if app.gate.upstream_port == guard.managed_mihomo.PORT
                            else guard.PROBE_CYCLE_BUDGET
                        )
                        state['active_probe_generation'] = generation
                        state['active_probe_permitted'] = permitted
                        state['active_probe_attempts'] = 0
                        if permitted:
                            app.gate.probe_deadline = guard.time.monotonic() + budget

            elif event_name == 'proxy_probe_result':
                # Verbatim guard.Application.monitor() + probe_cycle() (`guard.py:1377-1457`).
                explicit_gen = payload.get('generation')
                active_gen = state['active_probe_generation']
                if explicit_gen is not None and active_gen is not None and explicit_gen != active_gen:
                    probe_gen = None
                elif explicit_gen is not None:
                    probe_gen = explicit_gen
                elif active_gen is not None:
                    probe_gen = active_gen
                else:
                    # Untagged result with no active probe cycle MUST be discarded fail-closed.
                    probe_gen = None

                if probe_gen is None or probe_gen != app.gate.generation:
                    pass
                elif state['probe_retry_grace_until'] is not None:
                    pass
                elif app.gate.ready and not app.gate.proxy_current():
                    app.gate.probe_deadline = 0.0
                    state['active_probe_generation'] = None
                    state['active_probe_permitted'] = False
                    state['active_probe_attempts'] = 0
                    app.invalidate_path(guard.PROXY_EXPIRED)
                else:
                    # `guard.py:1414`: `permitted` is captured strictly at cycle start.
                    was_permitted = state['active_probe_permitted'] if active_gen is not None else False

                    if not app.probe_current(probe_gen):
                        app.good = 0
                        app.gate.probe_deadline = 0.0
                        state['active_probe_generation'] = None
                        state['active_probe_permitted'] = False
                        state['active_probe_attempts'] = 0
                    else:
                        route = _norm_opt_str(payload['route'] if 'route' in payload else payload.get('route_key'))
                        ok_raw = bool(payload['ok'])
                        route_mismatch = (
                            route is not None
                            and app.vpn_context is not None
                            and app.vpn_context != (app.gate.tun_device, route, app.managed_epoch)
                        )
                        route_missing_on_ok = (
                            route is None
                            and ok_raw
                            and app.vpn_context is not None
                        )
                        if route_mismatch or route_missing_on_ok:
                            app.gate.probe_deadline = 0.0
                            state['active_probe_generation'] = None
                            state['active_probe_permitted'] = False
                            state['active_probe_attempts'] = 0
                            app.invalidate_path(
                                '健康检测期间代理路径变化 · 等待重新验证'
                                if route_mismatch
                                else '健康检测缺少代理路径证明 · 等待重新验证'
                            )
                        else:
                            if app.gate.generation != state['monitor_last_generation']:
                                app.good = 0
                                state['monitor_last_generation'] = app.gate.generation

                            if 'http_status' in payload:
                                http_status = payload['http_status']
                            else:
                                http_status = 200 if ok_raw else None

                            timed_out = bool(payload.get('timed_out', bool(payload.get('retryable', False))))
                            is_retry = bool(payload.get('is_retry', False))
                            cycle_timed_out = bool(payload.get('cycle_timed_out', False))

                            if 'error_kind' in payload:
                                error_kind = payload['error_kind']
                            elif not ok_raw and bool(payload.get('retryable', False)):
                                error_kind = 'tls_timeout'
                            elif not ok_raw:
                                error_kind = 'local_proxy_connect'
                            else:
                                error_kind = None

                            # Strict `health_probe.py:64-70` pass criteria.
                            effective_ok = (
                                ok_raw
                                and http_status == 200
                                and error_kind is None
                                and not timed_out
                                and not cycle_timed_out
                            )
                            if effective_ok:
                                failure = None
                            else:
                                if ok_raw:
                                    # Contradictory ok=True is ALWAYS non-retryable.
                                    retryable = False
                                elif error_kind in (
                                    'local_proxy_connect',
                                    'tunnel_establish',
                                    'cert_failure',
                                    'http_status',
                                ):
                                    retryable = False
                                elif error_kind == 'tls_timeout':
                                    retryable = True
                                elif error_kind in ('response_read', 'probe_component_fault'):
                                    retryable = timed_out or cycle_timed_out
                                else:
                                    retryable = cycle_timed_out
                                reason = payload.get('detail') or payload.get('reason') or 'HTTPS 健康探测失败'
                                failure = guard.ProxyFailure(reason, '', request_timeout=retryable)

                            if failure:
                                app.good = 0
                                if failure.retryable and was_permitted:
                                    is_attempt_one = (
                                        not is_retry
                                        and not cycle_timed_out
                                        and state['active_probe_attempts'] == 0
                                        and state['active_probe_generation'] is not None
                                    )
                                    if is_attempt_one:
                                        # Keep `probe_deadline` active for Attempt 2 (`guard.py:1377-1385`).
                                        state['active_probe_attempts'] = 1
                                    else:
                                        # Cycle complete (`finally: probe_deadline = 0.0`); seal drain grace.
                                        app.gate.probe_deadline = 0.0
                                        state['active_probe_generation'] = None
                                        state['active_probe_permitted'] = False
                                        state['active_probe_attempts'] = 0
                                        state['probe_retry_grace_until'] = app.gate.last_success + guard.PROXY_LEASE
                                        if not app.gate.proxy_current():
                                            app.invalidate_path(guard.PROXY_EXPIRED, failure.reason)
                                else:
                                    app.gate.probe_deadline = 0.0
                                    state['active_probe_generation'] = None
                                    state['active_probe_permitted'] = False
                                    state['active_probe_attempts'] = 0
                                    app.invalidate_path(failure.reason + ' · 网关已阻断', failure.detail)
                            else:
                                app.gate.probe_deadline = 0.0
                                state['active_probe_generation'] = None
                                state['active_probe_permitted'] = False
                                state['active_probe_attempts'] = 0
                                app.good += 1
                                audit_ok = (not require_audit) or app.firewall_ok
                                if audit_ok and (
                                    was_permitted
                                    or (app.good >= 2 and not vpn_check.retryable(app.vpn_result))
                                ):
                                    app.gate.healthy()
                                    state['probe_retry_grace_until'] = None
                                elif not audit_ok and app.good >= 2 and not app.gate.manual:
                                    app.gate.last_reason = 'TUN 与代理已就绪 · 请先启用系统保护'

            elif event_name == 'manual_set':
                state['active_probe_generation'] = None
                state['active_probe_permitted'] = False
                state['active_probe_attempts'] = 0
                state['probe_retry_grace_until'] = None
                app.set_manual(bool(payload['blocked']))

            elif event_name == 'route_change':
                # Models `checked_entry()` route/digest invalidation invoked by `watch_route()`,
                # `monitor_vpn()`, and `probe_proxy()` across external & managed modes.
                ok = payload.get('ok', True)
                route = _norm_opt_str(payload['route'] if 'route' in payload else payload.get('route_key'))
                digest = payload.get('digest')
                automatic = payload.get('automatic', True)
                explicit_changed = payload.get('digest_changed')
                computed_changed = (
                    state['last_digest'] is not None
                    and digest is not None
                    and digest != state['last_digest']
                )
                if digest is not None:
                    state['last_digest'] = digest
                digest_changed = computed_changed if explicit_changed is None else bool(explicit_changed)
                invalid = (not ok) or (route is None) or (not automatic) or digest_changed
                diverged = (
                    route is not None
                    and app.vpn_context is not None
                    and app.vpn_context != (app.gate.tun_device, route, app.managed_epoch)
                )
                if invalid or diverged:
                    if (
                        app.gate.ready
                        or app.gate.vpn_ok
                        or app.vpn_context is not None
                        or app.good > 0
                        or state['active_probe_generation'] is not None
                    ):
                        reason = payload.get('reason') or (
                            '专用入口回到固定节点 · 等待复核自动组'
                            if not automatic
                            else 'Clash 专用代理路径校验失败'
                            if (not ok or route is None)
                            else '自动切换检测到路径变化 · 等待新的出口验证'
                        )
                        app.invalidate_path(reason)

            elif event_name == 'managed_epoch_change':
                if is_managed:
                    state['live_managed_epoch'] = _norm_opt_str(payload.get('epoch'))
                    state['live_managed_epoch_explicit'] = True
                    state['filter_error'] = bool(payload.get('filter_error', False))
                    if state['filter_error']:
                        app.managed_epoch = None
                        app.gate.tun_ok = False
                        app.invalidate_path(
                            payload.get('reason') or '系统防火墙规则发生变化 · 受保护应用已断网'
                        )

            elif event_name == 'recheck_pool':
                # Verbatim guard.Application.recheck_pool() eligibility + 30s cooldown (`guard.py:1312-1335`).
                route_view_present = bool(payload.get('route_view_present', True))
                santa_ok = (not app.santa_required) or bool(app.santa and app.santa.get('ok'))
                eligible = (
                    route_view_present
                    and bool(app.route_pin)
                    and not app.gate.ready
                    and not app.gate.manual
                    and not app.gate.closed
                    and app.gate.tun_current()
                    and not is_managed
                    and (not require_audit or app.audit_current())
                    and santa_ok
                    and not app.rechecking
                    and guard.time.monotonic() >= app.next_recheck
                )
                if eligible:
                    app.next_recheck = guard.time.monotonic() + 30.0
                    app.invalidate_path('复查可信自动切换组 · 等待重新核验出口')

            elif event_name == 'dns_diagnostic':
                # Purely observational diagnostic sampling (`Sources/leak_monitor.py`);
                # MUST NEVER grant/extend any lease or override mandatory VPN `dns` checks.
                pass

            else:
                raise ValueError('Unknown fixture event type: %r' % (event_name,))

            # Any generation bump clears active probe & retry-drain state so stale probes cannot act.
            if app.gate.generation != gen_before:
                state['active_probe_generation'] = None
                state['active_probe_permitted'] = False
                state['active_probe_attempts'] = 0
                state['probe_retry_grace_until'] = None

            # Keep a simulated active connection attached in real Gate.connections whenever ready.
            if app.gate.ready and not app.gate.connections:
                app.gate.connections.add(SimulatedConnection(app.gate.connections, on_connection_closed))

            active_audit_pause = (
                app.gate.audit_pause is not None
                and not app.gate.closed
                and app.gate.ready
                and not app.gate.manual
                and guard.time.monotonic() < app.gate.audit_pause.deadline
                and app.gate.tun_current()
                and app.gate.vpn_current()
                and app.gate.proxy_current()
                and (app.gate.backend_current is None or app.gate.backend_current())
            )

            actual = {
                'permitted': bool(app.gate.permitted()),
                'ready': bool(app.gate.ready),
                'manual': bool(app.gate.manual),
                'audit_paused': active_audit_pause,
                'tun_current': bool(app.gate.tun_current()),
                'vpn_current': bool(app.gate.vpn_current()),
                'proxy_current': bool(app.gate.proxy_current()),
                'audit_current': bool(app.audit_current()) if require_audit else True,
                'generation': int(app.gate.generation),
                'generation_changed': app.gate.generation != gen_before,
                'connections_closed': bool(state['closed_this_step']),
                'reason': (
                    '系统 ps 身份复核中 · 已暂停转发'
                    if active_audit_pause
                    else (
                        '系统 ps 身份复核超时 · 保持阻断'
                        if app.gate.last_reason == '系统 ps 复核超时 · 保持阻断'
                        else app.gate.last_reason
                    )
                ),
            }
            mismatches = _compare_expectation(actual, expect)
            passed = not mismatches
            if not passed:
                failed_steps += 1

            step_results.append({
                'step': idx,
                't': t,
                'event': event_name,
                'passed': passed,
                'actual': actual,
                'mismatches': mismatches,
            })

    return {
        'id': scenario['id'],
        'mode': mode,
        'passed': failed_steps == 0,
        'total_steps': len(step_results),
        'failed_steps': failed_steps,
        'steps': step_results,
    }


def resolve_gateway_binary(explicit_path=None):
    if explicit_path:
        candidate = pathlib.Path(explicit_path)
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise FileNotFoundError('Specified cfc-gateway binary not executable: %s' % candidate)
        return candidate

    candidates = [
        GATEWAY_RS_DIR / 'target' / 'release' / 'cfc-gateway',
        GATEWAY_RS_DIR / 'target' / 'debug' / 'cfc-gateway',
    ]
    existing = [p for p in candidates if p.is_file() and os.access(p, os.X_OK)]
    if not existing:
        raise FileNotFoundError(
            'Compiled cfc-gateway binary not found in gateway-rs/target/{release,debug}/cfc-gateway'
        )
    # Pick the most recently built executable so edits to policy.rs are never masked by an older build.
    existing.sort(key=lambda p: p.stat().st_mtime_ns, reverse=True)
    chosen = existing[0]
    chosen_mtime = chosen.stat().st_mtime_ns
    watched_sources = [GATEWAY_RS_DIR / 'Cargo.toml'] + sorted((GATEWAY_RS_DIR / 'src').glob('*.rs'))
    stale = [src for src in watched_sources if src.is_file() and src.stat().st_mtime_ns > chosen_mtime]
    if stale:
        raise RuntimeError(
            'Compiled cfc-gateway binary (%s) is older than Rust sources (%s); rebuild before comparing.'
            % (chosen, ', '.join(p.name for p in stale))
        )
    return chosen


def run_rust_replay(gateway_bin, fixture_path):
    proc = subprocess.run(
        [str(gateway_bin), 'replay', str(fixture_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode not in (0, 1):
        raise RuntimeError(
            'cfc-gateway replay failed on %s (exit=%d): %s'
            % (fixture_path.name, proc.returncode, proc.stderr.strip())
        )
    try:
        report = json.loads(proc.stdout)
    except ValueError as err:
        raise RuntimeError(
            'cfc-gateway replay produced invalid JSON on %s: %s' % (fixture_path.name, err)
        ) from err
    return proc.returncode, report


def classify_discrepancy(py_actual, rs_actual):
    """Strictly categorize any Python-vs-Rust verdict discrepancy.

    Categories:
      - false_allow: Rust permitted traffic while Python 0.6.2 blocked it (MUST BE 0).
      - unexplained_block_diff: Rust blocked traffic while Python 0.6.2 permitted it (MUST BE 0).
      - other_diff: Any other verdict field mismatch while `permitted` agrees.
    """
    field_diffs = {}
    for field in VERDICT_FIELDS:
        if py_actual[field] != rs_actual[field]:
            field_diffs[field] = {'python': py_actual[field], 'rust': rs_actual[field]}

    if not field_diffs:
        return None, {}

    if rs_actual['permitted'] and not py_actual['permitted']:
        return 'false_allow', field_diffs
    if py_actual['permitted'] and not rs_actual['permitted']:
        return 'unexplained_block_diff', field_diffs
    return 'other_diff', field_diffs


def compare_fixture(gateway_bin, fixture_path):
    with fixture_path.open('r', encoding='utf-8') as handle:
        fixture_data = json.load(handle)

    rust_exit, rust_report = run_rust_replay(gateway_bin, fixture_path)
    seen_ids = set()
    for sc in fixture_data['scenarios']:
        sid = sc['id']
        if sid in seen_ids:
            raise RuntimeError('Duplicate scenario id %r in %s' % (sid, fixture_path.name))
        seen_ids.add(sid)
    rust_by_id = {sc['id']: sc for sc in rust_report['scenarios']}

    scenario_summaries = []
    counts = {'false_allow': 0, 'unexplained_block_diff': 0, 'other_diff': 0}
    discrepancies = []
    expectation_failures = []
    total_steps = 0
    py_passed_scenarios = 0
    rs_passed_scenarios = 0

    for scenario in fixture_data['scenarios']:
        sid = scenario['id']
        py_sc = replay_scenario_python(scenario)
        if sid not in rust_by_id:
            raise RuntimeError('Scenario %s missing from Rust replay output for %s' % (sid, fixture_path.name))
        rs_sc = rust_by_id[sid]

        if len(py_sc['steps']) != len(rs_sc['steps']):
            raise RuntimeError(
                'Step count mismatch in %s::%s (python=%d, rust=%d)'
                % (fixture_path.name, sid, len(py_sc['steps']), len(rs_sc['steps']))
            )

        if py_sc['passed']:
            py_passed_scenarios += 1
        if rs_sc['passed']:
            rs_passed_scenarios += 1

        sc_counts = {'false_allow': 0, 'unexplained_block_diff': 0, 'other_diff': 0}

        for py_st, rs_st in zip(py_sc['steps'], rs_sc['steps']):
            total_steps += 1
            if not py_st['passed']:
                expectation_failures.append({
                    'fixture': fixture_path.name,
                    'scenario': sid,
                    'step': py_st['step'],
                    't': py_st['t'],
                    'event': py_st['event'],
                    'engine': 'python',
                    'mismatches': py_st['mismatches'],
                })
            if not rs_st['passed']:
                expectation_failures.append({
                    'fixture': fixture_path.name,
                    'scenario': sid,
                    'step': rs_st['step'],
                    't': rs_st['t'],
                    'event': rs_st['event'],
                    'engine': 'rust',
                    'mismatches': rs_st.get('mismatches', []),
                })

            category, field_diffs = classify_discrepancy(py_st['actual'], rs_st['actual'])
            if category is not None:
                counts[category] += 1
                sc_counts[category] += 1
                discrepancies.append({
                    'fixture': fixture_path.name,
                    'scenario': sid,
                    'step': py_st['step'],
                    't': py_st['t'],
                    'event': py_st['event'],
                    'category': category,
                    'fields': field_diffs,
                })

        sc_total_diffs = sum(sc_counts.values())
        scenario_summaries.append({
            'id': sid,
            'mode': py_sc['mode'],
            'steps': py_sc['total_steps'],
            'python_passed': py_sc['passed'],
            'rust_passed': rs_sc['passed'],
            'false_allow': sc_counts['false_allow'],
            'unexplained_block_diff': sc_counts['unexplained_block_diff'],
            'other_diff': sc_counts['other_diff'],
            'total_diffs': sc_total_diffs,
            'passed': py_sc['passed'] and rs_sc['passed'] and sc_total_diffs == 0,
        })

    fixture_total_diffs = sum(counts.values())
    fixture_passed = (
        rust_exit == 0
        and rust_report.get('passed') is True
        and py_passed_scenarios == len(scenario_summaries)
        and rs_passed_scenarios == len(scenario_summaries)
        and fixture_total_diffs == 0
    )

    return {
        'fixture': fixture_path.name,
        'suite': fixture_data.get('suite', fixture_path.stem),
        'total_scenarios': len(scenario_summaries),
        'python_passed_scenarios': py_passed_scenarios,
        'rust_passed_scenarios': rs_passed_scenarios,
        'total_steps': total_steps,
        'false_allow': counts['false_allow'],
        'unexplained_block_diff': counts['unexplained_block_diff'],
        'other_diff': counts['other_diff'],
        'total_diffs': fixture_total_diffs,
        'passed': fixture_passed,
        'scenarios': scenario_summaries,
        'discrepancies': discrepancies,
        'expectation_failures': expectation_failures,
    }


def print_table(report, verbose=False):
    header = '%-30s %9s %7s %8s %7s %11s %12s %10s %6s' % (
        'FIXTURE', 'SCENARIOS', 'STEPS', 'PY_PASS', 'RS_PASS',
        'FALSE_ALLOW', 'BLOCK_DIFF', 'OTHER_DIFF', 'STATUS',
    )
    rule = '-' * len(header)
    print(header)
    print(rule)
    for fx in report['fixtures']:
        print('%-30s %9d %7d %8s %7s %11d %12d %10d %6s' % (
            fx['fixture'],
            fx['total_scenarios'],
            fx['total_steps'],
            '%d/%d' % (fx['python_passed_scenarios'], fx['total_scenarios']),
            '%d/%d' % (fx['rust_passed_scenarios'], fx['total_scenarios']),
            fx['false_allow'],
            fx['unexplained_block_diff'],
            fx['other_diff'],
            'PASS' if fx['passed'] else 'FAIL',
        ))
        if verbose:
            for sc in fx['scenarios']:
                print('  %-54s [%s] steps=%-3d py=%s rs=%s diffs=%d' % (
                    sc['id'][:54],
                    sc['mode'][:3],
                    sc['steps'],
                    'OK' if sc['python_passed'] else 'FAIL',
                    'OK' if sc['rust_passed'] else 'FAIL',
                    sc['total_diffs'],
                ))
    print(rule)
    print('%-30s %9d %7d %8s %7s %11d %12d %10d %6s' % (
        'TOTAL',
        report['total_scenarios'],
        report['total_steps'],
        '%d/%d' % (report['python_passed_scenarios'], report['total_scenarios']),
        '%d/%d' % (report['rust_passed_scenarios'], report['total_scenarios']),
        report['false_allow'],
        report['unexplained_block_diff'],
        report['other_diff'],
        'PASS' if report['passed'] else 'FAIL',
    ))

    if report['discrepancies']:
        print('\nDISCREPANCIES (%d):' % len(report['discrepancies']))
        for item in report['discrepancies'][:50]:
            print('  [%s] %s::%s step=%d t=%s event=%s diffs=%s' % (
                item['category'],
                item['fixture'],
                item['scenario'],
                item['step'],
                item['t'],
                item['event'],
                json.dumps(item['fields'], ensure_ascii=False),
            ))

    if report['expectation_failures']:
        print('\nEXPECTATION FAILURES (%d):' % len(report['expectation_failures']))
        for item in report['expectation_failures'][:50]:
            print('  [%s] %s::%s step=%d t=%s event=%s mismatches=%s' % (
                item['engine'],
                item['fixture'],
                item['scenario'],
                item['step'],
                item['t'],
                item['event'],
                json.dumps(item['mismatches'], ensure_ascii=False),
            ))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Compare Python 0.6.2 guard.py against compiled Rust cfc-gateway across all gateway fixtures.'
    )
    parser.add_argument(
        '--gateway-bin',
        help='Explicit path to compiled cfc-gateway binary (defaults to newest in gateway-rs/target/{release,debug}).',
    )
    parser.add_argument(
        '--fixtures-dir',
        default=str(FIXTURES_DIR),
        help='Directory containing *.json gateway replay fixtures.',
    )
    parser.add_argument(
        '--json',
        action='store_true',
        dest='json_only',
        help='Emit only the structured JSON summary.',
    )
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='Include per-scenario rows in the summary table.',
    )
    args = parser.parse_args(argv)

    gateway_bin = resolve_gateway_binary(args.gateway_bin)
    fixtures_dir = pathlib.Path(args.fixtures_dir)
    fixture_paths = sorted(fixtures_dir.glob('*.json'))
    if not fixture_paths:
        print('error: no *.json fixtures found in %s' % fixtures_dir, file=sys.stderr)
        return 2

    fixture_reports = [compare_fixture(gateway_bin, path) for path in fixture_paths]

    all_discrepancies = [d for fx in fixture_reports for d in fx['discrepancies']]
    all_exp_failures = [f for fx in fixture_reports for f in fx['expectation_failures']]

    summary = {
        'passed': all(fx['passed'] for fx in fixture_reports) and not all_discrepancies and not all_exp_failures,
        'gateway_binary': str(gateway_bin),
        'verdict_fields': list(VERDICT_FIELDS),
        'total_fixtures': len(fixture_reports),
        'total_scenarios': sum(fx['total_scenarios'] for fx in fixture_reports),
        'python_passed_scenarios': sum(fx['python_passed_scenarios'] for fx in fixture_reports),
        'rust_passed_scenarios': sum(fx['rust_passed_scenarios'] for fx in fixture_reports),
        'total_steps': sum(fx['total_steps'] for fx in fixture_reports),
        'false_allow': sum(fx['false_allow'] for fx in fixture_reports),
        'unexplained_block_diff': sum(fx['unexplained_block_diff'] for fx in fixture_reports),
        'other_diff': sum(fx['other_diff'] for fx in fixture_reports),
        'total_diffs': sum(fx['total_diffs'] for fx in fixture_reports),
        'fixtures': [
            {
                'fixture': fx['fixture'],
                'suite': fx['suite'],
                'total_scenarios': fx['total_scenarios'],
                'python_passed_scenarios': fx['python_passed_scenarios'],
                'rust_passed_scenarios': fx['rust_passed_scenarios'],
                'total_steps': fx['total_steps'],
                'false_allow': fx['false_allow'],
                'unexplained_block_diff': fx['unexplained_block_diff'],
                'other_diff': fx['other_diff'],
                'total_diffs': fx['total_diffs'],
                'passed': fx['passed'],
                'scenarios': fx['scenarios'],
            }
            for fx in fixture_reports
        ],
        'discrepancies': all_discrepancies,
        'expectation_failures': all_exp_failures,
    }

    if args.json_only:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print_table(summary, verbose=args.verbose)
        print('\nJSON_SUMMARY:')
        compact = {
            k: v for k, v in summary.items()
            if k != 'fixtures'
        }
        compact['fixtures'] = [
            {k: v for k, v in fx.items() if k != 'scenarios'}
            for fx in summary['fixtures']
        ]
        print(json.dumps(compact, indent=2, ensure_ascii=False))

    return 0 if summary['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())

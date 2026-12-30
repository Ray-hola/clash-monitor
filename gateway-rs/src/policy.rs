//! Pure, deterministic, virtual-clock admission policy state machine (`PolicyEngine`).
//!
//! Consolidates the security invariants of Claude Monitor 0.6.2 (`Sources/guard.py`
//! `Gate` + `Application`, `Sources/vpn_check.py`, `Sources/firewall_watch.py`,
//! `Sources/health_probe.py`, and `Sources/managed_mihomo.py`) into a synchronous,
//! zero-I/O, zero-wall-clock state machine operating on exact integer nanoseconds
//! ([`MonotonicNs`]).
//!
//! All lease boundary checks use strict `<` comparisons on integer nanoseconds so
//! IEEE-754 floating-point rounding drift (e.g. `1000.3 - 1000.1 < 0.20` in f64)
//! can never silently extend a lease past its exact expiry.

use crate::types::{
    secs_to_ns, DecisionSnapshot, Event, Mode, MonotonicNs, PolicyConfig, ProbeErrorKind,
    ReplayFixture, ReplayStepOutput, StreamAction, TimedEvent, APP_SCOPE, NS_PER_SEC,
};

const REASON_STARTUP_BLOCKED: &str = "启动时默认阻断";
const REASON_STARTUP_MANUAL: &str = "保留上次手动断网 · 需手动恢复";
const REASON_MANUAL_BLOCKED: &str = "手动断网 · 受保护应用已阻断";
const REASON_MANUAL_RESUMING: &str = "正在重新检测，连续两次成功后恢复";
const REASON_AUDIT_PAUSED: &str = "系统 ps 身份复核中 · 已暂停转发";
const REASON_PROXY_EXPIRED: &str = "代理健康检测已过期 · 网关已阻断";
const REASON_GATEWAY_CLOSED: &str = "网关已关闭";

/// Bounded transient `/bin/ps` recheck pause state (`guard.py::AuditPause`).
///
/// Entering an audit pause stops bidirectional forwarding (`permitted == false`)
/// WITHOUT closing active connections, incrementing `generation`, or extending
/// `audit_stamp` or any other lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AuditPauseState {
    /// Exact deadline `checked + RECHECK_LIMIT`. Must resume strictly before (`now < deadline`).
    deadline: MonotonicNs,
    /// Monotonic sample timestamp that triggered the pause. Clean recovery sample
    /// must satisfy `sample.checked > pause.checked`.
    checked: MonotonicNs,
}

/// Verified VPN exit context bound to `(tun_device, route_key, managed_epoch)`.
///
/// Any change to device, route, config digest, or managed epoch invalidates this
/// context and requires fresh exit + 2 consecutive HTTPS checks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnContext {
    device: String,
    route_key: String,
    managed_epoch: Option<String>,
}

/// Pure, deterministic, virtual-clock admission policy state machine.
///
/// Holds ZERO sockets, timers, files, or wall-clock references; every state
/// transition is driven strictly by `(now, Event)` inputs via [`Self::step`] or
/// [`Self::step_ns`].
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    config: PolicyConfig,

    // Core Gate state (`guard.py::Gate`)
    ready: bool,
    manual: bool,
    closed: bool,
    last_success: Option<MonotonicNs>,
    probe_deadline: Option<MonotonicNs>,
    probe_deadline_started: Option<MonotonicNs>,
    generation: u64,
    last_reason: String,

    // TUN / Managed App-Scope state (`guard.py::Gate` + `Application.monitor_tun`)
    tun_ok: bool,
    tun_checked: Option<MonotonicNs>,
    tun_device: String,
    tun_reason: String,
    managed_epoch: Option<String>,
    live_managed_epoch: Option<String>,
    live_managed_epoch_explicit: bool,
    filter_error: bool,

    // VPN / Exit verification state (`guard.py::Gate` + `Application.monitor_vpn`)
    vpn_ok: bool,
    vpn_checked: Option<MonotonicNs>,
    vpn_reason: String,
    vpn_result_retryable: bool,
    vpn_context: Option<VpnContext>,
    previous_vpn_context: Option<VpnContext>,
    vpn_attempts: u32,

    // Continuous PF + process-tree audit state (`guard.py::Application` + `firewall_watch.py`)
    firewall_ok: bool,
    audit_stamp: Option<MonotonicNs>,
    audit_count: i64,
    audit_pause: Option<AuditPauseState>,
    santa_ok: Option<bool>,

    // HTTPS health probe & failover state (`guard.py::Application.monitor`)
    good: u32,
    active_probe_generation: Option<u64>,
    active_probe_permitted: bool,
    active_probe_attempts: u8,
    probe_retry_grace_until: Option<MonotonicNs>,
    rechecking: bool,
    next_recheck: Option<MonotonicNs>,
    last_dns_diagnostic: Option<String>,

    // Per-step transition bookkeeping (reset on every `step` / `step_ns` / `close`)
    step_generation_before: u64,
    step_connections_closed: bool,
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new(PolicyConfig::default())
    }
}

impl PolicyEngine {
    /// Construct a new default-blocked [`PolicyEngine`] with `ready = false` and `generation = 0`.
    pub fn new(config: PolicyConfig) -> Self {
        let manual = config.manual_at_startup;
        let last_reason = if manual {
            REASON_STARTUP_MANUAL.to_string()
        } else {
            REASON_STARTUP_BLOCKED.to_string()
        };
        Self {
            config,
            ready: false,
            manual,
            closed: false,
            last_success: None,
            probe_deadline: None,
            probe_deadline_started: None,
            generation: 0,
            last_reason,
            tun_ok: false,
            tun_checked: None,
            tun_device: String::new(),
            tun_reason: "等待确认 Clash TUN 状态".to_string(),
            managed_epoch: None,
            live_managed_epoch: None,
            live_managed_epoch_explicit: false,
            filter_error: false,
            vpn_ok: false,
            vpn_checked: None,
            vpn_reason: "等待 VPN 必检".to_string(),
            vpn_result_retryable: false,
            vpn_context: None,
            previous_vpn_context: None,
            vpn_attempts: 0,
            firewall_ok: false,
            audit_stamp: None,
            audit_count: 0,
            audit_pause: None,
            santa_ok: None,
            good: 0,
            active_probe_generation: None,
            active_probe_permitted: false,
            active_probe_attempts: 0,
            probe_retry_grace_until: None,
            rechecking: false,
            next_recheck: None,
            last_dns_diagnostic: None,
            step_generation_before: 0,
            step_connections_closed: false,
        }
    }

    /// Construct a new default-blocked [`PolicyEngine`] for the given [`Mode`] with exact 0.6.2 defaults.
    pub fn with_mode(mode: Mode) -> Self {
        Self::new(PolicyConfig::for_mode(mode))
    }

    // -----------------------------------------------------------------------
    // Primary Pure Stepping Entry Points
    // -----------------------------------------------------------------------

    /// Advance the policy state machine at virtual clock timestamp `t_secs` (seconds).
    ///
    /// Malformed timestamps (`NaN`, infinite, negative, or overflowing) immediately
    /// fail closed, bump `generation`, and close active connections.
    pub fn step(&mut self, t_secs: f64, event: Event) -> DecisionSnapshot {
        match secs_to_ns(t_secs) {
            Some(now) => self.step_ns(now, event),
            None => {
                self.begin_step();
                if !self.closed {
                    self.invalidate_path("无效单调时钟时间戳 · 保持阻断");
                }
                DecisionSnapshot {
                    permitted: false,
                    ready: false,
                    manual: self.manual,
                    audit_paused: false,
                    tun_current: false,
                    vpn_current: false,
                    proxy_current: false,
                    audit_current: false,
                    generation: self.generation,
                    generation_changed: self.generation != self.step_generation_before,
                    connections_closed: self.step_connections_closed,
                    reason: self.last_reason.clone(),
                }
            }
        }
    }

    /// Advance the policy state machine at exact integer nanosecond timestamp `now`.
    pub fn step_ns(&mut self, now: MonotonicNs, event: Event) -> DecisionSnapshot {
        self.begin_step();

        if self.closed {
            return self.build_snapshot(now, false, false);
        }

        // Expire an overdue bounded `audit_pause` timer before dispatching the event
        // (mirroring asyncio's `call_later(deadline - now, self.audit_failed, ...)`):
        // - Non-`AuditSample` events fire timers with `now >= pause.deadline`.
        // - `AuditSample` events fire strictly past-due timers (`now > pause.deadline`)
        //   before running `handle_audit_sample` (matching real asyncio semantics where a
        //   timer scheduled at `deadline` has already fired before a later sample arrives),
        //   while exact on-deadline (`now == pause.deadline`) is handled inside
        //   `handle_audit_sample` so an on-deadline clean sample fails closed without
        //   re-enabling `firewall_ok`.
        if let Some(pause) = self.audit_pause {
            let timer_expired = if matches!(event, Event::AuditSample { .. }) {
                now > pause.deadline
            } else {
                now >= pause.deadline
            };
            if timer_expired {
                self.audit_stamp = Some(
                    self.audit_stamp
                        .map_or(pause.checked, |prev| prev.max(pause.checked)),
                );
                self.audit_failed("系统 ps 身份复核超时 · 保持阻断");
            }
        }

        match event {
            Event::Tick => self.handle_tick(now),
            Event::AuditSample {
                ok,
                checked,
                count,
                recheck_ps,
                reason,
                channel_closed,
                santa_ok,
            } => self.handle_audit_sample(
                now,
                ok,
                checked,
                count,
                recheck_ps,
                reason,
                channel_closed,
                santa_ok,
            ),
            Event::TunUpdate {
                ok,
                device,
                reason,
                managed_epoch,
            } => self.handle_tun_update(now, ok, device, reason, managed_epoch),
            Event::VpnReport {
                ok,
                retryable,
                exit_unavailable,
                transport_failure,
                device,
                route_key,
                managed_epoch,
                generation,
                exit_ip,
                exit_country,
                reason,
            } => self.handle_vpn_report(
                now,
                ok,
                retryable,
                exit_unavailable,
                transport_failure,
                device,
                route_key,
                managed_epoch,
                generation,
                exit_ip,
                exit_country,
                reason,
            ),
            Event::ProxyProbeStart {
                generation,
                route_key,
                retry,
            } => self.handle_proxy_probe_start(now, generation, route_key, retry),
            Event::ProxyProbeResult {
                ok,
                generation,
                route_key,
                error_kind,
                timed_out,
                http_status,
                elapsed_ms: _,
                is_retry,
                cycle_timed_out,
                detail,
            } => self.handle_proxy_probe_result(
                now,
                ok,
                generation,
                route_key,
                error_kind,
                timed_out,
                http_status,
                is_retry,
                cycle_timed_out,
                detail,
            ),
            Event::ManualSet { blocked } => self.handle_manual_set(blocked),
            Event::RouteChange {
                route_key,
                digest_changed,
                automatic,
                reason,
            } => self.handle_route_change(route_key, digest_changed, automatic, reason),
            Event::ManagedEpochChange {
                epoch,
                filter_error,
                reason,
            } => self.handle_managed_epoch_change(epoch, filter_error, reason),
            Event::RecheckPool { route_view_present } => {
                self.handle_recheck_pool(now, route_view_present);
            }
            Event::DnsDiagnostic {
                sources_ok,
                sources_total,
                warning,
                detail,
            } => {
                // Purely observational: diagnostic samples NEVER grant/extend leases
                // or override mandatory VPN/DNS checks.
                let summary = match detail {
                    Some(d) if !d.is_empty() => d,
                    _ => format!(
                        "dns_diag ok={sources_ok}/{sources_total} warning={warning}"
                    ),
                };
                self.last_dns_diagnostic = Some(summary);
            }
        }

        let generation_changed = self.generation != self.step_generation_before;
        let connections_closed = self.step_connections_closed;
        self.build_snapshot(now, generation_changed, connections_closed)
    }

    /// Trigger failover `recheck_pool` directly from native callers if eligible at `now`.
    /// Returns `true` iff recheck was eligible and initiated (recording the 30s cooldown
    /// and invalidating the current path).
    pub fn trigger_recheck_pool_ns(&mut self, now: MonotonicNs, route_view_present: bool) -> bool {
        if route_view_present && self.can_recheck_pool_ns(now) {
            self.next_recheck = Some(now.saturating_add(self.config.recheck_pool_cooldown_ns()));
            self.invalidate_path("复查可信自动切换组 · 等待重新核验出口");
            true
        } else {
            false
        }
    }

    /// Strict production VPN report entrypoint that mandates explicit `generation`
    /// (and explicit `managed_epoch` in Managed mode) so stale in-flight VPN probes
    /// can never slip through unfenced.
    #[allow(clippy::too_many_arguments)]
    pub fn step_vpn_report_strict(
        &mut self,
        now: MonotonicNs,
        ok: bool,
        retryable: bool,
        exit_unavailable: bool,
        transport_failure: bool,
        device: String,
        route_key: String,
        managed_epoch: Option<String>,
        generation: u64,
        exit_ip: Option<String>,
        exit_country: Option<String>,
        reason: String,
    ) -> DecisionSnapshot {
        if self.config.mode.is_managed()
            && normalize_opt_non_empty(managed_epoch.clone()).is_none()
        {
            self.begin_step();
            self.good = 0;
            return self.build_snapshot(now, false, false);
        }
        self.step_ns(
            now,
            Event::VpnReport {
                ok,
                retryable,
                exit_unavailable,
                transport_failure,
                device: Some(device),
                route_key: Some(route_key),
                managed_epoch,
                generation: Some(generation),
                exit_ip,
                exit_country,
                reason,
            },
        )
    }

    /// Convenience wrapper stepping a [`TimedEvent`] into a [`ReplayStepOutput`].
    pub fn step_timed(&mut self, timed: TimedEvent) -> ReplayStepOutput {
        let snapshot = self.step(timed.t, timed.event);
        ReplayStepOutput {
            seq: timed.seq,
            t: timed.t,
            snapshot,
        }
    }

    /// Replay a complete [`ReplayFixture`] from a fresh [`PolicyEngine`] instance.
    pub fn replay_fixture(fixture: &ReplayFixture) -> Vec<ReplayStepOutput> {
        let mut engine = Self::new(fixture.config.clone());
        fixture
            .events
            .iter()
            .cloned()
            .map(|timed| engine.step_timed(timed))
            .collect()
    }

    /// Permanently close the gateway policy (`guard.py::Gate.close`), blocking and closing all connections.
    pub fn close(&mut self, now: MonotonicNs) -> DecisionSnapshot {
        self.begin_step();
        self.closed = true;
        self.firewall_ok = false;
        self.audit_count = 0;
        self.block(REASON_GATEWAY_CLOSED);
        let generation_changed = self.generation != self.step_generation_before;
        let connections_closed = self.step_connections_closed;
        self.build_snapshot(now, generation_changed, connections_closed)
    }

    // -----------------------------------------------------------------------
    // Read-Only Inspection & Strict Lease Predicates
    // -----------------------------------------------------------------------

    /// Compute a read-only [`DecisionSnapshot`] at virtual clock timestamp `t_secs` (seconds).
    pub fn snapshot(&self, t_secs: f64) -> DecisionSnapshot {
        match secs_to_ns(t_secs) {
            Some(now) => self.snapshot_ns(now),
            None => DecisionSnapshot {
                permitted: false,
                ready: false,
                manual: self.manual,
                audit_paused: false,
                tun_current: false,
                vpn_current: false,
                proxy_current: false,
                audit_current: false,
                generation: self.generation,
                generation_changed: false,
                connections_closed: false,
                reason: "无效单调时钟时间戳 · 保持阻断".to_string(),
            },
        }
    }

    /// Compute a read-only [`DecisionSnapshot`] at exact integer nanosecond timestamp `now`.
    pub fn snapshot_ns(&self, now: MonotonicNs) -> DecisionSnapshot {
        self.build_snapshot(now, false, false)
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn ready(&self) -> bool {
        self.ready
    }

    pub fn manual(&self) -> bool {
        self.manual
    }

    pub fn closed(&self) -> bool {
        self.closed
    }

    pub fn good(&self) -> u32 {
        self.good
    }

    pub fn audit_paused(&self) -> bool {
        self.audit_pause.is_some()
    }

    pub fn audit_pause_deadline_ns(&self) -> Option<MonotonicNs> {
        self.audit_pause.map(|p| p.deadline)
    }

    pub fn audit_count(&self) -> i64 {
        self.audit_count
    }

    pub fn tun_device(&self) -> &str {
        &self.tun_device
    }

    pub fn tun_reason(&self) -> &str {
        &self.tun_reason
    }

    pub fn vpn_reason(&self) -> &str {
        &self.vpn_reason
    }

    pub fn vpn_attempts(&self) -> u32 {
        self.vpn_attempts
    }

    pub fn managed_epoch(&self) -> Option<&str> {
        self.managed_epoch.as_deref()
    }

    pub fn live_managed_epoch(&self) -> Option<&str> {
        self.live_managed_epoch.as_deref()
    }

    pub fn last_reason(&self) -> &str {
        &self.last_reason
    }

    pub fn last_success_ns(&self) -> Option<MonotonicNs> {
        self.last_success
    }

    pub fn probe_deadline_ns(&self) -> Option<MonotonicNs> {
        self.probe_deadline
    }

    /// Predicate #1: `!require_tun || (tun_ok && now >= tun_checked && now - tun_checked < TUN_LEASE)`.
    pub fn tun_current_ns(&self, now: MonotonicNs) -> bool {
        if !self.config.require_tun {
            return true;
        }
        let lease = self.config.tun_lease_ns();
        match self.tun_checked {
            Some(checked) if self.tun_ok && now >= checked => now - checked < lease,
            _ => false,
        }
    }

    /// Predicate #2: `!require_vpn || (vpn_ok && now >= vpn_checked && now - vpn_checked < VPN_LEASE)`.
    pub fn vpn_current_ns(&self, now: MonotonicNs) -> bool {
        if !self.config.require_vpn {
            return true;
        }
        let lease = self.config.vpn_lease_ns();
        match self.vpn_checked {
            Some(checked) if self.vpn_ok && now >= checked => now - checked < lease,
            _ => false,
        }
    }

    /// Predicate #3: `now < max(last_success + PROXY_LEASE, probe_deadline)` (strict `<`).
    pub fn proxy_current_ns(&self, now: MonotonicNs) -> bool {
        let lease = self.config.proxy_lease_ns();
        let success_valid = self
            .last_success
            .map_or(false, |ts| now >= ts && now < ts.saturating_add(lease));
        let probe_valid = self.probe_deadline.map_or(false, |dl| {
            self.probe_deadline_started.map_or(true, |st| now >= st) && now < dl
        });
        success_valid || probe_valid
    }

    /// Predicate #5: `!require_audit || (firewall_ok && now >= audit_stamp && now - audit_stamp < AUDIT_LEASE)`.
    pub fn audit_current_ns(&self, now: MonotonicNs) -> bool {
        if !self.config.require_audit {
            return true;
        }
        let lease = self.config.audit_lease_ns();
        match self.audit_stamp {
            Some(stamp) if self.firewall_ok && now >= stamp => now - stamp < lease,
            _ => false,
        }
    }

    /// Predicate #6: In managed mode, `managed_epoch` must be established, match `live_managed_epoch`,
    /// and have no `filter_error`.
    pub fn managed_epoch_current(&self) -> bool {
        if !self.config.mode.is_managed() {
            return true;
        }
        !self.filter_error
            && self.managed_epoch.is_some()
            && self.live_managed_epoch == self.managed_epoch
    }

    /// Predicate #7: `!rechecking && audit_current(now) && managed_epoch_current()`.
    pub fn backend_current_ns(&self, now: MonotonicNs) -> bool {
        !self.rechecking && self.audit_current_ns(now) && self.managed_epoch_current()
    }

    /// Predicate #8: `!rechecking && backend_current(now)`.
    pub fn backend_available_ns(&self, now: MonotonicNs) -> bool {
        !self.rechecking && self.backend_current_ns(now)
    }

    /// Predicate #9: Master admission predicate (`guard.py::Gate.permitted`).
    pub fn permitted_ns(&self, now: MonotonicNs) -> bool {
        self.ready
            && !self.manual
            && !self.closed
            && self.audit_pause.is_none()
            && self.proxy_current_ns(now)
            && self.tun_current_ns(now)
            && self.vpn_current_ns(now)
            && self.backend_current_ns(now)
    }

    /// Predicate #10: In-flight probe freshness check (`guard.py::Application.probe_current`).
    ///
    /// Deliberately does NOT check `proxy_current` or `audit_pause` (matching 0.6.2).
    pub fn probe_current_ns(&self, now: MonotonicNs, generation: u64) -> bool {
        generation == self.generation
            && self.tun_current_ns(now)
            && self.vpn_current_ns(now)
            && self.backend_available_ns(now)
    }

    /// Derive the effective [`StreamAction`] for existing protected connections at `now`.
    pub fn stream_action_ns(&self, now: MonotonicNs) -> StreamAction {
        self.snapshot_ns(now).stream_action()
    }

    /// Predicate #16: Whether failover `recheck_pool` is eligible at `now`.
    pub fn can_recheck_pool_ns(&self, now: MonotonicNs) -> bool {
        let cooldown_ok = self.next_recheck.map_or(true, |next| now >= next);
        cooldown_ok && self.recheck_context_valid_ns(now)
    }

    /// Revalidate the gate immediately before a selector write. The caller
    /// already consumed its cooldown when it entered the recheck.
    pub(crate) fn recheck_context_valid_ns(&self, now: MonotonicNs) -> bool {
        let santa_ok = !self.config.santa_required || self.santa_ok == Some(true);
        !self.ready
            && !self.manual
            && !self.closed
            && !self.rechecking
            && self.config.mode == Mode::External
            && self.config.effective_upstream_port() == crate::types::EXTERNAL_UPSTREAM_PORT
            && self.config.route_pin.is_some()
            && self.tun_current_ns(now)
            && self.audit_current_ns(now)
            && santa_ok
            && self.audit_pause.is_none()
    }

    /// Earliest upcoming deadline (in nanoseconds) among active watchdogs or pause timers.
    ///
    /// Useful for single-watchdog event loops to sleep directly until the next lease expiry.
    pub fn next_deadline_ns(&self) -> Option<MonotonicNs> {
        if self.closed {
            return None;
        }
        let mut earliest: Option<MonotonicNs> = None;
        let mut consider = |candidate: Option<MonotonicNs>| {
            if let Some(dl) = candidate {
                earliest = Some(match earliest {
                    Some(cur) => cur.min(dl),
                    None => dl,
                });
            }
        };

        if let Some(pause) = self.audit_pause {
            consider(Some(pause.deadline));
        }
        if self.config.require_audit && self.firewall_ok {
            consider(
                self.audit_stamp
                    .map(|ts| ts.saturating_add(self.config.audit_lease_ns())),
            );
        }
        if self.ready {
            if self.config.require_tun {
                consider(
                    self.tun_checked
                        .map(|ts| ts.saturating_add(self.config.tun_lease_ns())),
                );
            }
            if self.config.require_vpn {
                consider(
                    self.vpn_checked
                        .map(|ts| ts.saturating_add(self.config.vpn_lease_ns())),
                );
            }
            let proxy_dl = match (
                self.last_success
                    .map(|ts| ts.saturating_add(self.config.proxy_lease_ns())),
                self.probe_deadline,
            ) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            consider(proxy_dl);
        }

        earliest
    }

    // -----------------------------------------------------------------------
    // Internal Gate Transition Primitives (0.6.2 Parity)
    // -----------------------------------------------------------------------

    fn begin_step(&mut self) {
        self.step_generation_before = self.generation;
        self.step_connections_closed = false;
    }

    fn build_snapshot(
        &self,
        now: MonotonicNs,
        generation_changed: bool,
        connections_closed: bool,
    ) -> DecisionSnapshot {
        // Read-only pause validity: a pause is ONLY active while `now < pause.deadline`
        // and every underlying lease/epoch remains valid. Past deadline or upon lease/epoch
        // expiry, `audit_paused` becomes `false` so `stream_action_ns(now)` returns
        // `StreamAction::Close` immediately instead of stale `StreamAction::Pause`.
        let active_audit_pause = self.audit_pause.map_or(false, |pause| {
            !self.closed
                && self.ready
                && !self.manual
                && now < pause.deadline
                && self.tun_current_ns(now)
                && self.vpn_current_ns(now)
                && self.proxy_current_ns(now)
                && self.backend_current_ns(now)
        });
        let reason = if active_audit_pause {
            REASON_AUDIT_PAUSED.to_string()
        } else {
            self.last_reason.clone()
        };
        DecisionSnapshot {
            permitted: self.permitted_ns(now),
            ready: self.ready,
            manual: self.manual,
            audit_paused: active_audit_pause,
            tun_current: self.tun_current_ns(now),
            vpn_current: self.vpn_current_ns(now),
            proxy_current: self.proxy_current_ns(now),
            audit_current: self.audit_current_ns(now),
            generation: self.generation,
            generation_changed,
            connections_closed,
            reason,
        }
    }

    fn end_audit_pause(&mut self) {
        self.audit_pause = None;
    }

    fn clear_active_probe(&mut self) {
        self.probe_deadline = None;
        self.probe_deadline_started = None;
        self.active_probe_generation = None;
        self.active_probe_permitted = false;
        self.active_probe_attempts = 0;
    }

    /// Hard fail-closed block (`guard.py::Gate.block`).
    ///
    /// Clears `ready`, clears `probe_deadline`, increments `generation`, cancels any
    /// active `audit_pause`, and marks active connections closed when `ready` was `true`.
    fn block(&mut self, reason: impl Into<String>) {
        if self.ready {
            self.step_connections_closed = true;
        }
        self.ready = false;
        self.clear_active_probe();
        self.probe_retry_grace_until = None;
        self.generation = self.generation.saturating_add(1);
        self.end_audit_pause();
        self.last_reason = reason.into();
    }

    /// Full path revocation (`guard.py::Application.invalidate_path`).
    fn invalidate_path(&mut self, reason: impl Into<String>) {
        self.vpn_ok = false;
        self.vpn_context = None;
        self.vpn_attempts = 0;
        self.good = 0;
        self.block(reason);
    }

    /// Audit failure handler (`guard.py::Application.audit_failed`).
    ///
    /// Preserves 0.6.2's idempotency guard (`firewall_ok || ready || last_reason != reason`)
    /// so identical repeated audit errors while already blocked do not churn `generation`.
    fn audit_failed(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        if self.firewall_ok || self.ready || self.last_reason != reason {
            self.firewall_ok = false;
            self.audit_count = 0;
            self.invalidate_path(reason);
        }
    }

    /// Temporary exit-unavailable revocation (`guard.py::Gate.exit_unavailable`).
    ///
    /// Only invokes `block()` when transitioning from a live/valid state (`ready || vpn_ok || probe_deadline.is_some()`),
    /// preventing generation churn when repeated temporary exit unknowns occur while already offline.
    fn exit_unavailable(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        let transitioned = self.ready || self.vpn_ok || self.probe_deadline.is_some();
        self.vpn_ok = false;
        self.vpn_reason = reason.clone();
        if transitioned {
            self.block(reason);
        } else if !self.manual && self.last_reason != reason {
            self.last_reason = reason;
        }
    }

    /// Record a fresh HTTPS probe success (`guard.py::Gate.healthy`).
    ///
    /// Always updates `last_success = Some(now)`, and sets `ready = true` only when
    /// `!manual && tun_current(now) && vpn_current(now)`.
    fn healthy(&mut self, now: MonotonicNs) {
        self.last_success = Some(now);
        self.probe_retry_grace_until = None;
        if !self.manual && self.tun_current_ns(now) && self.vpn_current_ns(now) {
            self.ready = true;
            self.last_reason = if self.tun_device == APP_SCOPE {
                "应用防火墙、代理与出口检查均通过 · 应用可联网".to_string()
            } else if self.config.require_vpn {
                "TUN、代理与 VPN 必检均通过 · 应用可联网".to_string()
            } else if self.config.require_tun {
                "TUN 与代理均正常 · 应用可联网".to_string()
            } else {
                "代理正常 · 应用可联网".to_string()
            };
            if self.vpn_reason.starts_with("出口查询暂时不可用") {
                self.last_reason = format!("{} · 正在重试", self.vpn_reason);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Event Handlers
    // -----------------------------------------------------------------------

    fn handle_tick(&mut self, now: MonotonicNs) {
        // Watchdog evaluation order mirrors `guard.py::Application.status_loop`:
        // 1. Audit lease expiry (always checked when `firewall_ok` is set)
        // 2. If `ready`, check `tun_current` -> `vpn_current` -> `proxy_current`
        if self.config.require_audit && self.firewall_ok && !self.audit_current_ns(now) {
            self.audit_failed("防火墙或进程身份监测超时 · 保持阻断");
        }
        if self.ready && !self.tun_current_ns(now) {
            self.good = 0;
            self.invalidate_path("网络隔离状态检测超时 · 受保护应用已断网");
        } else if self.ready && !self.vpn_current_ns(now) {
            self.good = 0;
            self.invalidate_path("VPN 检测已过期或未通过 · 保持阻断");
        } else if self.ready && !self.proxy_current_ns(now) {
            self.invalidate_path(REASON_PROXY_EXPIRED);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_audit_sample(
        &mut self,
        now: MonotonicNs,
        ok: bool,
        checked: f64,
        count: i64,
        recheck_ps: bool,
        reason: Option<String>,
        channel_closed: bool,
        santa_ok: Option<bool>,
    ) {
        if channel_closed {
            self.santa_ok = None;
            let msg = match reason {
                Some(r) if !r.is_empty() => format!("防火墙监测中断，请重新授权 · {}", r),
                _ => "防火墙监测中断，请重新授权 · 监测通道已关闭".to_string(),
            };
            self.audit_failed(msg);
            return;
        }

        if self.config.require_audit && self.firewall_ok && !self.audit_current_ns(now) {
            self.audit_failed("防火墙或进程身份监测超时 · 保持阻断");
        }

        // `firewall_watch.valid(sample, now)`: finite positive timestamp with `0 <= now - checked < AUDIT_LEASE`.
        let checked_ns = secs_to_ns(checked);
        let audit_lease_ns = self.config.audit_lease_ns();
        let valid_sample = match checked_ns {
            Some(c) if c > 0 && now >= c => now - c < audit_lease_ns,
            _ => false,
        };
        if !valid_sample {
            self.audit_failed("防火墙或进程身份监测已过期 · 保持阻断");
            return;
        }
        let checked_ns = checked_ns.unwrap();
        let is_monotonic = self.audit_stamp.map_or(true, |prev| checked_ns > prev);
        let recheck_limit_ns = self.config.recheck_limit_ns();

        if ok && recheck_ps {
            // Contradictory sample (`ok: true` + `recheck_ps: true`) must fail closed.
            self.audit_stamp = Some(
                self.audit_stamp
                    .map_or(checked_ns, |prev| prev.max(checked_ns)),
            );
            self.audit_failed("进程身份快照标记冲突 · 保持阻断");
            return;
        }

        if !ok
            && recheck_ps
            && self.permitted_ns(now)
            && is_monotonic
            && (now - checked_ns) < recheck_limit_ns
        {
            // Enter bounded 200ms `audit_pause`: stops forwarding without closing connections,
            // without incrementing generation, and without extending `audit_stamp` or any lease.
            if santa_ok == Some(false) {
                self.santa_ok = Some(false);
            }
            self.audit_pause = Some(AuditPauseState {
                deadline: checked_ns.saturating_add(recheck_limit_ns),
                checked: checked_ns,
            });
        } else if !ok {
            if is_monotonic && santa_ok == Some(false) {
                self.santa_ok = Some(false);
            }
            let mut msg = reason
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| "防火墙或进程身份异常".to_string());
            if recheck_ps {
                if !is_monotonic {
                    msg.push_str(" · 复核样本时间未递增");
                } else if (now - checked_ns) >= recheck_limit_ns {
                    msg.push_str(" · 首轮采样已超过复核时限");
                } else {
                    msg.push_str(" · 网关未放行或已有复核，不能保留连接");
                }
            }
            // Advance `audit_stamp = max(audit_stamp, checked)` so an earlier `ok == true`
            // sample can never override a newer failure (`guard.py` line 1162).
            self.audit_stamp = Some(
                self.audit_stamp
                    .map_or(checked_ns, |prev| prev.max(checked_ns)),
            );
            self.audit_failed(format!("{} · 保持阻断", msg));
        } else if count < 0 || !is_monotonic {
            self.audit_failed("进程身份快照无效 · 保持阻断");
        } else {
            if let Some(pause) = self.audit_pause {
                if now >= pause.deadline
                    || checked_ns <= pause.checked
                    || !self.tun_current_ns(now)
                    || !self.vpn_current_ns(now)
                    || !self.proxy_current_ns(now)
                    || !self.backend_available_ns(now)
                {
                    // Advance audit_stamp past the pause trigger so delayed pre-incident
                    // samples (`checked <= pause.checked`) cannot re-enable firewall_ok.
                    self.audit_stamp = Some(
                        self.audit_stamp
                            .map_or(pause.checked, |prev| prev.max(pause.checked)),
                    );
                    self.audit_failed("系统 ps 复核期间保护失效或超时 · 保持阻断");
                    return;
                }
                self.end_audit_pause();
            }
            self.santa_ok = santa_ok;
            self.audit_stamp = Some(checked_ns);
            self.audit_count = count;
            if !self.firewall_ok {
                self.good = 0;
                self.vpn_ok = false;
                self.vpn_context = None;
                self.vpn_attempts = 0;
                self.firewall_ok = true;
            }
        }
    }

    fn handle_tun_update(
        &mut self,
        now: MonotonicNs,
        mut ok: bool,
        mut device: String,
        mut reason: String,
        managed_epoch: Option<String>,
    ) {
        let epoch = normalize_opt_non_empty(managed_epoch);
        // Mirror `guard.py::Application.monitor_tun` managed-epoch transition check.
        if self.config.mode.is_managed() {
            if self.live_managed_epoch_explicit {
                if epoch != self.live_managed_epoch {
                    // Stale in-flight `TunUpdate` carrying an outdated epoch MUST NOT
                    // clobber `live_managed_epoch` or resurrect `permitted == true`.
                    ok = false;
                    device.clear();
                    if reason.is_empty() {
                        reason = if self.filter_error {
                            "系统防火墙规则发生变化 · 受保护应用已断网".to_string()
                        } else {
                            "内置 Mihomo 已重启或退出 · 重新执行保护检查".to_string()
                        };
                    }
                    if self.managed_epoch.is_some() {
                        self.managed_epoch = None;
                        self.tun_ok = false;
                        self.vpn_ok = false;
                        self.vpn_context = None;
                        self.vpn_attempts = 0;
                        self.good = 0;
                    }
                } else {
                    self.live_managed_epoch_explicit = false;
                    if epoch != self.managed_epoch {
                        self.managed_epoch = None;
                        self.tun_ok = false;
                        self.vpn_ok = false;
                        self.vpn_context = None;
                        self.vpn_attempts = 0;
                        self.good = 0;
                        self.block("内置 Mihomo 已重启或退出 · 重新执行保护检查");
                    }
                }
            } else {
                self.live_managed_epoch = epoch.clone();
                if epoch != self.managed_epoch {
                    self.managed_epoch = None;
                    self.tun_ok = false;
                    self.vpn_ok = false;
                    self.vpn_context = None;
                    self.vpn_attempts = 0;
                    self.good = 0;
                    self.block("内置 Mihomo 已重启或退出 · 重新执行保护检查");
                }
            }

            if epoch.is_none()
                || self.filter_error
                || (ok && self.config.require_tun && device != APP_SCOPE)
            {
                ok = false;
                device.clear();
                if reason.is_empty() {
                    reason = if self.filter_error {
                        "系统防火墙规则发生变化 · 受保护应用已断网".to_string()
                    } else {
                        "内置 Mihomo 尚未就绪 · 受保护应用已断网".to_string()
                    };
                }
            }
            self.managed_epoch = if ok { epoch } else { None };
        } else if ok && self.config.require_tun && !is_valid_utun_device(&device) {
            ok = false;
            device.clear();
            if reason.is_empty() {
                reason = "TUN 设备名称无效 · 受保护应用已断网".to_string();
            }
        }

        let was_current = self.tun_current_ns(now);
        let was_tun_ok = self.tun_ok;
        let changed = was_current && self.tun_device != device;

        // Mirror `guard.py::Gate.update_tun`, and also fence stale in-flight probes if a
        // previously live TUN lease expired while offline probes/VPN were active in this generation.
        let had_active_probes_or_vpn =
            self.vpn_ok || self.good > 0 || self.active_probe_generation.is_some();
        if self.config.require_tun && (self.ready || (was_tun_ok && had_active_probes_or_vpn)) && !was_current {
            self.block("TUN 状态检测超时 · 受保护应用已断网");
        }
        self.tun_ok = ok;
        self.tun_device = device;
        self.tun_reason = reason.clone();
        self.tun_checked = Some(now);
        if !ok {
            let block_reason = if reason.is_empty() {
                "无法确认 Clash TUN 状态 · 受保护应用已断网".to_string()
            } else {
                reason
            };
            self.block(block_reason);
        }

        if !ok || !was_current || changed {
            self.good = 0;
            self.vpn_ok = false;
            self.vpn_context = None;
            self.vpn_attempts = 0;
            self.clear_active_probe();
            if changed && ok {
                self.block("TUN 设备变化 · 重新验证出口");
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_vpn_report(
        &mut self,
        now: MonotonicNs,
        ok: bool,
        retryable: bool,
        exit_unavailable: bool,
        _transport_failure: bool,
        device: Option<String>,
        route_key: Option<String>,
        managed_epoch: Option<String>,
        generation: Option<u64>,
        exit_ip: Option<String>,
        exit_country: Option<String>,
        reason: String,
    ) {
        let managed_ep_norm = normalize_opt_non_empty(managed_epoch);
        if self.config.strict_vpn_fencing {
            if generation.is_none()
                || (self.config.mode.is_managed() && managed_ep_norm.is_none())
            {
                self.good = 0;
                return;
            }
        }

        // Stale-generation fencing: discard and reset `good = 0` (`Sources/guard.py:1488-1491`).
        if let Some(gen) = generation {
            if gen != self.generation {
                self.good = 0;
                return;
            }
        }

        // Never accept VPN confirmation when backend or TUN is unavailable (`guard.py:1464-1465`).
        if !self.backend_available_ns(now) || !self.tun_current_ns(now) {
            self.good = 0;
            self.vpn_ok = false;
            return;
        }

        // If `ready == true` and the 45s VPN lease already expired before a `Tick` ran
        // (including during an active `audit_pause`), fail closed immediately so a late
        // `ok: true` report can never silently resurrect `permitted == true`.
        if self.config.require_vpn && self.ready && !self.vpn_current_ns(now) {
            self.good = 0;
            self.block("VPN 检测已过期或未通过 · 保持阻断");
            if generation.is_some() {
                return;
            }
        }

        // Fail closed on any contradictory VPN report (`Sources/vpn_check.py:43-57, 76-87`):
        // - `ok: true` with `retryable: true` or `exit_unavailable: true` or empty `exit_ip`/`exit_country`
        // - `ok: false, retryable: true` without `exit_unavailable: true` (unsafe or non-exit fault)
        let empty_exit_ip = exit_ip.as_deref().map_or(false, |s| s.trim().is_empty());
        let empty_exit_country = exit_country
            .as_deref()
            .map_or(false, |s| s.trim().is_empty());
        let contradictory =
            (ok && (retryable || exit_unavailable || empty_exit_ip || empty_exit_country))
                || (!ok && retryable && !exit_unavailable);
        let (ok, retryable, reason) = if contradictory {
            (
                false,
                false,
                "五项必检未全部通过、退出证据缺失或重试标记冲突 · 保持阻断".to_string(),
            )
        } else {
            (ok, retryable, reason)
        };

        // Explicit device and managed-epoch consistency check (never fabricate missing device).
        let device_norm = normalize_opt_non_empty(device);
        let effective_device = if self.config.require_tun {
            match device_norm {
                Some(dev) if dev == self.tun_device => dev,
                Some(_) => {
                    // Explicit device mismatch (`utun9 != utun4`) -> discard & reset `good`.
                    self.good = 0;
                    return;
                }
                None => {
                    // Missing device on a VPN report fails closed (`vpn_check.py:71-73`).
                    self.vpn_result_retryable = false;
                    self.vpn_ok = false;
                    self.vpn_context = None;
                    self.vpn_reason = "VPN 报告缺少有效设备标识 · 保持阻断".to_string();
                    self.block(self.vpn_reason.clone());
                    self.good = 0;
                    self.vpn_attempts = 0;
                    return;
                }
            }
        } else {
            device_norm.unwrap_or_else(|| self.tun_device.clone())
        };

        if self.config.mode.is_managed() {
            if let Some(ref ep) = managed_ep_norm {
                if self.managed_epoch.as_deref() != Some(ep.as_str()) {
                    self.good = 0;
                    return;
                }
            }
        }

        // Explicit route_key is REQUIRED on any report attempting to grant/renew/preserve a lease.
        let route_norm = normalize_opt_non_empty(route_key);
        if (ok || retryable) && route_norm.is_none() {
            self.vpn_result_retryable = false;
            self.vpn_ok = false;
            self.vpn_context = None;
            self.vpn_reason = "VPN 报告缺少代理路径标识 · 保持阻断".to_string();
            self.block(self.vpn_reason.clone());
            self.good = 0;
            self.vpn_attempts = 0;
            return;
        }

        // Bind or detect changes in `(device, route_key, managed_epoch)` context.
        if let Some(rk) = route_norm {
            let ctx = VpnContext {
                device: effective_device,
                route_key: rk,
                managed_epoch: self.managed_epoch.clone(),
            };
            if let Some(ref current_ctx) = self.vpn_context {
                if current_ctx != &ctx {
                    self.invalidate_path("代理路径或隔离环境已变化 · 等待新的出口验证");
                    if generation.is_some() {
                        // A report tagged with the pre-invalidation generation cannot bind
                        // to the newly observed route.
                        self.good = 0;
                        return;
                    }
                }
            }
            if self.previous_vpn_context.as_ref() != Some(&ctx) {
                self.vpn_attempts = 0;
                self.previous_vpn_context = Some(ctx.clone());
            }
            self.vpn_context = Some(ctx);
        }

        // Explicit unsafe / non-retryable failure applies immediately and always blocks.
        if !ok && !retryable {
            self.vpn_result_retryable = false;
            self.vpn_ok = false;
            let msg = if reason.is_empty() {
                "VPN 检测无有效结果".to_string()
            } else {
                reason
            };
            self.vpn_reason = msg.clone();
            self.block(msg);
            self.good = 0;
            self.vpn_attempts = 0;
            return;
        }

        let previous_valid = self.vpn_current_ns(now);
        self.vpn_result_retryable = retryable;

        if retryable {
            if self.vpn_current_ns(now) {
                // Preserve valid prior VPN lease WITHOUT extending `vpn_checked`.
                let lease = self.config.vpn_lease_ns();
                let elapsed = self
                    .vpn_checked
                    .map_or(lease, |ts| now.saturating_sub(ts));
                let remaining_secs = lease.saturating_sub(elapsed) as f64 / (NS_PER_SEC as f64);
                self.vpn_reason = format!(
                    "出口查询暂时不可用 · 沿用上次验证（剩余 {:.0} 秒）",
                    remaining_secs
                );
                if self.ready {
                    self.last_reason = format!("{} · 正在重试", self.vpn_reason);
                }
            } else {
                let msg = if reason.is_empty() {
                    "无法确认出口 · 保持阻断".to_string()
                } else {
                    reason
                };
                self.exit_unavailable(msg);
            }

            self.vpn_attempts = self.vpn_attempts.saturating_add(1);
            if self.vpn_attempts >= self.config.max_exit_attempts {
                self.exit_unavailable("出口查询重试已用尽 · 无法确认出口，保持阻断");
                self.good = 0;
                self.vpn_attempts = 0;
            }
            self.good = 0;
        } else {
            // Safe 5/5 VPN verification: establish/refresh the 45s VPN lease.
            self.vpn_ok = true;
            self.vpn_checked = Some(now);
            self.vpn_reason = if reason.is_empty() {
                "VPN 必检 5/5 通过".to_string()
            } else {
                reason
            };
            self.vpn_attempts = 0;
            if !previous_valid {
                self.good = 0;
            }
        }
    }

    fn handle_proxy_probe_start(
        &mut self,
        now: MonotonicNs,
        generation: Option<u64>,
        route_key: Option<String>,
        retry: bool,
    ) {
        if let Some(gen) = generation {
            if gen != self.generation {
                return;
            }
        }
        if !self.backend_available_ns(now) || !self.tun_current_ns(now) || !self.vpn_current_ns(now)
        {
            self.good = 0;
            return;
        }
        if let Some(rk) = normalize_opt_non_empty(route_key) {
            if let Some(ref ctx) = self.vpn_context {
                if ctx.device != self.tun_device
                    || ctx.route_key != rk
                    || ctx.managed_epoch != self.managed_epoch
                {
                    self.invalidate_path("代理路径或隔离环境已变化 · 等待新的出口验证");
                    return;
                }
            }
        }
        if self.ready && !self.proxy_current_ns(now) {
            self.invalidate_path(REASON_PROXY_EXPIRED);
            return;
        }
        // Once a permitted probe cycle exhausts retryably, `guard.py:1436-1440` drains
        // strictly to `last_success + PROXY_LEASE` and NEVER starts a new probe cycle or
        // re-arms `probe_deadline`.
        if self.probe_retry_grace_until.is_some() {
            return;
        }
        // Retry or duplicate start while a cycle is already in flight MUST NOT overwrite
        // or extend `probe_deadline` (`guard.py:1417-1418`: "a stalled check cannot renew it").
        if retry {
            // `retry: true` only annotates Attempt 2 inside an already-active cycle.
            return;
        }
        if self.active_probe_generation == Some(self.generation) {
            return;
        }

        let permitted = self.permitted_ns(now);
        self.active_probe_generation = Some(self.generation);
        self.active_probe_permitted = permitted;
        self.active_probe_attempts = 0;
        if permitted {
            let budget = self.config.effective_probe_cycle_budget_ns();
            self.probe_deadline = Some(now.saturating_add(budget));
            self.probe_deadline_started = Some(now);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_proxy_probe_result(
        &mut self,
        now: MonotonicNs,
        ok: bool,
        generation: Option<u64>,
        route_key: Option<String>,
        error_kind: Option<ProbeErrorKind>,
        timed_out: bool,
        http_status: Option<u16>,
        is_retry: bool,
        cycle_timed_out: bool,
        detail: Option<String>,
    ) {
        // Stale/spurious result fencing: untagged (`generation: None`) results MUST match
        // an active started probe cycle; never fabricate `self.generation` when idle.
        let probe_gen = match (generation, self.active_probe_generation) {
            (Some(g), Some(ag)) if g != ag => return,
            (Some(g), _) => g,
            (None, Some(ag)) => ag,
            (None, None) => return,
        };
        if probe_gen != self.generation {
            return;
        }
        // After a permitted cycle has failed retryably and sealed its drain grace,
        // no spurious extra result may renew health before expiry.
        if self.probe_retry_grace_until.is_some() {
            return;
        }

        // If the gate was ready and the proxy lease (including any active probe_deadline)
        // has already expired by `now`, fail closed immediately before accepting any late result.
        if self.ready && !self.proxy_current_ns(now) {
            self.clear_active_probe();
            self.invalidate_path(REASON_PROXY_EXPIRED);
            return;
        }

        // Mirror `Sources/guard.py:1414,1436,1448`: `was_permitted` is latched strictly
        // at cycle start (`ProxyProbeStart`), NEVER OR'd with current `permitted_ns(now)`.
        let was_permitted = if self.active_probe_generation.is_some() {
            self.active_probe_permitted
        } else {
            false
        };

        if !self.probe_current_ns(now, probe_gen) {
            self.good = 0;
            self.clear_active_probe();
            return;
        }

        // Post-probe route check against verified VPN context (`guard.py::probe_cycle`).
        let route_norm = normalize_opt_non_empty(route_key);
        if let Some(ref ctx) = self.vpn_context {
            match route_norm {
                Some(ref rk)
                    if ctx.device == self.tun_device
                        && ctx.route_key == *rk
                        && ctx.managed_epoch == self.managed_epoch => {}
                Some(_) => {
                    self.clear_active_probe();
                    self.invalidate_path("健康检测期间代理路径变化 · 等待重新验证");
                    return;
                }
                None if ok => {
                    // Partial `ok: true` probe missing route verification cannot renew health.
                    self.clear_active_probe();
                    self.invalidate_path("健康检测缺少代理路径证明 · 等待重新验证");
                    return;
                }
                None => {}
            }
        }

        // `health_probe.py:64-70`: `ok == true` strictly requires HTTP 200, no error_kind,
        // and neither `timed_out` nor `cycle_timed_out`.
        let effective_ok =
            ok && http_status == Some(200) && error_kind.is_none() && !timed_out && !cycle_timed_out;

        if effective_ok {
            self.clear_active_probe();
            self.good = self.good.saturating_add(1);
            let audit_ok = !self.config.require_audit || self.firewall_ok;
            let threshold = self.config.recovery_good_threshold.max(1);
            if audit_ok
                && (was_permitted || (self.good >= threshold && !self.vpn_result_retryable))
            {
                self.healthy(now);
            } else if !audit_ok && self.good >= threshold && !self.manual {
                self.last_reason = "TUN 与代理已就绪 · 请先启用系统保护".to_string();
            }
        } else {
            self.good = 0;
            // Contradictory `ok: true` with bad status / error / timeout is ALWAYS non-retryable.
            let retryable =
                !ok && is_probe_failure_retryable(error_kind, timed_out, cycle_timed_out);
            if retryable && was_permitted {
                let is_attempt_one = !is_retry
                    && !cycle_timed_out
                    && self.active_probe_attempts == 0
                    && self.active_probe_generation.is_some();
                if is_attempt_one {
                    // Attempt 1 retryable timeout inside an active permitted cycle:
                    // keep `probe_deadline` (15s / 23s) intact so Attempt 2 can complete
                    // within the original cycle budget without extending `last_success`
                    // or `probe_deadline` (`guard.py:1377-1385, 1419-1428`).
                    self.active_probe_attempts = 1;
                } else {
                    // Attempt 2 or outer cycle timeout: cycle is complete (`finally:
                    // probe_deadline = 0.0`). Seal drain grace to `last_success + PROXY_LEASE`.
                    self.clear_active_probe();
                    self.probe_retry_grace_until = self
                        .last_success
                        .map(|ts| ts.saturating_add(self.config.proxy_lease_ns()));
                    if !self.proxy_current_ns(now) {
                        self.invalidate_path(REASON_PROXY_EXPIRED);
                    }
                }
            } else {
                self.clear_active_probe();
                let msg = match detail {
                    Some(d) if !d.is_empty() => format!("{} · 网关已阻断", d),
                    _ => "HTTPS 健康探测失败 · 网关已阻断".to_string(),
                };
                self.invalidate_path(msg);
            }
        }
    }

    fn handle_manual_set(&mut self, blocked: bool) {
        self.manual = blocked;
        self.good = 0;
        let reason = if blocked {
            REASON_MANUAL_BLOCKED
        } else {
            REASON_MANUAL_RESUMING
        };
        self.block(reason);
    }

    fn handle_route_change(
        &mut self,
        route_key: Option<String>,
        digest_changed: bool,
        automatic: bool,
        reason: Option<String>,
    ) {
        let route_key = normalize_opt_non_empty(route_key);
        let invalid = route_key.is_none() || !automatic || digest_changed;
        let route_diverged = match (&route_key, &self.vpn_context) {
            (Some(rk), Some(ctx)) => ctx.route_key != *rk,
            _ => false,
        };
        if invalid || route_diverged {
            if self.ready
                || self.vpn_ok
                || self.vpn_context.is_some()
                || self.good > 0
                || self.active_probe_generation.is_some()
            {
                let msg = reason
                    .filter(|r| !r.is_empty())
                    .unwrap_or_else(|| {
                        if !automatic {
                            "专用入口回到固定节点 · 等待复核自动组".to_string()
                        } else if route_key.is_none() {
                            "Clash 专用代理路径校验失败".to_string()
                        } else {
                            "自动切换检测到路径变化 · 等待新的出口验证".to_string()
                        }
                    });
                self.invalidate_path(msg);
            }
        }
    }

    fn handle_managed_epoch_change(
        &mut self,
        epoch: Option<String>,
        filter_error: bool,
        reason: Option<String>,
    ) {
        if !self.config.mode.is_managed() {
            return;
        }
        self.live_managed_epoch = normalize_opt_non_empty(epoch);
        self.live_managed_epoch_explicit = true;
        self.filter_error = filter_error;
        if filter_error {
            let msg = reason
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| "系统防火墙规则发生变化 · 受保护应用已断网".to_string());
            self.managed_epoch = None;
            self.tun_ok = false;
            self.invalidate_path(msg);
        }
    }

    fn handle_recheck_pool(&mut self, now: MonotonicNs, route_view_present: bool) {
        let _ = self.trigger_recheck_pool_ns(now, route_view_present);
    }
}

fn normalize_opt_non_empty(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn is_valid_utun_device(device: &str) -> bool {
    device
        .strip_prefix("utun")
        .map_or(false, |rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// Determine HTTPS health probe failure retryability per Migration Doc §2 & `health_probe.py`.
///
/// Evidence-insufficient connection/tunnel/cert/HTTP failures are NEVER retryable,
/// even if `timed_out == true` or `cycle_timed_out == true`. Unclassified failures
/// (`error_kind: None`) without an explicit outer `cycle_timed_out` also fail closed.
fn is_probe_failure_retryable(
    error_kind: Option<ProbeErrorKind>,
    timed_out: bool,
    cycle_timed_out: bool,
) -> bool {
    match error_kind {
        Some(kind) => match kind {
            ProbeErrorKind::LocalProxyConnect
            | ProbeErrorKind::TunnelEstablish
            | ProbeErrorKind::CertFailure
            | ProbeErrorKind::HttpStatus => false,
            ProbeErrorKind::TlsTimeout => true,
            ProbeErrorKind::ResponseRead | ProbeErrorKind::ProbeComponentFault => {
                timed_out || cycle_timed_out
            }
        },
        None => cycle_timed_out,
    }
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests & Canonical Fixture Parity Verification
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        AUDIT_LEASE, MANAGED_PROBE_CYCLE_BUDGET, PROBE_CYCLE_BUDGET, PROXY_LEASE, RECHECK_LIMIT,
        TUN_LEASE, VPN_LEASE,
    };

    fn audit_ok(checked: f64) -> Event {
        Event::AuditSample {
            ok: true,
            checked,
            count: 2,
            recheck_ps: false,
            reason: None,
            channel_closed: false,
            santa_ok: None,
        }
    }

    fn audit_recheck_ps(checked: f64) -> Event {
        Event::AuditSample {
            ok: false,
            checked,
            count: 0,
            recheck_ps: true,
            reason: Some("transient /bin/ps".into()),
            channel_closed: false,
            santa_ok: None,
        }
    }

    fn tun_ext_ok(device: &str) -> Event {
        Event::TunUpdate {
            ok: true,
            device: device.into(),
            reason: format!("TUN 已启用 · {}", device),
            managed_epoch: None,
        }
    }

    fn tun_managed_ok(epoch: &str) -> Event {
        Event::TunUpdate {
            ok: true,
            device: APP_SCOPE.into(),
            reason: "应用级防火墙与 GLOBAL 代理已启用".into(),
            managed_epoch: Some(epoch.into()),
        }
    }

    fn vpn_ok(device: &str, route: &str) -> Event {
        Event::VpnReport {
            ok: true,
            retryable: false,
            exit_unavailable: false,
            transport_failure: false,
            device: Some(device.into()),
            route_key: Some(route.into()),
            managed_epoch: None,
            generation: None,
            exit_ip: Some("198.51.100.10".into()),
            exit_country: Some("US".into()),
            reason: "VPN 必检 5/5 通过".into(),
        }
    }

    fn vpn_retryable(device: &str, route: &str) -> Event {
        Event::VpnReport {
            ok: false,
            retryable: true,
            exit_unavailable: true,
            transport_failure: false,
            device: Some(device.into()),
            route_key: Some(route.into()),
            managed_epoch: None,
            generation: None,
            exit_ip: None,
            exit_country: None,
            reason: "出口查询暂时不可用".into(),
        }
    }

    fn vpn_unsafe(device: &str, route: &str) -> Event {
        Event::VpnReport {
            ok: false,
            retryable: false,
            exit_unavailable: false,
            transport_failure: false,
            device: Some(device.into()),
            route_key: Some(route.into()),
            managed_epoch: None,
            generation: None,
            exit_ip: None,
            exit_country: None,
            reason: "出口位于受限地区 (CN) · 保持阻断".into(),
        }
    }

    fn probe_start() -> Event {
        Event::ProxyProbeStart {
            generation: None,
            route_key: None,
            retry: false,
        }
    }

    fn probe_ok(route: &str, generation: Option<u64>) -> Event {
        Event::ProxyProbeResult {
            ok: true,
            generation,
            route_key: Some(route.into()),
            error_kind: None,
            timed_out: false,
            http_status: Some(200),
            elapsed_ms: Some(120),
            is_retry: false,
            cycle_timed_out: false,
            detail: None,
        }
    }

    fn probe_fail(
        kind: Option<ProbeErrorKind>,
        timed_out: bool,
        generation: Option<u64>,
    ) -> Event {
        Event::ProxyProbeResult {
            ok: false,
            generation,
            route_key: Some("route-a".into()),
            error_kind: kind,
            timed_out,
            http_status: None,
            elapsed_ms: Some(5000),
            is_retry: false,
            cycle_timed_out: false,
            detail: Some("probe failed".into()),
        }
    }

    /// Bring an external-mode `PolicyEngine` from cold start to `permitted == true` at `t0 + 0.5`.
    fn boot_external(t0: f64) -> PolicyEngine {
        let mut engine = PolicyEngine::new(PolicyConfig::default());
        assert!(!engine.ready());
        assert_eq!(engine.generation(), 0);
        engine.step(t0, audit_ok(t0));
        engine.step(t0, tun_ext_ok("utun4"));
        engine.step(t0, vpn_ok("utun4", "route-a"));
        engine.step(t0 + 0.25, probe_start());
        let s1 = engine.step(t0 + 0.25, probe_ok("route-a", None));
        assert!(!s1.permitted, "1st HTTPS probe must not open gate");
        engine.step(t0 + 0.5, probe_start());
        let s2 = engine.step(t0 + 0.5, probe_ok("route-a", None));
        assert!(s2.permitted, "2nd consecutive HTTPS probe must open gate");
        assert!(s2.ready);
        assert_eq!(s2.generation, 0);
        engine
    }

    /// Bring a managed-mode `PolicyEngine` from cold start to `permitted == true` at `t0 + 0.5`.
    fn boot_managed(t0: f64, epoch: &str) -> PolicyEngine {
        let mut engine = PolicyEngine::with_mode(Mode::Managed);
        engine.step(t0, audit_ok(t0));
        engine.step(t0, tun_managed_ok(epoch));
        engine.step(t0, vpn_ok(APP_SCOPE, "managed-route-1"));
        engine.step(t0 + 0.25, probe_start());
        engine.step(t0 + 0.25, probe_ok("managed-route-1", None));
        engine.step(t0 + 0.5, probe_start());
        let s = engine.step(t0 + 0.5, probe_ok("managed-route-1", None));
        assert!(s.permitted);
        assert!(s.ready);
        engine
    }

    #[test]
    fn startup_default_blocked_and_zero_generation() {
        let mut engine = PolicyEngine::default();
        let s = engine.step(1000.0, Event::Tick);
        assert!(!s.permitted);
        assert!(!s.ready);
        assert!(!s.manual);
        assert!(!s.audit_paused);
        assert!(!s.tun_current);
        assert!(!s.vpn_current);
        assert!(!s.proxy_current);
        assert!(!s.audit_current);
        assert_eq!(s.generation, 0);
        assert!(!s.generation_changed);
        assert!(!s.connections_closed);
        assert_eq!(s.stream_action(), StreamAction::Close);
    }

    #[test]
    fn tun_lease_exact_boundary_before_at_after() {
        let mut engine = boot_external(1000.0);
        // TUN refreshed at 1000.0 -> expires at exact 1000.0 + 2.0 = 1002.0
        let before = engine.step(1000.0 + TUN_LEASE - 0.001, Event::Tick);
        assert!(before.permitted);
        assert!(before.tun_current);
        assert!(!before.generation_changed);
        assert!(!before.connections_closed);

        let at = engine.step(1000.0 + TUN_LEASE, Event::Tick);
        assert!(!at.permitted);
        assert!(!at.ready);
        assert!(!at.tun_current);
        assert!(!at.vpn_current);
        assert!(at.proxy_current);
        assert!(at.audit_current);
        assert!(at.generation_changed);
        assert!(at.connections_closed);
        assert_eq!(at.generation, 1);

        let after = engine.step(1000.0 + TUN_LEASE + 0.001, Event::Tick);
        assert!(!after.permitted);
        assert!(!after.tun_current);
        assert!(!after.generation_changed);
        assert!(!after.connections_closed);
    }

    #[test]
    fn audit_lease_exact_boundary_before_at_after() {
        let mut engine = boot_external(1000.0);
        // Refresh TUN at 1001.5 so TUN stays valid past 1002.5; audit stays at 1000.0.
        engine.step(1001.5, tun_ext_ok("utun4"));

        let before = engine.step(1000.0 + AUDIT_LEASE - 0.001, Event::Tick);
        assert!(before.permitted);
        assert!(before.audit_current);
        assert!(!before.generation_changed);

        let at = engine.step(1000.0 + AUDIT_LEASE, Event::Tick);
        assert!(!at.permitted);
        assert!(!at.ready);
        assert!(!at.audit_current);
        assert!(!at.vpn_current);
        assert!(at.tun_current);
        assert!(at.generation_changed);
        assert!(at.connections_closed);

        let after = engine.step(1000.0 + AUDIT_LEASE + 0.001, Event::Tick);
        assert!(!after.permitted);
        assert!(!after.audit_current);
        assert!(!after.generation_changed);
        assert!(!after.connections_closed);
    }

    #[test]
    fn vpn_lease_exact_boundary_before_at_after() {
        let mut engine = boot_external(1000.0);
        // Continuously refresh audit, TUN, and proxy while letting VPN age from 1000.0 -> 1045.0.
        let mut t = 1001.5;
        let mut next_proxy = 1007.0;
        while t < 1044.5 {
            engine.step(t, audit_ok(t));
            engine.step(t, tun_ext_ok("utun4"));
            if t >= next_proxy {
                engine.step(t, probe_start());
                let s = engine.step(t, probe_ok("route-a", None));
                assert!(s.permitted);
                next_proxy += 7.0;
            }
            t += 1.5;
        }
        engine.step(1044.0, audit_ok(1044.0));
        engine.step(1044.0, tun_ext_ok("utun4"));

        let before = engine.step(1000.0 + VPN_LEASE - 0.001, Event::Tick);
        assert!(before.permitted);
        assert!(before.vpn_current);
        assert!(!before.generation_changed);

        let at = engine.step(1000.0 + VPN_LEASE, Event::Tick);
        assert!(!at.permitted);
        assert!(!at.ready);
        assert!(!at.vpn_current);
        assert!(at.tun_current);
        assert!(at.audit_current);
        assert!(at.proxy_current);
        assert!(at.generation_changed);
        assert!(at.connections_closed);

        let after = engine.step(1000.0 + VPN_LEASE + 0.001, Event::Tick);
        assert!(!after.permitted);
        assert!(!after.vpn_current);
        assert!(!after.generation_changed);
        assert!(!after.connections_closed);
    }

    #[test]
    fn proxy_lease_exact_boundary_before_at_after() {
        let mut engine = boot_external(1000.0);
        // last_success = 1000.5 -> expires at exact 1009.5
        for &t in &[1001.75, 1003.5, 1005.25, 1007.0, 1008.75] {
            engine.step(t, audit_ok(t));
            engine.step(t, tun_ext_ok("utun4"));
        }

        let before = engine.step(1000.5 + PROXY_LEASE - 0.001, Event::Tick);
        assert!(before.permitted);
        assert!(before.proxy_current);
        assert!(!before.generation_changed);

        let at = engine.step(1000.5 + PROXY_LEASE, Event::Tick);
        assert!(!at.permitted);
        assert!(!at.ready);
        assert!(!at.proxy_current);
        assert!(!at.vpn_current);
        assert!(at.tun_current);
        assert!(at.audit_current);
        assert!(at.generation_changed);
        assert!(at.connections_closed);

        let after = engine.step(1000.5 + PROXY_LEASE + 0.001, Event::Tick);
        assert!(!after.permitted);
        assert!(!after.proxy_current);
        assert!(!after.generation_changed);
        assert!(!after.connections_closed);
    }

    #[test]
    fn probe_deadline_external_15s_and_managed_23s_exact_boundaries() {
        // External 15.0s deadline
        let mut ext = boot_external(1000.0);
        for &t in &[1001.75, 1003.5, 1005.25] {
            ext.step(t, audit_ok(t));
            ext.step(t, tun_ext_ok("utun4"));
        }
        ext.step(1005.25, probe_start()); // deadline = 1020.25
        for &t in &[1007.0, 1008.75, 1010.5, 1012.25, 1014.0, 1015.75, 1017.5, 1019.25] {
            ext.step(t, audit_ok(t));
            let s = ext.step(t, tun_ext_ok("utun4"));
            assert!(s.permitted);
        }
        let before = ext.step(1005.25 + PROBE_CYCLE_BUDGET - 0.001, Event::Tick);
        assert!(before.permitted);
        assert!(before.proxy_current);
        let at = ext.step(1005.25 + PROBE_CYCLE_BUDGET, Event::Tick);
        assert!(!at.permitted);
        assert!(!at.proxy_current);
        assert!(at.generation_changed);
        assert!(at.connections_closed);
        let after = ext.step(1005.25 + PROBE_CYCLE_BUDGET + 0.001, Event::Tick);
        assert!(!after.permitted);
        assert!(!after.generation_changed);

        // Managed 23.0s deadline
        let mut mgd = boot_managed(1000.0, "ep-1");
        for &t in &[1001.75, 1003.5, 1005.25] {
            mgd.step(t, audit_ok(t));
            mgd.step(t, tun_managed_ok("ep-1"));
        }
        mgd.step(1005.25, probe_start()); // deadline = 1028.25
        let mut t = 1007.0;
        while t <= 1028.0 {
            mgd.step(t, audit_ok(t));
            let s = mgd.step(t, tun_managed_ok("ep-1"));
            assert!(s.permitted);
            t += 1.75;
        }
        let before = mgd.step(1005.25 + MANAGED_PROBE_CYCLE_BUDGET - 0.001, Event::Tick);
        assert!(before.permitted);
        assert!(before.proxy_current);
        let at = mgd.step(1005.25 + MANAGED_PROBE_CYCLE_BUDGET, Event::Tick);
        assert!(!at.permitted);
        assert!(!at.proxy_current);
        assert!(at.generation_changed);
        assert!(at.connections_closed);
        let after = mgd.step(1005.25 + MANAGED_PROBE_CYCLE_BUDGET + 0.001, Event::Tick);
        assert!(!after.permitted);
        assert!(!after.generation_changed);
    }

    #[test]
    fn audit_pause_exact_200ms_and_ieee754_trap() {
        // Test 1: Pause -> resume strictly before 200ms (+199ms), no close, no gen bump
        let mut engine = boot_external(1000.0);
        let paused = engine.step(1001.0, audit_recheck_ps(1001.0));
        assert!(!paused.permitted);
        assert!(paused.ready);
        assert!(paused.audit_paused);
        assert!(!paused.generation_changed);
        assert!(!paused.connections_closed);
        assert_eq!(paused.stream_action(), StreamAction::Pause);

        let still_paused = engine.step(1001.199, Event::Tick);
        assert!(!still_paused.permitted);
        assert!(still_paused.audit_paused);
        assert!(!still_paused.connections_closed);

        let resumed = engine.step(1001.199, audit_ok(1001.199));
        assert!(resumed.permitted);
        assert!(!resumed.audit_paused);
        assert!(!resumed.generation_changed);
        assert!(!resumed.connections_closed);
        assert_eq!(resumed.stream_action(), StreamAction::Forward);

        // Test 2: Pause expires at exact +200ms (before, at, after)
        let mut engine2 = boot_external(1000.0);
        engine2.step(1001.0, audit_recheck_ps(1001.0));
        let before = engine2.step(1001.0 + RECHECK_LIMIT - 0.001, Event::Tick);
        assert!(before.audit_paused);
        assert!(!before.generation_changed);
        let at = engine2.step(1001.0 + RECHECK_LIMIT, Event::Tick);
        assert!(!at.audit_paused);
        assert!(!at.permitted);
        assert!(!at.ready);
        assert!(at.generation_changed);
        assert!(at.connections_closed);
        let after = engine2.step(1001.0 + RECHECK_LIMIT + 0.001, Event::Tick);
        assert!(!after.permitted);
        assert!(!after.generation_changed);

        // Test 3: IEEE-754 floating-point trap: 1000.3 - 1000.1 == 0.1999999999999318 < 0.20 in f64,
        // but in exact integer nanoseconds it is strictly == 200_000_000 ns -> MUST fail closed!
        let mut engine3 = boot_external(1000.0);
        let aged = engine3.step(1000.3, audit_recheck_ps(1000.1));
        assert!(!aged.audit_paused, "exact 200ms aged sample must NOT enter pause");
        assert!(!aged.permitted);
        assert!(!aged.ready);
        assert!(aged.generation_changed);
        assert!(aged.connections_closed);
    }

    #[test]
    fn audit_pause_rejects_replayed_timestamp_second_recheck_and_expired_tun() {
        // Replayed pause timestamp (checked == pause.checked)
        let mut e1 = boot_external(1000.0);
        e1.step(1001.0, audit_recheck_ps(1001.0));
        let replay = e1.step(1001.05, audit_ok(1001.0));
        assert!(!replay.permitted);
        assert!(!replay.audit_paused);
        assert!(replay.generation_changed);
        assert!(replay.connections_closed);

        // Second RecheckPS during pause
        let mut e2 = boot_external(1000.0);
        e2.step(1001.0, audit_recheck_ps(1001.0));
        let second = e2.step(1001.05, audit_recheck_ps(1001.05));
        assert!(!second.permitted);
        assert!(!second.audit_paused);
        assert!(second.generation_changed);
        assert!(second.connections_closed);

        // TUN expiry during pause blocks on clean sample arrival
        let mut e3 = boot_external(1000.0);
        e3.step(1001.9, audit_recheck_ps(1001.9));
        let expired = e3.step(1002.05, audit_ok(1002.05));
        assert!(!expired.permitted);
        assert!(!expired.audit_current);
        assert!(expired.generation_changed);
        assert!(expired.connections_closed);

        // Clean sample arriving at exact pause.deadline fails closed without re-enabling firewall_ok
        let mut e4 = boot_external(1000.0);
        e4.step(1001.0, audit_recheck_ps(1001.0));
        let at_dl = e4.step(1001.2, audit_ok(1001.2));
        assert!(!at_dl.permitted);
        assert!(!at_dl.audit_current);
        assert!(at_dl.generation_changed);
        assert!(at_dl.connections_closed);
    }

    #[test]
    fn manual_block_overrides_all_and_resume_requires_two_fresh_https() {
        let mut engine = boot_external(1000.0);
        let blk = engine.step(1001.0, Event::ManualSet { blocked: true });
        assert!(blk.manual);
        assert!(!blk.permitted);
        assert!(!blk.ready);
        assert!(blk.generation_changed);
        assert!(blk.connections_closed);

        // All healthy checks cannot override manual block
        engine.step(1001.5, audit_ok(1001.5));
        engine.step(1001.5, tun_ext_ok("utun4"));
        engine.step(1001.5, vpn_ok("utun4", "route-a"));
        engine.step(1001.6, probe_start());
        engine.step(1001.6, probe_ok("route-a", None));
        engine.step(1001.7, probe_start());
        let still_manual = engine.step(1001.7, probe_ok("route-a", None));
        assert!(still_manual.manual);
        assert!(!still_manual.permitted);
        assert!(!still_manual.ready);
        assert!(still_manual.proxy_current);

        // Clearing manual bumps generation and resets good=0
        let resume = engine.step(1001.8, Event::ManualSet { blocked: false });
        assert!(!resume.manual);
        assert!(!resume.permitted);
        assert!(!resume.ready);
        assert!(resume.generation_changed);
        assert!(!resume.connections_closed);
        assert_eq!(engine.good(), 0);

        // Stale gen-0 result ignored
        let stale = engine.step(1001.85, probe_ok("route-a", Some(0)));
        assert!(!stale.permitted);
        assert_eq!(engine.good(), 0);

        // 1st fresh success not enough
        engine.step(1001.9, probe_start());
        let g1 = engine.step(1001.9, probe_ok("route-a", None));
        assert!(!g1.permitted);
        assert_eq!(engine.good(), 1);

        // 2nd fresh success opens gate
        engine.step(1002.0, probe_start());
        let g2 = engine.step(1002.0, probe_ok("route-a", None));
        assert!(g2.permitted);
        assert!(g2.ready);
    }

    #[test]
    fn exit_retryable_preserves_without_extending_and_exhausts_at_two() {
        let mut engine = boot_external(1000.0);
        // Refresh audit & TUN up to t=1044.5 while keeping original VPN lease from 1000.0
        let mut t = 1001.5;
        let mut next_proxy = 1007.0;
        while t <= 1043.5 {
            engine.step(t, audit_ok(t));
            engine.step(t, tun_ext_ok("utun4"));
            if t >= next_proxy {
                engine.step(t, probe_start());
                engine.step(t, probe_ok("route-a", None));
                next_proxy += 7.0;
            }
            t += 1.5;
        }
        engine.step(1044.0, audit_ok(1044.0));
        engine.step(1044.0, tun_ext_ok("utun4"));

        // Attempt 1 retryable at 1044.5 preserves valid lease WITHOUT extending 1045.0 deadline
        let a1 = engine.step(1044.5, vpn_retryable("utun4", "route-a"));
        assert!(a1.permitted);
        assert!(a1.vpn_current);
        assert!(!a1.generation_changed);
        assert!(!a1.connections_closed);

        // Still valid at 1044.999, expires at exact 1045.0!
        assert!(engine.step(1044.999, Event::Tick).permitted);
        let expired = engine.step(1045.0, Event::Tick);
        assert!(!expired.permitted);
        assert!(!expired.vpn_current);
        assert!(expired.generation_changed);
        assert!(expired.connections_closed);

        // Now test 2-attempt exhaustion while lease is still fresh
        let mut e2 = boot_external(1000.0);
        e2.step(1001.5, audit_ok(1001.5));
        e2.step(1001.5, tun_ext_ok("utun4"));
        let r1 = e2.step(1002.0, vpn_retryable("utun4", "route-a"));
        assert!(r1.permitted);
        assert!(!r1.generation_changed);
        let r2 = e2.step(1002.5, vpn_retryable("utun4", "route-a"));
        assert!(!r2.permitted);
        assert!(!r2.vpn_current);
        assert!(r2.generation_changed);
        assert!(r2.connections_closed);

        // Subsequent retryable while offline does not churn generation
        let r3 = e2.step(1003.0, vpn_retryable("utun4", "route-a"));
        assert!(!r3.permitted);
        assert!(!r3.generation_changed);
        assert!(!r3.connections_closed);

        // Explicit unsafe immediately blocks & closes even with active probe_deadline
        let mut e3 = boot_external(1000.0);
        e3.step(1000.75, probe_start());
        let u = e3.step(1001.0, vpn_unsafe("utun4", "route-a"));
        assert!(!u.permitted);
        assert!(!u.vpn_current);
        assert!(u.generation_changed);
        assert!(u.connections_closed);
        assert_eq!(e3.probe_deadline_ns(), None);
    }

    #[test]
    fn https_retryable_timeout_no_rolling_renewal_and_error_kind_matrix() {
        // Attempt 1 retryable timeout inside an active permitted cycle preserves `probe_deadline`
        // so Attempt 2 can finish within 15s/23s; Attempt 2 retryable timeout clears `probe_deadline`
        // and seals drain grace strictly to original `last_success + 9.0` (zero rolling renewal).
        let mut engine = boot_external(1000.0); // last_success = 1000.5 -> expires 1009.5
        for &t in &[1001.5, 1003.0, 1004.5] {
            engine.step(t, audit_ok(t));
            engine.step(t, tun_ext_ok("utun4"));
        }
        engine.step(1004.5, probe_start()); // probe_deadline = 1019.5
        let to1 = engine.step(1005.5, probe_fail(Some(ProbeErrorKind::TlsTimeout), true, None));
        assert!(to1.permitted);
        assert!(!to1.generation_changed);
        assert!(!to1.connections_closed);
        assert_eq!(
            engine.probe_deadline_ns(),
            secs_to_ns(1019.5),
            "Attempt 1 retryable timeout must keep active probe_deadline intact for Attempt 2"
        );

        // Refresh audit & TUN so TUN (2.0s lease) stays valid across Attempt 2 at 1006.5.
        engine.step(1006.0, audit_ok(1006.0));
        engine.step(1006.0, tun_ext_ok("utun4"));

        // Rolling ProxyProbeStart (retry=true or false) MUST NOT extend probe_deadline!
        engine.step(
            1006.0,
            Event::ProxyProbeStart {
                generation: None,
                route_key: Some("route-a".into()),
                retry: true,
            },
        );
        engine.step(1006.1, probe_start());
        assert_eq!(
            engine.probe_deadline_ns(),
            secs_to_ns(1019.5),
            "retry or duplicate ProxyProbeStart must never extend probe_deadline"
        );

        // Attempt 2 retryable timeout completes the cycle, clears probe_deadline, and seals grace.
        let to2 = engine.step(
            1006.5,
            Event::ProxyProbeResult {
                ok: false,
                generation: None,
                route_key: Some("route-a".into()),
                error_kind: Some(ProbeErrorKind::TlsTimeout),
                timed_out: true,
                http_status: None,
                elapsed_ms: Some(5000),
                is_retry: true,
                cycle_timed_out: false,
                detail: Some("attempt 2 timeout".into()),
            },
        );
        assert!(to2.permitted);
        assert!(!to2.generation_changed);
        assert_eq!(
            engine.probe_deadline_ns(),
            None,
            "probe_deadline cleared after Attempt 2 finishes cycle"
        );

        // Once sealed in drain grace, neither a new ProxyProbeStart nor a spurious 3rd ok=true result
        // can re-arm probe_deadline or renew last_success before last_success + 9.0.
        engine.step(1007.0, probe_start());
        assert_eq!(engine.probe_deadline_ns(), None);
        let spurious = engine.step(1007.2, probe_ok("route-a", None));
        assert!(!spurious.generation_changed);
        assert_eq!(engine.probe_deadline_ns(), None);

        for &t in &[1007.5, 1008.75] {
            engine.step(t, audit_ok(t));
            engine.step(t, tun_ext_ok("utun4"));
        }
        assert!(engine.step(1009.499, Event::Tick).permitted);
        let exp = engine.step(1009.5, Event::Tick);
        assert!(!exp.permitted);
        assert!(!exp.proxy_current);
        assert!(exp.generation_changed);
        assert!(exp.connections_closed);

        // Non-retryable ProbeErrorKinds MUST block immediately even if timed_out=true OR cycle_timed_out=true
        for kind in [
            ProbeErrorKind::LocalProxyConnect,
            ProbeErrorKind::TunnelEstablish,
            ProbeErrorKind::CertFailure,
            ProbeErrorKind::HttpStatus,
        ] {
            for cto in [false, true] {
                let mut e = boot_external(1000.0);
                e.step(1001.0, probe_start());
                let s = e.step(
                    1001.25,
                    Event::ProxyProbeResult {
                        ok: false,
                        generation: None,
                        route_key: Some("route-a".into()),
                        error_kind: Some(kind),
                        timed_out: true,
                        http_status: if kind == ProbeErrorKind::HttpStatus {
                            Some(503)
                        } else {
                            None
                        },
                        elapsed_ms: Some(4999),
                        is_retry: false,
                        cycle_timed_out: cto,
                        detail: Some("hard fault".into()),
                    },
                );
                assert!(
                    !s.permitted,
                    "{:?} (cycle_timed_out={}) must never retry",
                    kind, cto
                );
                assert!(s.generation_changed);
                assert!(s.connections_closed);
            }
        }

        // ResponseRead & ProbeComponentFault: non-retryable when timed_out=false, retryable when true
        for kind in [ProbeErrorKind::ResponseRead, ProbeErrorKind::ProbeComponentFault] {
            let mut e_hard = boot_external(1000.0);
            e_hard.step(1001.0, probe_start());
            let s_hard = e_hard.step(1001.25, probe_fail(Some(kind), false, None));
            assert!(
                !s_hard.permitted,
                "{:?} with timed_out=false must fail closed",
                kind
            );
            assert!(s_hard.connections_closed);

            let mut e_soft = boot_external(1000.0);
            e_soft.step(1001.0, probe_start());
            let s_soft = e_soft.step(1001.25, probe_fail(Some(kind), true, None));
            assert!(
                s_soft.permitted,
                "{:?} with timed_out=true may retain for Attempt 2",
                kind
            );
        }

        // Unclassified error_kind=None with timed_out=true & cycle_timed_out=false MUST fail closed
        let mut e_none = boot_external(1000.0);
        e_none.step(1001.0, probe_start());
        let s_none = e_none.step(1001.25, probe_fail(None, true, None));
        assert!(!s_none.permitted);
        assert!(s_none.generation_changed);
        assert!(s_none.connections_closed);

        // Contradictory ok=true (non-200, missing status, error_kind set, timed_out, cycle_timed_out) fails closed
        let bad_cases = [
            (Some(503), None, false, false),
            (None, None, false, false),
            (Some(200), Some(ProbeErrorKind::CertFailure), false, false),
            (Some(200), None, true, false),
            (Some(200), None, false, true),
        ];
        for (status, kind, to, cto) in bad_cases {
            let mut e_status = boot_external(1000.0);
            e_status.step(1001.0, probe_start());
            let bad = e_status.step(
                1001.25,
                Event::ProxyProbeResult {
                    ok: true,
                    generation: None,
                    route_key: Some("route-a".into()),
                    error_kind: kind,
                    timed_out: to,
                    http_status: status,
                    elapsed_ms: Some(40),
                    is_retry: false,
                    cycle_timed_out: cto,
                    detail: None,
                },
            );
            assert!(!bad.permitted);
            assert!(bad.generation_changed);
            assert!(bad.connections_closed);
        }
    }

    #[test]
    fn adversarial_p0_p1_security_hardening_regressions() {
        // 1. Attempt-1 retryable timeout survives past last_success+9s within active 15s cycle
        let mut e1 = boot_external(1000.0); // last_success = 1000.5 -> PROXY_LEASE ends 1009.5
        for &t in &[1001.75, 1003.5, 1005.25, 1007.0, 1008.0] {
            e1.step(t, audit_ok(t));
            e1.step(t, tun_ext_ok("utun4"));
        }
        e1.step(1008.0, probe_start()); // probe_deadline = 1023.0
        let a1 = e1.step(1009.0, probe_fail(Some(ProbeErrorKind::TlsTimeout), true, None));
        assert!(a1.permitted);
        assert_eq!(e1.probe_deadline_ns(), secs_to_ns(1023.0));
        e1.step(1009.25, audit_ok(1009.25));
        e1.step(1009.25, tun_ext_ok("utun4"));
        let mid_retry = e1.step(1009.6, Event::Tick); // past last_success + 9.0, Attempt 2 in flight
        assert!(mid_retry.permitted, "Attempt 2 must survive past 9.0s within 15s probe_deadline");
        assert!(mid_retry.proxy_current);
        let a2_ok = e1.step(1010.0, probe_ok("route-a", None));
        assert!(a2_ok.permitted);
        assert_eq!(e1.probe_deadline_ns(), None);

        // 2. Stale TunUpdate after ManagedEpochChange cannot clobber live_managed_epoch or resurrect permitted
        let mut e2 = boot_managed(1000.0, "first");
        let ep_exit = e2.step(
            1001.0,
            Event::ManagedEpochChange {
                epoch: None,
                filter_error: false,
                reason: None,
            },
        );
        assert!(!ep_exit.permitted);
        let stale_tun = e2.step(1001.1, tun_managed_ok("first"));
        assert!(!stale_tun.permitted, "stale TunUpdate must not resurrect permitted");
        assert!(!stale_tun.tun_current);
        assert!(stale_tun.generation_changed);
        assert!(stale_tun.connections_closed);

        // 3. Late VpnReport { ok: true } after 45s expiry without Tick (and during audit_pause) fails closed
        let mut e3 = boot_external(1000.0);
        let mut t = 1001.5;
        let mut next_p = 1007.0;
        while t <= 1044.5 {
            e3.step(t, audit_ok(t));
            e3.step(t, tun_ext_ok("utun4"));
            if t >= next_p {
                e3.step(t, probe_start());
                e3.step(t, probe_ok("route-a", None));
                next_p += 7.0;
            }
            t += 1.5;
        }
        e3.step(1044.95, audit_recheck_ps(1044.95));
        let late_vpn = e3.step(1045.05, vpn_ok("utun4", "route-a"));
        assert!(!late_vpn.permitted);
        assert!(!late_vpn.ready);
        assert!(late_vpn.generation_changed);
        assert!(late_vpn.connections_closed);
        let resume_attempt = e3.step(1045.10, audit_ok(1045.10));
        assert!(!resume_attempt.permitted, "must require 2 fresh HTTPS probes after VPN expiry");

        // 4. Paused-state bypass: ProxyProbeStart during audit_pause -> pause ends -> retryable timeout MUST block
        let mut e4 = boot_external(1000.0);
        e4.step(1001.0, audit_recheck_ps(1001.0));
        e4.step(1001.05, probe_start()); // started while paused => active_probe_permitted = false
        assert_eq!(e4.probe_deadline_ns(), None);
        let resumed = e4.step(1001.10, audit_ok(1001.10));
        assert!(resumed.permitted);
        let fail_after_pause = e4.step(1001.15, probe_fail(Some(ProbeErrorKind::TlsTimeout), true, None));
        assert!(!fail_after_pause.permitted, "probe started during pause must NOT retain on retryable timeout");
        assert!(fail_after_pause.generation_changed);
        assert!(fail_after_pause.connections_closed);

        // 5. Untagged spurious ProxyProbeResult with no active probe cycle is discarded fail-closed
        let mut e5 = boot_external(1000.0);
        e5.step(1001.0, Event::ManualSet { blocked: true });
        e5.step(1001.1, Event::ManualSet { blocked: false });
        e5.step(1001.2, probe_start());
        let first_ok = e5.step(1001.2, probe_ok("route-a", None));
        assert!(!first_ok.permitted);
        assert_eq!(e5.good(), 1);
        // Spurious 2nd result with NO ProxyProbeStart must be ignored
        let spurious2 = e5.step(1001.3, probe_ok("route-a", None));
        assert!(!spurious2.permitted);
        assert_eq!(e5.good(), 1);

        // 6. Contradictory VpnReport: exit_unavailable=false with retryable=true, ok=true with exit_unavailable=true,
        // empty exit_ip/country, missing device, missing route_key all fail closed
        for ev in [
            Event::VpnReport {
                ok: false,
                retryable: true,
                exit_unavailable: false,
                transport_failure: false,
                device: Some("utun4".into()),
                route_key: Some("route-a".into()),
                managed_epoch: None,
                generation: None,
                exit_ip: None,
                exit_country: None,
                reason: "unsafe marked retryable".into(),
            },
            Event::VpnReport {
                ok: true,
                retryable: false,
                exit_unavailable: true,
                transport_failure: false,
                device: Some("utun4".into()),
                route_key: Some("route-a".into()),
                managed_epoch: None,
                generation: None,
                exit_ip: Some("198.51.100.10".into()),
                exit_country: Some("US".into()),
                reason: "contradictory ok+unavailable".into(),
            },
            Event::VpnReport {
                ok: true,
                retryable: false,
                exit_unavailable: false,
                transport_failure: false,
                device: Some("utun4".into()),
                route_key: Some("route-a".into()),
                managed_epoch: None,
                generation: None,
                exit_ip: Some("".into()),
                exit_country: Some("US".into()),
                reason: "empty exit ip".into(),
            },
            Event::VpnReport {
                ok: true,
                retryable: false,
                exit_unavailable: false,
                transport_failure: false,
                device: None,
                route_key: Some("route-a".into()),
                managed_epoch: None,
                generation: None,
                exit_ip: Some("198.51.100.10".into()),
                exit_country: Some("US".into()),
                reason: "missing device".into(),
            },
            Event::VpnReport {
                ok: true,
                retryable: false,
                exit_unavailable: false,
                transport_failure: false,
                device: Some("utun4".into()),
                route_key: None,
                managed_epoch: None,
                generation: None,
                exit_ip: Some("198.51.100.10".into()),
                exit_country: Some("US".into()),
                reason: "missing route".into(),
            },
        ] {
            let mut e = boot_external(1000.0);
            let s = e.step(1001.0, ev);
            assert!(!s.permitted);
            assert!(!s.vpn_current);
            assert!(s.generation_changed);
            assert!(s.connections_closed);
        }

        // 7. Partial ok=true ProxyProbeResult with route_key: None fails closed
        let mut e7 = boot_external(1000.0);
        e7.step(1001.0, probe_start());
        let missing_rk = e7.step(
            1001.1,
            Event::ProxyProbeResult {
                ok: true,
                generation: None,
                route_key: None,
                error_kind: None,
                timed_out: false,
                http_status: Some(200),
                elapsed_ms: Some(15),
                is_retry: false,
                cycle_timed_out: false,
                detail: None,
            },
        );
        assert!(!missing_rk.permitted);
        assert!(missing_rk.generation_changed);
        assert!(missing_rk.connections_closed);

        // 8. audit_pause timeout advances audit_stamp past pause.checked so delayed pre-incident ok sample fails closed;
        // strictly-past pause timer fires before clean AuditSample at 1001.25;
        // read-only snapshot_ns / stream_action_ns at pause.deadline returns Close (not Pause).
        let mut e8 = boot_external(1000.0);
        e8.step(1001.0, audit_recheck_ps(1001.0));
        assert_eq!(e8.stream_action_ns(secs_to_ns(1001.199).unwrap()), StreamAction::Pause);
        assert_eq!(e8.stream_action_ns(secs_to_ns(1001.200).unwrap()), StreamAction::Close);
        assert!(!e8.snapshot_ns(secs_to_ns(1001.200).unwrap()).audit_paused);
        e8.step(1001.2, Event::Tick); // expires pause, advances audit_stamp to 1001.0
        let pre_incident = e8.step(1001.25, audit_ok(1000.5));
        assert!(!pre_incident.audit_current, "delayed pre-incident ok sample must be rejected");
        let fresh_after_pause = e8.step(1001.30, audit_ok(1001.30));
        assert!(fresh_after_pause.audit_current);

        // Strictly-past pause deadline before clean AuditSample (asyncio call_later parity)
        let mut e8b = boot_external(1000.0);
        e8b.step(1001.0, audit_recheck_ps(1001.0)); // deadline 1001.2
        let past_dl = e8b.step(1001.25, audit_ok(1001.25));
        assert!(!past_dl.permitted);
        assert!(!past_dl.ready);
        assert!(past_dl.audit_current, "timer fired at 1001.2, fresh 1001.25 sample re-enables firewall_ok");
        assert!(past_dl.generation_changed);
        assert!(past_dl.connections_closed);

        // 9. Stale VpnReport resets good=0; contradictory ok+recheck_ps fails closed; santa_ok not latched on bad sample
        let mut e9 = boot_external(1000.0);
        e9.step(1001.0, Event::ManualSet { blocked: true });
        e9.step(1001.1, Event::ManualSet { blocked: false });
        e9.step(1001.2, probe_start());
        e9.step(1001.2, probe_ok("route-a", None));
        assert_eq!(e9.good(), 1);
        e9.step(
            1001.25,
            Event::VpnReport {
                ok: true,
                retryable: false,
                exit_unavailable: false,
                transport_failure: false,
                device: Some("utun4".into()),
                route_key: Some("route-a".into()),
                managed_epoch: None,
                generation: Some(0), // stale gen
                exit_ip: Some("198.51.100.10".into()),
                exit_country: Some("US".into()),
                reason: "stale".into(),
            },
        );
        assert_eq!(e9.good(), 0, "stale vpn_report must reset good=0 per guard.py:1488-1491");

        let mut e10 = boot_external(1000.0);
        let contra_audit = e10.step(
            1001.0,
            Event::AuditSample {
                ok: true,
                checked: 1001.0,
                count: 1,
                recheck_ps: true,
                reason: None,
                channel_closed: false,
                santa_ok: Some(true),
            },
        );
        assert!(!contra_audit.permitted);
        assert!(!contra_audit.audit_current);
        assert!(contra_audit.connections_closed);
        assert_ne!(e10.santa_ok, Some(true), "bad sample must never latch santa_ok=true");

        // 10. Invalid device name & empty managed_epoch fail closed; strict_vpn_fencing enforces tags
        let mut e11 = PolicyEngine::default();
        e11.step(1000.0, audit_ok(1000.0));
        let bad_dev = e11.step(1000.0, tun_ext_ok("en0"));
        assert!(!bad_dev.tun_current);
        let mut e12 = PolicyEngine::new(PolicyConfig::for_mode(Mode::Managed));
        e12.step(1000.0, audit_ok(1000.0));
        let empty_ep = e12.step(1000.0, tun_managed_ok("   "));
        assert!(!empty_ep.tun_current);
        let mut cfg_strict = PolicyConfig::default();
        cfg_strict.strict_vpn_fencing = true;
        let mut e13 = PolicyEngine::new(cfg_strict);
        e13.step(1000.0, audit_ok(1000.0));
        e13.step(1000.0, tun_ext_ok("utun4"));
        let untagged = e13.step(1000.1, vpn_ok("utun4", "route-a")); // generation: None
        assert!(!untagged.vpn_current, "strict_vpn_fencing must reject untagged VpnReport");

        // 11. RouteChange with require_vpn=false && good=1 invalidates good & bumps generation
        let mut cfg_novpn = PolicyConfig::default();
        cfg_novpn.require_vpn = false;
        let mut e14 = PolicyEngine::new(cfg_novpn);
        e14.step(1000.0, audit_ok(1000.0));
        e14.step(1000.0, tun_ext_ok("utun4"));
        e14.step(1000.25, probe_start());
        e14.step(1000.25, probe_ok("route-a", None));
        assert_eq!(e14.good(), 1);
        let rc = e14.step(
            1000.3,
            Event::RouteChange {
                route_key: None,
                digest_changed: true,
                automatic: false,
                reason: None,
            },
        );
        assert!(rc.generation_changed);
        assert_eq!(e14.good(), 0);

        // 12. DnsDiagnostic is purely observational and never grants leases; RecheckPool respects 30s cooldown
        let mut cfg_pool = PolicyConfig::default();
        cfg_pool.route_pin = Some("pin-digest-v2".into());
        let mut e15 = PolicyEngine::new(cfg_pool);
        e15.step(1000.0, audit_ok(1000.0));
        e15.step(1000.0, tun_ext_ok("utun4"));
        let diag = e15.step(
            1000.1,
            Event::DnsDiagnostic {
                sources_ok: 4,
                sources_total: 4,
                warning: false,
                detail: Some("public resolvers".into()),
            },
        );
        assert!(!diag.permitted);
        assert!(!diag.vpn_current);
        assert!(!diag.generation_changed);
        let rp1 = e15.step(1000.2, Event::RecheckPool { route_view_present: true });
        assert!(rp1.generation_changed, "eligible recheck_pool bumps generation");
        let rp2 = e15.step(1030.199, Event::RecheckPool { route_view_present: true });
        assert!(!rp2.generation_changed, "29.999s cooldown must refuse recheck_pool");
        e15.step(1029.5, audit_ok(1029.5));
        e15.step(1029.5, tun_ext_ok("utun4"));
        let rp3 = e15.step(1030.2, Event::RecheckPool { route_view_present: true });
        assert!(rp3.generation_changed, "exact 30.000s cooldown allows recheck_pool");

        // 13. Offline TUN expiry while vpn_ok=true bumps generation to fence stale in-flight probes
        let mut e16 = PolicyEngine::default();
        e16.step(1000.0, audit_ok(1000.0));
        e16.step(1000.0, tun_ext_ok("utun4"));
        e16.step(1000.1, vpn_ok("utun4", "route-a")); // gen 0, ready=false, vpn_ok=true
        e16.step(1002.1, audit_ok(1002.1));
        let tun_re = e16.step(1002.1, tun_ext_ok("utun4")); // TUN expired at 1002.0 -> must bump gen 0->1
        assert!(tun_re.generation_changed, "offline TUN expiry with active VPN must fence stale probes");
        assert_eq!(tun_re.generation, 1);
        let stale_vpn = e16.step(
            1002.2,
            Event::VpnReport {
                ok: true,
                retryable: false,
                exit_unavailable: false,
                transport_failure: false,
                device: Some("utun4".into()),
                route_key: Some("route-a".into()),
                managed_epoch: None,
                generation: Some(0),
                exit_ip: Some("198.51.100.10".into()),
                exit_country: Some("US".into()),
                reason: "stale gen-0 vpn".into(),
            },
        );
        assert!(!stale_vpn.vpn_current, "stale gen-0 VpnReport must be rejected after offline TUN expiry");
    }

    #[test]
    fn route_tun_device_and_managed_epoch_revocations() {
        // TUN device change (utun4 -> utun5) immediately revokes VPN, bumps gen, closes
        let mut e_tun = boot_external(1000.0);
        let chg = e_tun.step(1001.0, tun_ext_ok("utun5"));
        assert!(!chg.permitted);
        assert!(!chg.ready);
        assert!(chg.tun_current);
        assert!(!chg.vpn_current);
        assert!(chg.generation_changed);
        assert!(chg.connections_closed);

        // Route change revokes VPN context, bumps gen, closes
        let mut e_route = boot_external(1000.0);
        let r_same = e_route.step(
            1001.0,
            Event::RouteChange {
                route_key: Some("route-a".into()),
                digest_changed: false,
                automatic: true,
                reason: None,
            },
        );
        assert!(r_same.permitted);
        assert!(!r_same.generation_changed);

        let r_diff = e_route.step(
            1001.25,
            Event::RouteChange {
                route_key: Some("route-b".into()),
                digest_changed: false,
                automatic: true,
                reason: None,
            },
        );
        assert!(!r_diff.permitted);
        assert!(!r_diff.vpn_current);
        assert!(r_diff.generation_changed);
        assert!(r_diff.connections_closed);

        // Digest change with same route name also revokes
        let mut e_dig = boot_external(1000.0);
        let d_chg = e_dig.step(
            1001.0,
            Event::RouteChange {
                route_key: Some("route-a".into()),
                digest_changed: true,
                automatic: true,
                reason: None,
            },
        );
        assert!(!d_chg.permitted);
        assert!(d_chg.generation_changed);
        assert!(d_chg.connections_closed);

        // Managed epoch change revokes permitted immediately; tun_update blocks & closes
        let mut e_mgd = boot_managed(1000.0, "first");
        let ep = e_mgd.step(
            1001.0,
            Event::ManagedEpochChange {
                epoch: Some("second".into()),
                filter_error: false,
                reason: None,
            },
        );
        assert!(!ep.permitted);
        assert!(ep.ready);
        assert_eq!(ep.stream_action(), StreamAction::Close);

        let tun2 = e_mgd.step(1001.25, tun_managed_ok("second"));
        assert!(!tun2.permitted);
        assert!(!tun2.ready);
        assert!(!tun2.vpn_current);
        assert!(tun2.generation_changed);
        assert!(tun2.connections_closed);

        // Managed filter_error immediately blocks & closes
        let mut e_filt = boot_managed(1000.0, "first");
        let fe = e_filt.step(
            1001.0,
            Event::ManagedEpochChange {
                epoch: Some("first".into()),
                filter_error: true,
                reason: Some("filter error".into()),
            },
        );
        assert!(!fe.permitted);
        assert!(!fe.ready);
        assert!(fe.generation_changed);
        assert!(fe.connections_closed);
    }

    #[test]
    fn non_monotonic_future_and_malformed_timestamps_fail_closed() {
        let mut engine = boot_external(1000.0);
        engine.step(1000.75, audit_ok(1000.75));
        // Equal timestamp fails closed
        let eq = engine.step(1001.0, audit_ok(1000.75));
        assert!(!eq.permitted);
        assert!(!eq.audit_current);
        assert!(eq.generation_changed);
        assert!(eq.connections_closed);

        // Earlier timestamp also stays blocked
        let earlier = engine.step(1001.25, audit_ok(1000.5));
        assert!(!earlier.permitted);
        assert!(!earlier.audit_current);

        // Future audit timestamp fails closed
        let mut e2 = boot_external(1000.0);
        let fut = e2.step(1001.0, audit_ok(1001.25));
        assert!(!fut.permitted);
        assert!(!fut.audit_current);
        assert!(fut.generation_changed);
        assert!(fut.connections_closed);

        // NaN / negative / infinite virtual clock timestamp fails closed cleanly
        for bad_t in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
            let mut e = boot_external(1000.0);
            let s = e.step(bad_t, Event::Tick);
            assert!(!s.permitted);
            assert!(!s.ready);
            assert!(s.generation_changed);
            assert!(s.connections_closed);
        }

        // Negative process count and channel_closed fail closed
        let mut e3 = boot_external(1000.0);
        let neg = e3.step(
            1001.0,
            Event::AuditSample {
                ok: true,
                checked: 1001.0,
                count: -1,
                recheck_ps: false,
                reason: None,
                channel_closed: false,
                santa_ok: None,
            },
        );
        assert!(!neg.permitted);
        assert!(!neg.audit_current);
        assert!(neg.connections_closed);

        let mut e4 = boot_external(1000.0);
        let eof = e4.step(
            1001.0,
            Event::AuditSample {
                ok: false,
                checked: 1001.0,
                count: 0,
                recheck_ps: false,
                reason: Some("eof".into()),
                channel_closed: true,
                santa_ok: None,
            },
        );
        assert!(!eof.permitted);
        assert!(!eof.audit_current);
        assert!(eof.connections_closed);
    }

    #[test]
    fn late_probe_result_at_exact_deadline_without_tick_fails_closed() {
        let mut engine = boot_external(1000.0);
        for &t in &[1001.75, 1003.5, 1005.25] {
            engine.step(t, audit_ok(t));
            engine.step(t, tun_ext_ok("utun4"));
        }
        engine.step(1005.25, probe_start()); // probe_deadline = 1020.25
        for &t in &[1007.0, 1008.75, 1010.5, 1012.25, 1014.0, 1015.75, 1017.5, 1019.25] {
            engine.step(t, audit_ok(t));
            engine.step(t, tun_ext_ok("utun4"));
        }
        // Without a Tick at 1020.25, an ok=true probe result arriving AT exact deadline 1020.25 must fail closed.
        let at_dl = engine.step(1020.25, probe_ok("route-a", None));
        assert!(!at_dl.permitted);
        assert!(!at_dl.ready);
        assert!(!at_dl.proxy_current);
        assert!(at_dl.generation_changed);
        assert!(at_dl.connections_closed);
    }

    #[test]
    fn contradictory_vpn_report_device_mismatch_and_route_validation_failures() {
        // Contradictory ok=true & retryable=true fails closed
        let mut e1 = boot_external(1000.0);
        let bad_vpn = e1.step(
            1001.0,
            Event::VpnReport {
                ok: true,
                retryable: true,
                exit_unavailable: false,
                transport_failure: false,
                device: Some("utun4".into()),
                route_key: Some("route-a".into()),
                managed_epoch: None,
                generation: None,
                exit_ip: None,
                exit_country: None,
                reason: "contradiction".into(),
            },
        );
        assert!(!bad_vpn.permitted);
        assert!(!bad_vpn.vpn_current);
        assert!(bad_vpn.generation_changed);
        assert!(bad_vpn.connections_closed);

        // Device mismatch on VPN report does not grant VPN lease
        let mut e2 = PolicyEngine::default();
        e2.step(1000.0, audit_ok(1000.0));
        e2.step(1000.0, tun_ext_ok("utun4"));
        let wrong_dev = e2.step(1000.25, vpn_ok("utun9", "route-a"));
        assert!(!wrong_dev.vpn_current);

        // Route validation failure (route_key=None) and automatic=false both revoke
        let mut e3 = boot_external(1000.0);
        let r_err = e3.step(
            1001.0,
            Event::RouteChange {
                route_key: None,
                digest_changed: false,
                automatic: true,
                reason: Some("bad entry".into()),
            },
        );
        assert!(!r_err.permitted);
        assert!(r_err.generation_changed);
        assert!(r_err.connections_closed);

        let mut e4 = boot_external(1000.0);
        let r_fixed = e4.step(
            1001.0,
            Event::RouteChange {
                route_key: Some("route-a".into()),
                digest_changed: false,
                automatic: false,
                reason: None,
            },
        );
        assert!(!r_fixed.permitted);
        assert!(r_fixed.generation_changed);
        assert!(r_fixed.connections_closed);
    }

    #[test]
    fn replay_fixture_helper_close_and_next_deadline() {
        let fixture = ReplayFixture {
            schema_version: 1,
            name: "inline_replay".into(),
            description: "basic replay_fixture smoke".into(),
            config: PolicyConfig::default(),
            events: vec![
                TimedEvent { seq: Some(0), t: 1000.0, event: audit_ok(1000.0) },
                TimedEvent { seq: Some(1), t: 1000.0, event: tun_ext_ok("utun4") },
                TimedEvent { seq: Some(2), t: 1000.0, event: vpn_ok("utun4", "route-a") },
                TimedEvent { seq: Some(3), t: 1000.25, event: probe_start() },
                TimedEvent { seq: Some(4), t: 1000.25, event: probe_ok("route-a", None) },
                TimedEvent { seq: Some(5), t: 1000.5, event: probe_start() },
                TimedEvent { seq: Some(6), t: 1000.5, event: probe_ok("route-a", None) },
            ],
        };
        let outputs = PolicyEngine::replay_fixture(&fixture);
        assert_eq!(outputs.len(), 7);
        assert!(!outputs[4].snapshot.permitted);
        assert!(outputs[6].snapshot.permitted);
        assert_eq!(outputs[6].seq, Some(6));

        // next_deadline_ns returns earliest active lease (TUN at 1002.0s)
        let mut engine = boot_external(1000.0);
        assert_eq!(engine.next_deadline_ns(), secs_to_ns(1002.0));
        // During audit_pause at 1001.0, pause deadline (1001.2s) becomes earliest
        engine.step(1001.0, audit_recheck_ps(1001.0));
        assert_eq!(engine.next_deadline_ns(), secs_to_ns(1001.2));

        // close() permanently closes gateway
        let closed = engine.close(secs_to_ns(1001.1).unwrap());
        assert!(!closed.permitted);
        assert!(!closed.ready);
        assert!(closed.generation_changed);
        assert!(closed.connections_closed);
        assert!(engine.closed());
        let after_close = engine.step(1001.2, audit_ok(1001.2));
        assert!(!after_close.permitted);
        assert!(!after_close.generation_changed);

        // can_recheck_pool_ns respects offline external + route_pin + santa guards
        let mut cfg = PolicyConfig::default();
        cfg.route_pin = Some("pin-sha256".into());
        cfg.santa_required = true;
        let mut e_pool = PolicyEngine::new(cfg);
        e_pool.step(
            1000.0,
            Event::AuditSample {
                ok: true,
                checked: 1000.0,
                count: 1,
                recheck_ps: false,
                reason: None,
                channel_closed: false,
                santa_ok: Some(false),
            },
        );
        e_pool.step(1000.0, tun_ext_ok("utun4"));
        assert!(!e_pool.can_recheck_pool_ns(secs_to_ns(1000.5).unwrap()));
        e_pool.step(
            1000.5,
            Event::AuditSample {
                ok: true,
                checked: 1000.5,
                count: 1,
                recheck_ps: false,
                reason: None,
                channel_closed: false,
                santa_ok: Some(true),
            },
        );
        assert!(e_pool.can_recheck_pool_ns(secs_to_ns(1000.5).unwrap()));
    }

    // -----------------------------------------------------------------------
    // Full Replay Verification Against All 37 Canonical JSON Fixture Scenarios
    // -----------------------------------------------------------------------

    #[derive(serde::Deserialize)]
    struct FixtureSuite {
        scenarios: Vec<FixtureScenario>,
    }

    #[derive(serde::Deserialize)]
    struct FixtureScenario {
        id: String,
        mode: Mode,
        initial: FixtureInitial,
        steps: Vec<FixtureStep>,
    }

    #[derive(serde::Deserialize)]
    #[serde(default)]
    struct FixtureInitial {
        manual: bool,
        require_tun: bool,
        require_vpn: bool,
        require_audit: bool,
        santa_required: bool,
        route_pin: Option<String>,
    }

    impl Default for FixtureInitial {
        fn default() -> Self {
            Self {
                manual: false,
                require_tun: true,
                require_vpn: true,
                require_audit: true,
                santa_required: false,
                route_pin: None,
            }
        }
    }

    #[derive(serde::Deserialize)]
    struct FixtureStep {
        t: f64,
        event: String,
        payload: serde_json::Value,
        expect: FixtureExpect,
    }

    #[derive(serde::Deserialize, Debug, PartialEq, Eq)]
    struct FixtureExpect {
        permitted: bool,
        ready: bool,
        manual: bool,
        audit_paused: bool,
        tun_current: bool,
        vpn_current: bool,
        proxy_current: bool,
        audit_current: bool,
        generation_changed: bool,
        connections_closed: bool,
        #[serde(default)]
        generation: Option<u64>,
        #[serde(default)]
        reason: Option<String>,
    }

    fn convert_fixture_event(
        event_name: &str,
        payload: &serde_json::Value,
        last_digest: &mut Option<String>,
    ) -> Event {
        match event_name {
            "tick" => Event::Tick,
            "audit_sample" => Event::AuditSample {
                ok: payload["ok"].as_bool().unwrap(),
                checked: payload["checked"].as_f64().unwrap(),
                count: payload["count"].as_i64().unwrap_or(0),
                recheck_ps: payload["recheck_ps"].as_bool().unwrap_or(false),
                reason: payload["reason"].as_str().map(str::to_string),
                channel_closed: payload["channel_closed"].as_bool().unwrap_or(false),
                santa_ok: payload["santa_ok"].as_bool(),
            },
            "tun_update" => Event::TunUpdate {
                ok: payload["ok"].as_bool().unwrap(),
                device: payload["device"].as_str().unwrap_or("").to_string(),
                reason: payload["reason"].as_str().unwrap_or("").to_string(),
                managed_epoch: payload["managed_epoch"].as_str().map(str::to_string),
            },
            "vpn_report" => {
                let mut ok = payload["ok"].as_bool().unwrap();
                let is_unsafe = payload["unsafe"].as_bool().unwrap_or(false);
                let retryable = payload["retryable"].as_bool().unwrap_or(false);
                let failed_checks: Vec<&str> = payload["failed_checks"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                let checks_count = payload["checks_count"].as_u64();
                let malformed_checks = checks_count.is_some_and(|n| n != 5)
                    || failed_checks.iter().any(|k| *k != "exit")
                    || (ok && !failed_checks.is_empty());
                let mut exit_unavailable = payload["exit_unavailable"]
                    .as_bool()
                    .unwrap_or(retryable && !is_unsafe && !malformed_checks);
                if malformed_checks {
                    ok = false;
                    exit_unavailable = false;
                }
                Event::VpnReport {
                    ok,
                    retryable,
                    exit_unavailable,
                    transport_failure: payload["transport_failure"].as_bool().unwrap_or(false),
                    device: payload["device"].as_str().map(str::to_string),
                    route_key: payload["route_key"]
                        .as_str()
                        .or_else(|| payload["route"].as_str())
                        .map(str::to_string),
                    managed_epoch: payload["managed_epoch"].as_str().map(str::to_string),
                    generation: payload["generation"].as_u64(),
                    exit_ip: payload["exit_ip"].as_str().map(str::to_string),
                    exit_country: payload["exit_country"].as_str().map(str::to_string),
                    reason: payload["reason"].as_str().unwrap_or("").to_string(),
                }
            }
            "proxy_probe_start" => Event::ProxyProbeStart {
                generation: payload["generation"].as_u64(),
                route_key: payload["route_key"]
                    .as_str()
                    .or_else(|| payload["route"].as_str())
                    .map(str::to_string),
                retry: payload["retry"].as_bool().unwrap_or(false),
            },
            "proxy_probe_result" => {
                let ok = payload["ok"].as_bool().unwrap();
                let retryable = payload["retryable"].as_bool().unwrap_or(false);
                let timed_out = payload["timed_out"].as_bool().unwrap_or(retryable);
                let error_kind = match payload.get("error_kind") {
                    None => {
                        if !ok && retryable {
                            Some(ProbeErrorKind::TlsTimeout)
                        } else if !ok {
                            Some(ProbeErrorKind::LocalProxyConnect)
                        } else {
                            None
                        }
                    }
                    Some(serde_json::Value::Null) => None,
                    Some(v) => Some(serde_json::from_value::<ProbeErrorKind>(v.clone()).unwrap()),
                };
                let http_status = match payload.get("http_status") {
                    None if ok => Some(200),
                    None | Some(serde_json::Value::Null) => None,
                    Some(v) => v.as_u64().map(|n| n as u16),
                };
                Event::ProxyProbeResult {
                    ok,
                    generation: payload["generation"].as_u64(),
                    route_key: payload["route_key"]
                        .as_str()
                        .or_else(|| payload["route"].as_str())
                        .map(str::to_string),
                    error_kind,
                    timed_out,
                    http_status,
                    elapsed_ms: payload["elapsed_ms"].as_u64(),
                    is_retry: payload["is_retry"].as_bool().unwrap_or(false),
                    cycle_timed_out: payload["cycle_timed_out"].as_bool().unwrap_or(false),
                    detail: payload["detail"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .or_else(|| payload["reason"].as_str().filter(|s| !s.is_empty()))
                        .map(str::to_string),
                }
            }
            "manual_set" => Event::ManualSet {
                blocked: payload["blocked"].as_bool().unwrap(),
            },
            "route_change" => {
                let ok = payload["ok"].as_bool().unwrap_or(true);
                let route = payload["route_key"]
                    .as_str()
                    .or_else(|| payload["route"].as_str())
                    .map(str::to_string);
                let digest = payload["digest"].as_str().map(str::to_string);
                let computed_changed = match (&*last_digest, &digest) {
                    (Some(prev), Some(curr)) => prev != curr,
                    _ => false,
                };
                if digest.is_some() {
                    *last_digest = digest;
                }
                Event::RouteChange {
                    route_key: if ok { route } else { None },
                    digest_changed: payload["digest_changed"]
                        .as_bool()
                        .unwrap_or(computed_changed),
                    automatic: payload["automatic"].as_bool().unwrap_or(true),
                    reason: payload["reason"].as_str().map(str::to_string),
                }
            }
            "managed_epoch_change" => Event::ManagedEpochChange {
                epoch: payload["epoch"].as_str().map(str::to_string),
                filter_error: payload["filter_error"].as_bool().unwrap_or(false),
                reason: payload["reason"].as_str().map(str::to_string),
            },
            "recheck_pool" => Event::RecheckPool {
                route_view_present: payload["route_view_present"].as_bool().unwrap_or(true),
            },
            "dns_diagnostic" => Event::DnsDiagnostic {
                sources_ok: payload["sources_ok"].as_u64().unwrap_or(0) as u8,
                sources_total: payload["sources_total"].as_u64().unwrap_or(4) as u8,
                warning: payload["warning"].as_bool().unwrap_or(false),
                detail: payload["detail"].as_str().map(str::to_string),
            },
            other => panic!("unknown fixture event type: {}", other),
        }
    }

    #[test]
    fn replay_all_canonical_gateway_fixtures_zero_diff() {
        let fixtures_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../tests/fixtures/gateway");
        let mut paths: Vec<_> = std::fs::read_dir(&fixtures_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        paths.sort();
        assert!(paths.len() >= 3, "expected at least 3 fixture files");
        let mut total_scenarios = 0usize;
        let mut total_steps = 0usize;

        for path in paths {
            let file = path.file_name().unwrap().to_string_lossy().to_string();
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
            let suite: FixtureSuite = serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("failed to parse {}: {}", path.display(), e));

            for scenario in suite.scenarios {
                total_scenarios += 1;
                let mut config = PolicyConfig::for_mode(scenario.mode);
                config.manual_at_startup = scenario.initial.manual;
                config.require_tun = scenario.initial.require_tun;
                config.require_vpn = scenario.initial.require_vpn;
                config.require_audit = scenario.initial.require_audit;
                config.santa_required = scenario.initial.santa_required;
                config.route_pin = scenario.initial.route_pin.clone();

                let mut engine = PolicyEngine::new(config);
                let mut last_digest: Option<String> = None;

                for (idx, step) in scenario.steps.iter().enumerate() {
                    total_steps += 1;
                    let ev = convert_fixture_event(&step.event, &step.payload, &mut last_digest);
                    let got = engine.step(step.t, ev);
                    let actual = FixtureExpect {
                        permitted: got.permitted,
                        ready: got.ready,
                        manual: got.manual,
                        audit_paused: got.audit_paused,
                        tun_current: got.tun_current,
                        vpn_current: got.vpn_current,
                        proxy_current: got.proxy_current,
                        audit_current: got.audit_current,
                        generation_changed: got.generation_changed,
                        connections_closed: got.connections_closed,
                        generation: step.expect.generation.map(|_| got.generation),
                        reason: step.expect.reason.as_ref().map(|_| got.reason.clone()),
                    };
                    assert_eq!(
                        actual, step.expect,
                        "mismatch in {} :: {} step {} (t={}, event={}, payload={})",
                        file, scenario.id, idx, step.t, step.event, step.payload
                    );
                }
            }
        }

        assert!(total_scenarios >= 37, "expected >= 37 scenarios, got {}", total_scenarios);
        assert!(total_steps > 700, "expected full step coverage, got {}", total_steps);
    }
}

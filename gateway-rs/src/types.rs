//! Shared serializable types, exact lease constants, canonical replay event schema,
//! and probe error classification used across `policy`, `digest`, `ipc`, and `main`.
//!
//! All lease durations and thresholds mirror Claude Monitor 0.6.2 (`Sources/guard.py`,
//! `Sources/firewall_watch.py`, `Sources/vpn_check.py`, `Sources/health_probe.py`,
//! `Sources/managed_mihomo.py`) and the 0.7.0 M1 state-machine specification.

use serde::{Deserialize, Serialize};
use std::fmt;

// ---------------------------------------------------------------------------
// Exact Monotonic Time & Lease Constants
// ---------------------------------------------------------------------------

/// Integer monotonic timestamp or duration in nanoseconds.
///
/// Using exact integer nanoseconds internally avoids IEEE-754 binary64 rounding
/// drift at non-integer bases (e.g. `1000.3 - 1000.1 < 0.20` in floating point).
pub type MonotonicNs = u64;

/// Nanoseconds per millisecond.
pub const NS_PER_MS: u64 = 1_000_000;

/// Nanoseconds per second.
pub const NS_PER_SEC: u64 = 1_000_000_000;

/// Dedicated local proxy listener port in External Clash Verge Rev TUN mode.
pub const EXTERNAL_UPSTREAM_PORT: u16 = 7893;

/// Dedicated local proxy listener port in Built-in Managed Mihomo App-Scope mode.
pub const MANAGED_UPSTREAM_PORT: u16 = 17893;

/// Sentinel device identifier used when operating in Built-in App-Scope mode.
pub const APP_SCOPE: &str = "app-only";

/// TUN / app-scope status lease in seconds (`guard.py::TUN_LEASE`). Strict `<`.
pub const TUN_LEASE: f64 = 2.0;

/// PF + process-tree audit sample lease in seconds (`firewall_watch.py::LEASE`).
/// Valid iff `0 <= now - checked < AUDIT_LEASE`.
pub const AUDIT_LEASE: f64 = 2.5;

/// Maximum bounded pause duration in seconds for transient `/bin/ps` recheck
/// (`firewall_watch.py::RECHECK_LIMIT`). Strict `<`.
pub const RECHECK_LIMIT: f64 = 0.20;

/// VPN / exit verification lease in seconds (`vpn_check.py::LEASE`). Strict `<`.
pub const VPN_LEASE: f64 = 45.0;

/// Base HTTPS proxy health lease in seconds (`guard.py::PROXY_LEASE`). Strict `<`.
pub const PROXY_LEASE: f64 = 9.0;

/// Total outer probe-cycle budget in seconds for External TUN mode
/// (`2 * (ENTRY_PROBE_TIMEOUT + rpc_timeout(7893)) + 1 = 2 * (2.0 + 5.0) + 1 = 15.0`).
pub const PROBE_CYCLE_BUDGET: f64 = 15.0;

/// Total outer probe-cycle budget in seconds for Built-in Managed Mihomo mode
/// (`2 * (ENTRY_PROBE_TIMEOUT + rpc_timeout(17893)) + 1 = 2 * (2.0 + 9.0) + 1 = 23.0`).
pub const MANAGED_PROBE_CYCLE_BUDGET: f64 = 23.0;

/// Maximum consecutive retryable exit-unavailable attempts before exhausting
/// (`vpn_check.py::MAX_ATTEMPTS`). Exhausts at `attempts >= MAX_EXIT_ATTEMPTS`.
pub const MAX_EXIT_ATTEMPTS: u32 = 2;

/// Continuous PF/process audit sampling cadence in seconds (`firewall_watch.py::INTERVAL`).
pub const AUDIT_INTERVAL: f64 = 0.75;

/// Time reserved to wait for transient `/bin/ps` exit before resampling (`firewall_watch.py::EXIT_WAIT_LIMIT`).
pub const EXIT_WAIT_LIMIT: f64 = 0.12;

/// Periodic VPN check cadence in seconds (`vpn_check.py::INTERVAL`).
pub const VPN_INTERVAL: f64 = 8.0;

/// Retryable exit-unavailable VPN retry interval in seconds (`vpn_check.py::RETRY_INTERVAL`).
pub const VPN_RETRY_INTERVAL: f64 = 1.0;

/// VPN RPC subprocess exchange timeout in seconds (`vpn_check.py::RPC_TIMEOUT`).
pub const VPN_RPC_TIMEOUT: f64 = 13.0;

/// Dedicated upstream entry/route probe timeout in seconds (`guard.py::ENTRY_PROBE_TIMEOUT`).
pub const ENTRY_PROBE_TIMEOUT: f64 = 2.0;

/// Health RPC timeout in seconds for External TUN mode (`health_probe.py::rpc_timeout(7893)`).
pub const HEALTH_RPC_TIMEOUT_EXTERNAL: f64 = 5.0;

/// Health RPC timeout in seconds for Built-in Managed mode (`health_probe.py::rpc_timeout(17893)`).
pub const HEALTH_RPC_TIMEOUT_MANAGED: f64 = 9.0;

/// Managed Mihomo generation/epoch file freshness lease in seconds (`managed_mihomo.py::generation() < 3`).
pub const MANAGED_GENERATION_LEASE: f64 = 3.0;

/// Maximum time a queued pending client waits for recovery in seconds (`guard.py::RECOVERY_WAIT`).
pub const RECOVERY_WAIT: f64 = 120.0;

/// Minimum cooldown in seconds between failover `recheck_pool` runs (`guard.py::Application.recheck_pool`).
pub const RECHECK_POOL_COOLDOWN: f64 = 30.0;

/// Maximum queued pending client connections while offline (`guard.py::MAX_PENDING`).
pub const MAX_PENDING: usize = 128;

/// Consecutive fresh HTTPS probe successes required to recover from offline state.
pub const RECOVERY_GOOD_THRESHOLD: u32 = 2;

// Exact integer nanosecond equivalents for deterministic state-machine comparisons.
pub const TUN_LEASE_NS: MonotonicNs = 2_000_000_000;
pub const AUDIT_INTERVAL_NS: MonotonicNs = 750_000_000;
pub const AUDIT_LEASE_NS: MonotonicNs = 2_500_000_000;
pub const RECHECK_LIMIT_NS: MonotonicNs = 200_000_000;
pub const EXIT_WAIT_LIMIT_NS: MonotonicNs = 120_000_000;
pub const VPN_LEASE_NS: MonotonicNs = 45_000_000_000;
pub const VPN_INTERVAL_NS: MonotonicNs = 8_000_000_000;
pub const VPN_RETRY_INTERVAL_NS: MonotonicNs = 1_000_000_000;
pub const VPN_RPC_TIMEOUT_NS: MonotonicNs = 13_000_000_000;
pub const PROXY_LEASE_NS: MonotonicNs = 9_000_000_000;
pub const ENTRY_PROBE_TIMEOUT_NS: MonotonicNs = 2_000_000_000;
pub const HEALTH_RPC_TIMEOUT_EXTERNAL_NS: MonotonicNs = 5_000_000_000;
pub const HEALTH_RPC_TIMEOUT_MANAGED_NS: MonotonicNs = 9_000_000_000;
pub const PROBE_CYCLE_BUDGET_NS: MonotonicNs = 15_000_000_000;
pub const MANAGED_PROBE_CYCLE_BUDGET_NS: MonotonicNs = 23_000_000_000;
pub const MANAGED_GENERATION_LEASE_NS: MonotonicNs = 3_000_000_000;
pub const RECOVERY_WAIT_NS: MonotonicNs = 120_000_000_000;
pub const RECHECK_POOL_COOLDOWN_NS: MonotonicNs = 30_000_000_000;

/// Convert a finite, non-negative monotonic timestamp or duration in seconds to
/// exact integer nanoseconds (`MonotonicNs`).
///
/// Returns `None` for `NaN`, infinite, negative, or overflowing values so policy
/// code always fails closed on malformed timestamps.
pub fn secs_to_ns(secs: f64) -> Option<MonotonicNs> {
    if !secs.is_finite() || secs < 0.0 {
        return None;
    }
    let scaled = (secs * (NS_PER_SEC as f64)).round();
    if !scaled.is_finite() || scaled < 0.0 || scaled >= (u64::MAX as f64) {
        return None;
    }
    Some(scaled as u64)
}

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Mode
// ---------------------------------------------------------------------------

/// Mutually exclusive upstream operating mode of the Claude Monitor gateway.
///
/// Switching between modes requires an explicit user choice, immediate fail-closed
/// revocation of prior evidence, and full re-verification against the new upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// External Clash Verge Rev TUN mode (`127.0.0.1:7893`, requires live `utunN`
    /// interface + auto-route + 5/5 VPN checks).
    #[default]
    #[serde(alias = "external_tun")]
    External,
    /// Built-in Managed Mihomo App-Scope mode (`127.0.0.1:17893`, `app-only` scope,
    /// PF group isolation, GLOBAL mode with TUN disabled, and fresh managed epoch).
    #[serde(alias = "builtin_app_scope")]
    Managed,
}

impl Mode {
    /// Returns the dedicated loopback upstream port for this mode.
    pub const fn upstream_port(self) -> u16 {
        match self {
            Self::External => EXTERNAL_UPSTREAM_PORT,
            Self::Managed => MANAGED_UPSTREAM_PORT,
        }
    }

    /// Returns `true` when operating in Built-in Managed Mihomo mode.
    pub const fn is_managed(self) -> bool {
        matches!(self, Self::Managed)
    }

    /// Returns the outer HTTPS health probe cycle budget in seconds.
    pub const fn probe_cycle_budget_secs(self) -> f64 {
        match self {
            Self::External => PROBE_CYCLE_BUDGET,
            Self::Managed => MANAGED_PROBE_CYCLE_BUDGET,
        }
    }

    /// Returns the outer HTTPS health probe cycle budget in exact integer nanoseconds.
    pub const fn probe_cycle_budget_ns(self) -> MonotonicNs {
        match self {
            Self::External => PROBE_CYCLE_BUDGET_NS,
            Self::Managed => MANAGED_PROBE_CYCLE_BUDGET_NS,
        }
    }

    /// Returns the per-request health worker RPC timeout in seconds.
    pub const fn health_rpc_timeout_secs(self) -> f64 {
        match self {
            Self::External => HEALTH_RPC_TIMEOUT_EXTERNAL,
            Self::Managed => HEALTH_RPC_TIMEOUT_MANAGED,
        }
    }

    /// Returns the per-request health worker RPC timeout in exact integer nanoseconds.
    pub const fn health_rpc_timeout_ns(self) -> MonotonicNs {
        match self {
            Self::External => HEALTH_RPC_TIMEOUT_EXTERNAL_NS,
            Self::Managed => HEALTH_RPC_TIMEOUT_MANAGED_NS,
        }
    }

    /// Canonical snake_case identifier for wire and log serialization.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::Managed => "managed",
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// PolicyConfig
// ---------------------------------------------------------------------------

/// Static configuration and lease parameters governing the pure policy state machine.
///
/// Defaults match Claude Monitor 0.6.2 exactly. Every field is `#[serde(default)]`
/// so canonical JSON fixtures can specify only the fields they override (e.g.
/// `{"mode": "managed"}`) while inheriting all exact lease constants.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    /// Active upstream mode (`external` or `managed`).
    pub mode: Mode,
    /// Optional explicit upstream port override. When `None`, derived strictly from
    /// `mode.upstream_port()` (`7893` for `External`, `17893` for `Managed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_port: Option<u16>,
    /// Whether active TUN (External) or App-Scope + GLOBAL (Managed) confirmation is required.
    pub require_tun: bool,
    /// Whether 5-check VPN / exit verification is required.
    pub require_vpn: bool,
    /// Whether continuous PF + process-tree audit heartbeats are required.
    pub require_audit: bool,
    /// Whether the persistent `manual-block` marker was present at startup.
    pub manual_at_startup: bool,
    /// Whether Santa launch-policy verification is required alongside PF audit.
    pub santa_required: bool,
    /// Optional trusted failover route pin (`Some("<64-hex>")`, `Some("invalid")`, or `None`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_pin: Option<String>,
    /// TUN / app-scope lease in seconds (default `2.0`).
    pub tun_lease: f64,
    /// PF + process-tree audit lease in seconds (default `2.5`).
    pub audit_lease: f64,
    /// Bounded `/bin/ps` recheck pause limit in seconds (default `0.20`).
    pub recheck_limit: f64,
    /// VPN / exit verification lease in seconds (default `45.0`).
    pub vpn_lease: f64,
    /// Base HTTPS proxy health lease in seconds (default `9.0`).
    pub proxy_lease: f64,
    /// External mode outer HTTPS probe cycle budget in seconds (default `15.0`).
    pub probe_cycle_budget: f64,
    /// Managed mode outer HTTPS probe cycle budget in seconds (default `23.0`).
    pub managed_probe_cycle_budget: f64,
    /// Maximum retryable exit-unavailable attempts before exhaustion (default `2`).
    pub max_exit_attempts: u32,
    /// Consecutive fresh HTTPS probe successes required for offline recovery (default `2`).
    pub recovery_good_threshold: u32,
    /// Cooldown in seconds between failover `recheck_pool` triggers (default `30.0`).
    pub recheck_pool_cooldown: f64,
    /// Managed Mihomo generation/epoch lease in seconds (default `3.0`).
    pub managed_generation_lease: f64,
    /// When `true` (recommended for production Rust callers), `Event::VpnReport` MUST carry
    /// an explicit `generation: Some(_)` (and `managed_epoch: Some(_)` in Managed mode);
    /// untagged reports are rejected fail-closed. Defaults to `false` for legacy replay fixtures.
    #[serde(default)]
    pub strict_vpn_fencing: bool,
}

impl PolicyConfig {
    /// Exact 0.6.2 / 0.7.0 lease constants mirrored as associated constants.
    pub const TUN_LEASE: f64 = TUN_LEASE;
    pub const AUDIT_LEASE: f64 = AUDIT_LEASE;
    pub const RECHECK_LIMIT: f64 = RECHECK_LIMIT;
    pub const VPN_LEASE: f64 = VPN_LEASE;
    pub const PROXY_LEASE: f64 = PROXY_LEASE;
    pub const PROBE_CYCLE_BUDGET: f64 = PROBE_CYCLE_BUDGET;
    pub const MANAGED_PROBE_CYCLE_BUDGET: f64 = MANAGED_PROBE_CYCLE_BUDGET;
    pub const MAX_EXIT_ATTEMPTS: u32 = MAX_EXIT_ATTEMPTS;

    pub const TUN_LEASE_NS: MonotonicNs = TUN_LEASE_NS;
    pub const AUDIT_LEASE_NS: MonotonicNs = AUDIT_LEASE_NS;
    pub const RECHECK_LIMIT_NS: MonotonicNs = RECHECK_LIMIT_NS;
    pub const VPN_LEASE_NS: MonotonicNs = VPN_LEASE_NS;
    pub const PROXY_LEASE_NS: MonotonicNs = PROXY_LEASE_NS;
    pub const PROBE_CYCLE_BUDGET_NS: MonotonicNs = PROBE_CYCLE_BUDGET_NS;
    pub const MANAGED_PROBE_CYCLE_BUDGET_NS: MonotonicNs = MANAGED_PROBE_CYCLE_BUDGET_NS;

    /// Construct a `PolicyConfig` for the given [`Mode`] with all exact 0.6.2 defaults.
    pub fn for_mode(mode: Mode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    /// Returns the effective dedicated upstream port (`7893` External, `17893` Managed,
    /// or explicit override if configured).
    pub fn effective_upstream_port(&self) -> u16 {
        self.upstream_port
            .unwrap_or_else(|| self.mode.upstream_port())
    }

    /// Returns the active outer HTTPS probe cycle budget in seconds for `self.mode`.
    pub fn effective_probe_cycle_budget(&self) -> f64 {
        match self.mode {
            Mode::External => self.probe_cycle_budget,
            Mode::Managed => self.managed_probe_cycle_budget,
        }
    }

    /// Returns `tun_lease` in exact integer nanoseconds (falls back to `0` on invalid value).
    pub fn tun_lease_ns(&self) -> MonotonicNs {
        secs_to_ns(self.tun_lease).unwrap_or(0)
    }

    /// Returns `audit_lease` in exact integer nanoseconds (falls back to `0` on invalid value).
    pub fn audit_lease_ns(&self) -> MonotonicNs {
        secs_to_ns(self.audit_lease).unwrap_or(0)
    }

    /// Returns `recheck_limit` in exact integer nanoseconds (falls back to `0` on invalid value).
    pub fn recheck_limit_ns(&self) -> MonotonicNs {
        secs_to_ns(self.recheck_limit).unwrap_or(0)
    }

    /// Returns `vpn_lease` in exact integer nanoseconds (falls back to `0` on invalid value).
    pub fn vpn_lease_ns(&self) -> MonotonicNs {
        secs_to_ns(self.vpn_lease).unwrap_or(0)
    }

    /// Returns `proxy_lease` in exact integer nanoseconds (falls back to `0` on invalid value).
    pub fn proxy_lease_ns(&self) -> MonotonicNs {
        secs_to_ns(self.proxy_lease).unwrap_or(0)
    }

    /// Returns `probe_cycle_budget` in exact integer nanoseconds (falls back to `0` on invalid value).
    pub fn probe_cycle_budget_ns(&self) -> MonotonicNs {
        secs_to_ns(self.probe_cycle_budget).unwrap_or(0)
    }

    /// Returns `managed_probe_cycle_budget` in exact integer nanoseconds (falls back to `0` on invalid value).
    pub fn managed_probe_cycle_budget_ns(&self) -> MonotonicNs {
        secs_to_ns(self.managed_probe_cycle_budget).unwrap_or(0)
    }

    /// Returns the active probe cycle budget for `self.mode` in exact integer nanoseconds.
    pub fn effective_probe_cycle_budget_ns(&self) -> MonotonicNs {
        secs_to_ns(self.effective_probe_cycle_budget()).unwrap_or(0)
    }

    /// Returns `recheck_pool_cooldown` in exact integer nanoseconds (falls back to `0` on invalid value).
    pub fn recheck_pool_cooldown_ns(&self) -> MonotonicNs {
        secs_to_ns(self.recheck_pool_cooldown).unwrap_or(0)
    }

    /// Returns `managed_generation_lease` in exact integer nanoseconds (falls back to `0` on invalid value).
    pub fn managed_generation_lease_ns(&self) -> MonotonicNs {
        secs_to_ns(self.managed_generation_lease).unwrap_or(0)
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            mode: Mode::External,
            upstream_port: None,
            require_tun: true,
            require_vpn: true,
            require_audit: true,
            manual_at_startup: false,
            santa_required: false,
            route_pin: None,
            tun_lease: TUN_LEASE,
            audit_lease: AUDIT_LEASE,
            recheck_limit: RECHECK_LIMIT,
            vpn_lease: VPN_LEASE,
            proxy_lease: PROXY_LEASE,
            probe_cycle_budget: PROBE_CYCLE_BUDGET,
            managed_probe_cycle_budget: MANAGED_PROBE_CYCLE_BUDGET,
            max_exit_attempts: MAX_EXIT_ATTEMPTS,
            recovery_good_threshold: RECOVERY_GOOD_THRESHOLD,
            recheck_pool_cooldown: RECHECK_POOL_COOLDOWN,
            managed_generation_lease: MANAGED_GENERATION_LEASE,
            strict_vpn_fencing: false,
        }
    }
}

// ---------------------------------------------------------------------------
// ProbeErrorKind (Migration Doc §2 Explicit Split)
// ---------------------------------------------------------------------------

/// Explicit HTTPS health probe failure classification per Migration Doc §2.
///
/// Replaces 0.6.2's coarse `timeout` / `connection` split so fault localization is
/// observable without widening retry eligibility: evidence-insufficient connection
/// failures MUST remain fail-closed (`is_retryable == false`), and retryability is
/// NEVER inferred from elapsed duration (e.g. "close to 5 seconds").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeErrorKind {
    /// Failed to establish TCP connection to the local dedicated upstream proxy
    /// (`127.0.0.1:7893` or `127.0.0.1:17893`). Non-retryable; fail closed immediately.
    LocalProxyConnect,
    /// HTTP `CONNECT` / SOCKS5 tunnel handshake through the upstream proxy failed
    /// or was rejected (e.g. `407`, `502`, premature proxy EOF). Non-retryable.
    TunnelEstablish,
    /// Explicit timeout during the TLS handshake with the probe target.
    /// Eligible for the single bounded retry when permitted at cycle start.
    TlsTimeout,
    /// TLS certificate chain, trust anchor, or hostname verification failure.
    /// Hard security fault; non-retryable and fail closed immediately.
    CertFailure,
    /// Target returned a non-200 HTTP status code. Non-retryable.
    HttpStatus,
    /// Failure while reading the HTTP response headers or body (e.g. truncated body,
    /// oversize body, reset, or explicit response-read timeout). Retryable ONLY when
    /// explicitly marked `timed_out == true`.
    ResponseRead,
    /// Local probe subprocess, IPC channel, or schema/protocol fault (e.g. worker crash,
    /// invalid JSON, missing fields, or RPC timeout). Retryable ONLY when explicitly
    /// marked `timed_out == true` (matching 0.6.2 RPC `asyncio.TimeoutError`).
    ProbeComponentFault,
}

impl ProbeErrorKind {
    /// Returns `true` if this error kind represents an unconditional explicit timeout.
    pub const fn is_explicit_timeout(self) -> bool {
        matches!(self, Self::TlsTimeout)
    }

    /// Returns whether a failure of this kind is eligible for the single bounded
    /// retry under 0.6.2 / Migration §2 & §5 rules.
    ///
    /// - [`ProbeErrorKind::TlsTimeout`] is always retryable.
    /// - [`ProbeErrorKind::ResponseRead`] and [`ProbeErrorKind::ProbeComponentFault`]
    ///   are retryable ONLY when `timed_out` is explicitly `true` (corresponding to
    ///   0.6.2 response-chunk timeout and health RPC `TimeoutError`).
    /// - [`ProbeErrorKind::LocalProxyConnect`], [`ProbeErrorKind::TunnelEstablish`],
    ///   [`ProbeErrorKind::CertFailure`], and [`ProbeErrorKind::HttpStatus`] are NEVER
    ///   retryable, even if `timed_out` is set.
    pub const fn is_retryable(self, timed_out: bool) -> bool {
        match self {
            Self::TlsTimeout => true,
            Self::ResponseRead | Self::ProbeComponentFault => timed_out,
            Self::LocalProxyConnect
            | Self::TunnelEstablish
            | Self::CertFailure
            | Self::HttpStatus => false,
        }
    }

    /// Canonical snake_case identifier for wire and fixture serialization.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalProxyConnect => "local_proxy_connect",
            Self::TunnelEstablish => "tunnel_establish",
            Self::TlsTimeout => "tls_timeout",
            Self::CertFailure => "cert_failure",
            Self::HttpStatus => "http_status",
            Self::ResponseRead => "response_read",
            Self::ProbeComponentFault => "probe_component_fault",
        }
    }
}

impl fmt::Display for ProbeErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Canonical Fixture Event Enum
// ---------------------------------------------------------------------------

/// Canonical domain event consumed by the pure policy state machine (`policy.rs`)
/// and shared JSON replay fixtures (`tests/fixtures/gateway/*.json`).
///
/// Serialized with an internal `"type"` tag in `snake_case`:
/// - `{"type": "tick"}`
/// - `{"type": "audit_sample", "ok": true, "checked": 1000.0, "count": 2}`
/// - `{"type": "tun_update", "ok": true, "device": "utun4", "reason": "..."}`
/// - `{"type": "vpn_report", "ok": true, ...}`
/// - `{"type": "proxy_probe_start", ...}`
/// - `{"type": "proxy_probe_result", "ok": true, ...}`
/// - `{"type": "manual_set", "blocked": true}`
/// - `{"type": "route_change", ...}`
/// - `{"type": "managed_epoch_change", ...}`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// Advance the virtual monotonic clock and evaluate due timers/watchdogs
    /// (`audit_pause` deadline, `status_loop` lease expiries, proxy retry grace).
    Tick,

    /// Continuous PF + process-tree audit heartbeat or anomaly sample from the
    /// privileged audit helper (`firewall_watch.py` / Protection Helper).
    AuditSample {
        /// Whether PF anchor integrity and protected process-tree identity passed.
        ok: bool,
        /// Monotonic timestamp (seconds) captured by the audit helper when sampling.
        /// Must satisfy `0 <= now - checked < AUDIT_LEASE` and strict monotonicity.
        checked: f64,
        /// Number of audited protected processes (`>= 0`; negative values are rejected).
        #[serde(default)]
        count: i64,
        /// When `ok == false`, requests the bounded 200ms `audit_pause` for transient
        /// authenticated `/bin/ps` recheck (never allowed to chain or extend leases).
        #[serde(default)]
        recheck_ps: bool,
        /// Optional failure/recheck description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        /// Signals that the audit stream closed or errored (`watch_audit` EOF).
        #[serde(default)]
        channel_closed: bool,
        /// Optional Santa launch-policy verification verdict carried in the sample.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        santa_ok: Option<bool>,
    },

    /// TUN interface + route probe (External mode) or App-Scope + GLOBAL probe
    /// (Managed mode) result (`guard.py::Gate.update_tun`).
    TunUpdate {
        /// Whether the TUN / app-scope verification succeeded.
        ok: bool,
        /// Active device name (`"utunN"` in External mode, `"app-only"` in Managed mode).
        #[serde(default)]
        device: String,
        /// Human-readable status or failure reason.
        #[serde(default)]
        reason: String,
        /// Optional managed Mihomo epoch observed atomically with the scope check.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        managed_epoch: Option<String>,
    },

    /// Five-check VPN & exit verification report (`vpn_check.py` / `checks-rs`).
    VpnReport {
        /// Overall 5-check pass/fail outcome.
        ok: bool,
        /// `true` ONLY for a complete 5-check report where the other 4 checks passed
        /// and only `exit` failed with `state == "unavailable"`.
        #[serde(default)]
        retryable: bool,
        /// Whether the exit diagnostic state is `"unavailable"` (as opposed to hard `"unsafe"`).
        #[serde(default)]
        exit_unavailable: bool,
        /// Whether exit diagnostics satisfy `failover::transport_failure` (>=2 timeout/
        /// connect_or_tls failures, remaining only rate-limited skips), governing
        /// whether `recheck_pool` is eligible after exhausting `MAX_EXIT_ATTEMPTS`.
        #[serde(default)]
        transport_failure: bool,
        /// Device reported by the VPN check (`"utunN"` or `"app-only"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        /// Canonical dedicated entry route digest bound to this VPN check.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        route_key: Option<String>,
        /// Managed Mihomo epoch bound to this VPN check (Managed mode).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        managed_epoch: Option<String>,
        /// Gate generation captured when this VPN probe started (for stale-generation fencing).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
        /// Verified safe exit IP (when `ok == true`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_ip: Option<String>,
        /// Verified safe exit country code (when `ok == true`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_country: Option<String>,
        /// Human-readable report summary or failure reason.
        #[serde(default)]
        reason: String,
    },

    /// Start of an HTTPS health probe cycle (sets `probe_deadline = now + budget`
    /// ONLY when `permitted(now)` is `true` at cycle start).
    ProxyProbeStart {
        /// Optional explicit gate generation tag; defaults to current generation when `None`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
        /// Optional canonical route key observed during the pre-probe entry check.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        route_key: Option<String>,
        /// Whether this marks the start of the single retry attempt within the active cycle.
        #[serde(default)]
        retry: bool,
    },

    /// Completion of an HTTPS health probe attempt or outer probe-cycle timeout.
    ProxyProbeResult {
        /// `true` iff the target returned HTTP 200 with a valid bounded response body.
        ok: bool,
        /// Gate generation captured when this probe started; stale results (`gen != current`)
        /// are discarded without renewing any lease or incrementing `good`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
        /// Optional canonical route key observed during the post-probe entry check.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        route_key: Option<String>,
        /// Explicit failure classification per Migration Doc §2 when `ok == false`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_kind: Option<ProbeErrorKind>,
        /// Explicit timeout flag used with `ResponseRead` or `ProbeComponentFault`
        /// (never used to promote non-retryable connection/tunnel/cert/HTTP faults).
        #[serde(default)]
        timed_out: bool,
        /// Observed HTTP status code when available (e.g. `200`, `503`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        http_status: Option<u16>,
        /// Measured elapsed duration in milliseconds (diagnostic only; NEVER used to
        /// infer retryability).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        elapsed_ms: Option<u64>,
        /// `true` if this result is for the second (retry) attempt within a probe cycle.
        #[serde(default)]
        is_retry: bool,
        /// `true` if the outer `PROBE_CYCLE_BUDGET` / `MANAGED_PROBE_CYCLE_BUDGET` expired.
        #[serde(default)]
        cycle_timed_out: bool,
        /// Optional sanitized diagnostic detail.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },

    /// Explicit user manual-block toggle (`guard.py::Application.set_manual`).
    /// Both `blocked = true` and `blocked = false` increment `generation` and reset `good = 0`;
    /// unblocking never immediately reopens traffic without fresh full re-verification.
    ManualSet {
        /// `true` to engage manual block; `false` to release manual block and begin re-verification.
        blocked: bool,
    },

    /// Dedicated entry listener / proxy route observation or config-reload event.
    ///
    /// A config rewrite with unchanged semantic digest and unchanged `route_key`
    /// preserves existing health; any semantic digest change, route change, or
    /// validation failure revokes old evidence immediately.
    RouteChange {
        /// Canonical route digest for the observed dedicated entry path.
        /// `None` denotes an entry/pin/route validation failure (`ProxyFailure`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        route_key: Option<String>,
        /// Whether the underlying canonical config digest changed relative to prior state.
        #[serde(default)]
        digest_changed: bool,
        /// Whether the dedicated trusted failover group remains on automatic selection
        /// (`false` indicates drift to a fixed leaf node).
        #[serde(default = "default_true")]
        automatic: bool,
        /// Optional diagnostic reason for a route failure or change.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },

    /// Built-in Managed Mihomo generation/epoch or `filter-error` state change.
    ManagedEpochChange {
        /// New managed Mihomo generation/epoch token (`None` when kernel is down/unverified).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        epoch: Option<String>,
        /// `true` if the managed runtime `filter-error` marker is present (immediate block).
        #[serde(default)]
        filter_error: bool,
        /// Optional diagnostic reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },

    /// Request to evaluate and trigger failover `recheck_pool` (30s cooldown, external
    /// dedicated group only, refused when permitted, manual, managed, unpinned, shared,
    /// or Santa failed).
    RecheckPool {
        /// Whether a valid dedicated automatic failover `route_view` is currently available
        /// (false for shared groups or rule-mode/unconfirmed views).
        #[serde(default = "default_true")]
        route_view_present: bool,
    },

    /// Purely observational DNS diagnostic sample (`Sources/leak_monitor.py` 4 sources).
    ///
    /// Diagnostic warnings, partial results, or passing samples MUST NEVER grant/extend
    /// any mandatory lease or override a failing VPN `dns` check.
    DnsDiagnostic {
        /// Number of diagnostic sources returning valid non-warning observations (`0..=4`).
        #[serde(default)]
        sources_ok: u8,
        /// Total diagnostic sources sampled (typically `4`).
        #[serde(default)]
        sources_total: u8,
        /// Whether any diagnostic source flagged a warning (e.g. CN or non-public resolver).
        #[serde(default)]
        warning: bool,
        /// Optional diagnostic note.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
}

impl Event {
    /// Returns the canonical `snake_case` event type name matching serde's `"type"` tag.
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Tick => "tick",
            Self::AuditSample { .. } => "audit_sample",
            Self::TunUpdate { .. } => "tun_update",
            Self::VpnReport { .. } => "vpn_report",
            Self::ProxyProbeStart { .. } => "proxy_probe_start",
            Self::ProxyProbeResult { .. } => "proxy_probe_result",
            Self::ManualSet { .. } => "manual_set",
            Self::RouteChange { .. } => "route_change",
            Self::ManagedEpochChange { .. } => "managed_epoch_change",
            Self::RecheckPool { .. } => "recheck_pool",
            Self::DnsDiagnostic { .. } => "dns_diagnostic",
        }
    }
}

// ---------------------------------------------------------------------------
// DecisionSnapshot & Companion Replay Types
// ---------------------------------------------------------------------------

/// Disposition of existing protected streams at a given decision point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamAction {
    /// Existing streams pinned to the current generation may forward traffic.
    Forward,
    /// Existing streams pinned to the current generation must pause bidirectional
    /// forwarding while a bounded 200ms `audit_pause` recheck completes.
    Pause,
    /// Existing streams must close immediately; no new upstream may be opened.
    Close,
}

/// Pure, serializable admission decision emitted after every policy state transition.
///
/// Compared field-by-field between the Python 0.6.2 reference harness and
/// `cfc-gateway` in `tests/compare_gateway.py` and broadcast over `ipc.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionSnapshot {
    /// Whether the gateway currently permits opening new upstream sockets and forwarding bytes.
    pub permitted: bool,
    /// Whether the core gate readiness latch is currently set.
    pub ready: bool,
    /// Whether explicit manual block is currently active (always overrides probes).
    pub manual: bool,
    /// Whether forwarding is transiently paused for the bounded 200ms `/bin/ps` audit recheck.
    pub audit_paused: bool,
    /// Whether the TUN / app-scope lease (`< TUN_LEASE`) is currently valid.
    pub tun_current: bool,
    /// Whether the VPN / exit lease (`< VPN_LEASE`) is currently valid.
    pub vpn_current: bool,
    /// Whether the HTTPS proxy health lease (`< max(last_success + PROXY_LEASE, probe_deadline)`) is valid.
    pub proxy_current: bool,
    /// Whether the PF + process-tree audit lease (`0 <= now - stamp < AUDIT_LEASE`) is valid.
    pub audit_current: bool,
    /// Monotonic revocation generation counter (incremented solely on hard block/revocation).
    pub generation: u64,
    /// `true` iff this step incremented `generation` relative to the immediately preceding state.
    pub generation_changed: bool,
    /// `true` iff this step triggered closing existing active protected connections.
    pub connections_closed: bool,
    /// Human-readable explanation of the current admission, pause, or block decision.
    pub reason: String,
}

impl DecisionSnapshot {
    /// Derive the effective [`StreamAction`] for existing connections from this snapshot.
    pub const fn stream_action(&self) -> StreamAction {
        if self.permitted {
            StreamAction::Forward
        } else if self.audit_paused && !self.generation_changed && !self.connections_closed {
            StreamAction::Pause
        } else {
            StreamAction::Close
        }
    }
}

/// A single timestamped event entry in a canonical JSON replay fixture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimedEvent {
    /// Optional monotonic sequence number within the fixture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// Virtual monotonic clock timestamp in seconds.
    pub t: f64,
    /// Domain event occurring at timestamp `t`.
    #[serde(flatten)]
    pub event: Event,
}

/// Canonical replay fixture container shared between `cfc-gateway` and `tests/compare_gateway.py`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayFixture {
    /// Fixture schema version (currently `1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Short unique fixture identifier.
    pub name: String,
    /// Optional human-readable scenario summary.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Policy configuration and lease parameters for the scenario.
    #[serde(default)]
    pub config: PolicyConfig,
    /// Ordered sequence of timestamped virtual-clock events.
    pub events: Vec<TimedEvent>,
}

fn default_schema_version() -> u32 {
    1
}

/// NDJSON output record emitted per event during offline policy replay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayStepOutput {
    /// Optional sequence number copied from the corresponding [`TimedEvent`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// Virtual monotonic timestamp (seconds) at which this decision was computed.
    pub t: f64,
    /// Policy decision snapshot produced by stepping the state machine.
    #[serde(flatten)]
    pub snapshot: DecisionSnapshot,
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_lease_constants_match_spec() {
        assert_eq!(PolicyConfig::TUN_LEASE, 2.0);
        assert_eq!(PolicyConfig::AUDIT_LEASE, 2.5);
        assert_eq!(PolicyConfig::RECHECK_LIMIT, 0.20);
        assert_eq!(PolicyConfig::VPN_LEASE, 45.0);
        assert_eq!(PolicyConfig::PROXY_LEASE, 9.0);
        assert_eq!(PolicyConfig::PROBE_CYCLE_BUDGET, 15.0);
        assert_eq!(PolicyConfig::MANAGED_PROBE_CYCLE_BUDGET, 23.0);
        assert_eq!(PolicyConfig::MAX_EXIT_ATTEMPTS, 2);

        let cfg = PolicyConfig::default();
        assert_eq!(cfg.tun_lease_ns(), TUN_LEASE_NS);
        assert_eq!(cfg.audit_lease_ns(), AUDIT_LEASE_NS);
        assert_eq!(cfg.recheck_limit_ns(), RECHECK_LIMIT_NS);
        assert_eq!(cfg.vpn_lease_ns(), VPN_LEASE_NS);
        assert_eq!(cfg.proxy_lease_ns(), PROXY_LEASE_NS);
        assert_eq!(cfg.probe_cycle_budget_ns(), PROBE_CYCLE_BUDGET_NS);
        assert_eq!(
            cfg.managed_probe_cycle_budget_ns(),
            MANAGED_PROBE_CYCLE_BUDGET_NS
        );
        assert_eq!(cfg.effective_upstream_port(), 7893);
        assert_eq!(cfg.effective_probe_cycle_budget(), 15.0);

        let managed = PolicyConfig::for_mode(Mode::Managed);
        assert_eq!(managed.effective_upstream_port(), 17893);
        assert_eq!(managed.effective_probe_cycle_budget(), 23.0);
        assert_eq!(
            managed.effective_probe_cycle_budget_ns(),
            MANAGED_PROBE_CYCLE_BUDGET_NS
        );
    }

    #[test]
    fn secs_to_ns_is_exact_and_fails_closed_on_invalid() {
        assert_eq!(secs_to_ns(0.0), Some(0));
        assert_eq!(secs_to_ns(-0.0), Some(0));
        assert_eq!(secs_to_ns(0.20), Some(200_000_000));
        assert_eq!(secs_to_ns(2.5), Some(2_500_000_000));
        // Avoids Python IEEE-754 rounding quirk: 1000.3 - 1000.1 == 0.1999999999999318 < 0.20.
        let t1 = secs_to_ns(1000.1).unwrap();
        let t2 = secs_to_ns(1000.3).unwrap();
        assert_eq!(t2 - t1, RECHECK_LIMIT_NS);

        assert_eq!(secs_to_ns(-0.001), None);
        assert_eq!(secs_to_ns(f64::NAN), None);
        assert_eq!(secs_to_ns(f64::INFINITY), None);
        assert_eq!(secs_to_ns(f64::NEG_INFINITY), None);
    }

    #[test]
    fn mode_serde_and_aliases() {
        assert_eq!(serde_json::to_string(&Mode::External).unwrap(), "\"external\"");
        assert_eq!(serde_json::to_string(&Mode::Managed).unwrap(), "\"managed\"");

        assert_eq!(serde_json::from_str::<Mode>("\"external\"").unwrap(), Mode::External);
        assert_eq!(serde_json::from_str::<Mode>("\"external_tun\"").unwrap(), Mode::External);
        assert_eq!(serde_json::from_str::<Mode>("\"managed\"").unwrap(), Mode::Managed);
        assert_eq!(serde_json::from_str::<Mode>("\"builtin_app_scope\"").unwrap(), Mode::Managed);

        // Partial PolicyConfig JSON inherits exact defaults and derives managed port.
        let cfg: PolicyConfig = serde_json::from_str(r#"{"mode":"managed"}"#).unwrap();
        assert_eq!(cfg.mode, Mode::Managed);
        assert_eq!(cfg.effective_upstream_port(), MANAGED_UPSTREAM_PORT);
        assert_eq!(cfg.tun_lease, TUN_LEASE);
        assert_eq!(cfg.max_exit_attempts, MAX_EXIT_ATTEMPTS);
    }

    #[test]
    fn probe_error_kind_split_and_retryability_rules() {
        let all = [
            (ProbeErrorKind::LocalProxyConnect, "\"local_proxy_connect\"", false, false),
            (ProbeErrorKind::TunnelEstablish, "\"tunnel_establish\"", false, false),
            (ProbeErrorKind::TlsTimeout, "\"tls_timeout\"", true, true),
            (ProbeErrorKind::CertFailure, "\"cert_failure\"", false, false),
            (ProbeErrorKind::HttpStatus, "\"http_status\"", false, false),
            (ProbeErrorKind::ResponseRead, "\"response_read\"", false, true),
            (ProbeErrorKind::ProbeComponentFault, "\"probe_component_fault\"", false, true),
        ];

        for (kind, expected_json, retry_without_timeout, retry_with_timeout) in all {
            assert_eq!(serde_json::to_string(&kind).unwrap(), expected_json);
            assert_eq!(serde_json::from_str::<ProbeErrorKind>(expected_json).unwrap(), kind);
            assert_eq!(kind.is_retryable(false), retry_without_timeout);
            assert_eq!(kind.is_retryable(true), retry_with_timeout);
        }
    }

    #[test]
    fn all_nine_events_round_trip_standalone_and_flattened() {
        let events = vec![
            Event::Tick,
            Event::AuditSample {
                ok: false,
                checked: 1001.0,
                count: 2,
                recheck_ps: true,
                reason: Some("transient ps".into()),
                channel_closed: false,
                santa_ok: Some(true),
            },
            Event::TunUpdate {
                ok: true,
                device: "utun4".into(),
                reason: "TUN enabled".into(),
                managed_epoch: None,
            },
            Event::VpnReport {
                ok: false,
                retryable: true,
                exit_unavailable: true,
                transport_failure: true,
                device: Some("utun4".into()),
                route_key: Some("route-abc".into()),
                managed_epoch: None,
                generation: Some(1),
                exit_ip: None,
                exit_country: None,
                reason: "exit unavailable".into(),
            },
            Event::ProxyProbeStart {
                generation: Some(1),
                route_key: Some("route-abc".into()),
                retry: false,
            },
            Event::ProxyProbeResult {
                ok: false,
                generation: Some(1),
                route_key: Some("route-abc".into()),
                error_kind: Some(ProbeErrorKind::TlsTimeout),
                timed_out: true,
                http_status: None,
                elapsed_ms: Some(4001),
                is_retry: false,
                cycle_timed_out: false,
                detail: Some("tls handshake timeout".into()),
            },
            Event::ManualSet { blocked: true },
            Event::RouteChange {
                route_key: Some("route-def".into()),
                digest_changed: true,
                automatic: true,
                reason: Some("node switched".into()),
            },
            Event::ManagedEpochChange {
                epoch: Some("epoch-42".into()),
                filter_error: false,
                reason: None,
            },
        ];

        for (idx, ev) in events.iter().enumerate() {
            // Standalone Event JSON round-trip.
            let raw = serde_json::to_string(ev).unwrap();
            let parsed: Event = serde_json::from_str(&raw).unwrap();
            assert_eq!(&parsed, ev);

            // TimedEvent with #[serde(flatten)] round-trip.
            let timed = TimedEvent {
                seq: Some(idx as u64),
                t: 1000.0 + idx as f64,
                event: ev.clone(),
            };
            let timed_json = serde_json::to_string(&timed).unwrap();
            let timed_parsed: TimedEvent = serde_json::from_str(&timed_json).unwrap();
            assert_eq!(timed_parsed, timed);
        }

        // Verify minimal fixture JSON deserializes with defaults.
        let minimal_fixture = r#"{
            "name": "smoke",
            "config": {},
            "events": [
                {"t": 1000.0, "type": "tick"},
                {"t": 1000.5, "type": "manual_set", "blocked": true},
                {"t": 1001.0, "type": "route_change", "route_key": "r1"},
                {"t": 1001.5, "type": "managed_epoch_change"}
            ]
        }"#;
        let fixture: ReplayFixture = serde_json::from_str(minimal_fixture).unwrap();
        assert_eq!(fixture.schema_version, 1);
        assert_eq!(fixture.events.len(), 4);
        assert_eq!(fixture.events[0].event, Event::Tick);
        assert_eq!(fixture.events[1].event, Event::ManualSet { blocked: true });
        if let Event::RouteChange { automatic, .. } = &fixture.events[2].event {
            assert!(*automatic);
        } else {
            panic!("expected RouteChange");
        }
    }

    #[test]
    fn decision_snapshot_round_trip_and_stream_action() {
        let snap = DecisionSnapshot {
            permitted: false,
            ready: true,
            manual: false,
            audit_paused: true,
            tun_current: true,
            vpn_current: true,
            proxy_current: true,
            audit_current: true,
            generation: 3,
            generation_changed: false,
            connections_closed: false,
            reason: "ps recheck pause".into(),
        };
        assert_eq!(snap.stream_action(), StreamAction::Pause);

        let json = serde_json::to_string(&snap).unwrap();
        let parsed: DecisionSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, snap);

        let out = ReplayStepOutput {
            seq: Some(7),
            t: 1005.0,
            snapshot: snap,
        };
        let out_json = serde_json::to_string(&out).unwrap();
        let out_parsed: ReplayStepOutput = serde_json::from_str(&out_json).unwrap();
        assert_eq!(out_parsed, out);
    }
}

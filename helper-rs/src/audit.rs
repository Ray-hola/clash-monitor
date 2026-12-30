//! Independent Audit Actor, pure protected process-tree auditor, macOS
//! `kqueue(EVFILT_PROC | NOTE_EXIT)` lifecycle watchers, and prioritized
//! heartbeat channel for `cm-helper` (Claude Monitor 0.7.0).
//!
//! Architectural contracts (`docs/M-1-ARCHITECTURE-DECISIONS.md` §3.3 & §3.4):
//! - Runs strictly decoupled from slow RPCs (`DelayProbe`, `ApplyConfig`) on a
//!   dedicated `750ms` loop paced exclusively by `libc::CLOCK_MONOTONIC`
//!   (`MonotonicNs = u64`, NEVER `std::time::Instant`).
//! - Pure [`ProcessTreeAuditor`] mirrors `Sources/firewall_watch.py::ProcessTree`:
//!   tracks `known: HashMap<u32, u64>` (`pid -> birth_us`) so reparented
//!   descendants remain tracked while reused PIDs are never conflated.
//! - A single transient setuid `/bin/ps` leaf (`uid == 0`, `ruid == expected_uid`,
//!   `gid == expected_gid`, `rgid == expected_gid`, zero children, tracked
//!   parent, `birth > 0`, verified `cm_confirm_ps == 1`) triggers `RecheckPS`:
//!   pauses forwarding, waits via macOS `kqueue(EVFILT_PROC | NOTE_EXIT)` for
//!   up to `120ms` within the `200ms` total budget, then resamples immediately.
//! - Any multiple failure, descendant, wrong ancestry, missing birth,
//!   unverified `ps`, persistent PID after recheck, or second consecutive
//!   `RecheckPS` fails closed immediately.
//! - [`watch_gateway_exit`] watches `cfc-gateway` via macOS
//!   `kqueue(EVFILT_PROC | NOTE_EXIT)` so `cm-helper` immediately terminates
//!   Mihomo and exits if the gateway dies.
//! - [`outbound_priority_channel`] combines a `watch` snapshot channel with a
//!   strictly prioritized `mpsc` lane so `0x03 Heartbeat` frames NEVER queue
//!   behind slow `DelayProbe` / `ApplyConfig` RPC responses.

use crate::ffi::{
    self, AuditSnapshot, ListenerResult, ProcessRecord, PsCandidateEvidence, PsCheckResult,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::os::unix::io::{AsRawFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::sync::{mpsc, watch};

// ---------------------------------------------------------------------------
// Canonical Timing & Security Constants (`CLOCK_MONOTONIC`, integer `u64` ns)
// ---------------------------------------------------------------------------

/// Sleep-advancing monotonic timestamp in exact integer nanoseconds
/// (`libc::clock_gettime(libc::CLOCK_MONOTONIC)`).
pub type MonotonicNs = u64;

/// Nanoseconds per millisecond.
pub const NS_PER_MS: u64 = 1_000_000;

/// Nanoseconds per second.
pub const NS_PER_SEC: u64 = 1_000_000_000;

/// Dedicated audit loop interval (`750ms`, matching `firewall_watch.py::INTERVAL` & §3.4).
pub const AUDIT_INTERVAL_NS: u64 = 750 * NS_PER_MS;

/// Audit lease lifetime on the gateway side (`2.5s`, matching `firewall_watch.py::LEASE`).
pub const AUDIT_LEASE_NS: u64 = 2_500 * NS_PER_MS;

/// Total bounded budget for transient `/bin/ps` recheck (`200ms`, matching `RECHECK_LIMIT`).
pub const RECHECK_LIMIT_NS: u64 = 200 * NS_PER_MS;

/// Maximum `kqueue(EVFILT_PROC | NOTE_EXIT)` wait within the `200ms` recheck budget (`120ms`).
pub const EXIT_WAIT_LIMIT_NS: u64 = 120 * NS_PER_MS;

/// Protected GID offset (`expected_gid = 60000 + expected_uid`).
pub const PROTECTED_GID_OFFSET: u32 = 60_000;

/// Read-only `/sbin/pfctl` command timeout (`1s`, matching `firewall_watch.py::signature`).
pub const PFCTL_TIMEOUT_MS: u64 = 1_000;

/// Maximum UTF-8 character length for heartbeat diagnostic reasons (`str(e)[:250]`).
pub const MAX_REASON_CHARS: usize = 250;

/// Default capacity for the high-priority heartbeat outbound queue.
pub const DEFAULT_HEARTBEAT_QUEUE_CAPACITY: usize = 32;

/// Default capacity for the normal-priority RPC outbound queue.
pub const DEFAULT_RPC_QUEUE_CAPACITY: usize = 64;

/// Boxed `Send` future alias used by pluggable async audit traits (avoids adding
/// `async-trait` to offline dependencies).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---------------------------------------------------------------------------
// Sleep-Advancing Monotonic Clock Abstraction (`CLOCK_MONOTONIC`)
// ---------------------------------------------------------------------------

/// Monotonic clock source returning exact integer nanoseconds (`u64`).
///
/// Production code MUST use [`SystemMonotonicClock`] (`CLOCK_MONOTONIC`), never
/// `std::time::Instant` (`CLOCK_UPTIME_RAW` pauses during macOS sleep).
pub trait AuditClock: Send + Sync + fmt::Debug {
    /// Return the current monotonic timestamp in exact integer nanoseconds.
    fn now_ns(&self) -> MonotonicNs;
}

/// Production sleep-advancing monotonic clock backed by
/// `libc::clock_gettime(libc::CLOCK_MONOTONIC)` via [`ffi::monotonic_now_ns`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemMonotonicClock;

impl SystemMonotonicClock {
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl AuditClock for SystemMonotonicClock {
    #[inline]
    fn now_ns(&self) -> MonotonicNs {
        ffi::monotonic_now_ns()
    }
}

/// Deterministic atomic virtual clock for unit and integration tests.
#[derive(Debug, Default)]
pub struct VirtualClock {
    now_ns: AtomicU64,
}

impl VirtualClock {
    #[inline]
    pub const fn new(initial_ns: MonotonicNs) -> Self {
        Self {
            now_ns: AtomicU64::new(initial_ns),
        }
    }

    #[inline]
    pub const fn from_secs(initial_secs: u64) -> Self {
        Self::new(initial_secs.saturating_mul(NS_PER_SEC))
    }

    #[inline]
    pub fn set_ns(&self, ns: MonotonicNs) {
        self.now_ns.store(ns, Ordering::SeqCst);
    }

    /// Atomically advance the virtual clock by `delta_ns`, saturating at `u64::MAX`.
    pub fn advance_ns(&self, delta_ns: u64) -> MonotonicNs {
        let mut cur = self.now_ns.load(Ordering::SeqCst);
        loop {
            let next = cur.saturating_add(delta_ns);
            match self.now_ns.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return next,
                Err(observed) => cur = observed,
            }
        }
    }

    #[inline]
    pub fn advance_ms(&self, delta_ms: u64) -> MonotonicNs {
        self.advance_ns(delta_ms.saturating_mul(NS_PER_MS))
    }
}

impl AuditClock for VirtualClock {
    #[inline]
    fn now_ns(&self) -> MonotonicNs {
        self.now_ns.load(Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------
// Errors & Diagnostics
// ---------------------------------------------------------------------------

/// Structured errors produced by PF verification and kqueue lifecycle watchers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    InvalidArgument(&'static str),
    PfCommandFailed(String),
    PfDisabled,
    PfParentRulesInvalid,
    PfAnchorEmpty,
    PfParentChanged,
    PfAnchorChanged,
    KqueueFailed(String),
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "参数无效: {msg}"),
            Self::PfCommandFailed(detail) => write!(f, "PF 状态查询失败 {detail}"),
            Self::PfDisabled => f.write_str("系统防火墙 PF 已关闭"),
            Self::PfParentRulesInvalid => f.write_str("PF 顶层规则或系统锚点异常"),
            Self::PfAnchorEmpty => f.write_str("专用防火墙锚点已清空"),
            Self::PfParentChanged => f.write_str("PF 顶层规则已变化"),
            Self::PfAnchorChanged => f.write_str("专用防火墙规则已变化"),
            Self::KqueueFailed(detail) => write!(f, "kqueue 进程监测失败: {detail}"),
        }
    }
}

impl std::error::Error for AuditError {}

/// Map `enum ps_result` negative failure stages from `Sources/status.c` to
/// diagnostic text matching `Sources/firewall_watch.py::PS_FAILURES`.
pub const fn ps_failure_description(raw_status: Option<i32>) -> &'static str {
    match raw_status {
        Some(-1) => "进程标识无效",
        Some(-2) => "进程路径已不可读",
        Some(-3) => "非系统 /bin/ps",
        Some(-4) => "无法确认父进程",
        Some(-5) => "Claude 两级父进程路径或身份不符",
        Some(-6) => "无法再次读取进程",
        Some(-7) => "进程启动时间、父进程或身份变化",
        Some(-8) => "两级父进程与原快照不一致",
        _ => "缺少当前快照的系统 ps 证据",
    }
}

/// Truncate a diagnostic reason to at most [`MAX_REASON_CHARS`] Unicode scalar
/// values without splitting a multi-byte UTF-8 sequence.
pub fn truncate_reason(reason: &str) -> String {
    if reason.chars().count() <= MAX_REASON_CHARS {
        reason.to_owned()
    } else {
        reason.chars().take(MAX_REASON_CHARS).collect()
    }
}

// ---------------------------------------------------------------------------
// Pure `ProcessTreeAuditor` (Matching `firewall_watch.py::ProcessTree`)
// ---------------------------------------------------------------------------

/// Qualified single transient setuid `/bin/ps` candidate eligible for a single
/// bounded `RecheckPS` pause (`<= 120ms` kqueue wait within `200ms` budget).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecheckPsCandidate {
    pub pid: u32,
    pub parent: u32,
    pub birth: u64,
    pub reason: String,
}

/// Categorized fail-closed rejection reason from [`ProcessTreeAuditor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeFailureKind {
    /// Auditor was configured with invalid sentinel UID/GID (`0` or `u32::MAX`).
    InvalidConfig,
    /// Process snapshot was completely empty.
    EmptySnapshot,
    /// Snapshot contained a zero PID (`pid == 0`).
    InvalidPid,
    /// Snapshot contained duplicate entries for the same PID.
    DuplicatePid(u32),
    /// Two or more protected-tree processes had non-matching credentials.
    MultipleFailures { count: usize, primary_pid: u32 },
    /// Single failing process did not match `(uid=0, ruid=expected_uid, gid=expected_gid, rgid=expected_gid)`.
    UnexpectedCredentials { pid: u32 },
    /// Candidate had descendant processes or its parent was not inside the tracked protected tree.
    HasDescendantsOrUntrackedParent { pid: u32 },
    /// Candidate lacked a positive kernel birth timestamp (`birth == 0`).
    MissingBirthTimestamp { pid: u32 },
    /// `cm_confirm_ps` / bound snapshot verification did not return `1` (`Confirmed`).
    PsVerificationFailed {
        pid: u32,
        raw_status: Option<i32>,
    },
}

/// Fail-closed audit failure returned by [`ProcessTreeAuditor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessTreeFailure {
    pub kind: TreeFailureKind,
    pub reason: String,
}

/// Result of evaluating a process table snapshot against [`ProcessTreeAuditor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditTreeOutcome {
    /// Every tracked process in the protected tree matches exact
    /// `(expected_uid, expected_uid, expected_gid, expected_gid)`.
    Clean { process_count: usize },
    /// A single verified transient setuid `/bin/ps` leaf requires a paused
    /// `kqueue` exit wait and immediate full resample.
    ///
    /// A positive `RecheckPs` NEVER authorizes traffic and MUST fail closed if
    /// triggered twice consecutively.
    RecheckPs(RecheckPsCandidate),
    /// Immediate fail-closed rejection.
    Failed(ProcessTreeFailure),
}

/// How [`ProcessTreeAuditor`] verifies a single setuid `/bin/ps` candidate.
enum PsVerifier<'a> {
    /// Bound kernel evidence captured atomically by `cm_audit_processes`.
    /// Must match all 7 fields of the candidate's [`ProcessRecord`] and carry
    /// `raw_status == 1`. Never falls back to an unbound probe.
    BoundSnapshot(Option<PsCandidateEvidence>),
    /// Explicit callback returning raw `cm_confirm_ps` / `enum ps_result` code
    /// (`1` = confirmed, negative `-1..-8` = failure stage).
    Callback(&'a mut dyn FnMut(&ProcessRecord) -> i32),
}

/// Pure stateful protected process-tree auditor matching
/// `Sources/firewall_watch.py::ProcessTree`.
///
/// Tracks `known: HashMap<u32, u64>` (`pid -> birth_us`) across snapshots so:
/// - Reparented descendants (e.g. parent exits and child is adopted by `pid=1`)
///   remain tracked and fail closed if their credentials drifted.
/// - Reused PIDs (new process with a different `birth_us` outside `expected_gid`)
///   are never conflated with an exited protected process.
#[derive(Debug, Clone)]
pub struct ProcessTreeAuditor {
    expected_uid: u32,
    expected_gid: u32,
    known: HashMap<u32, u64>,
}

impl ProcessTreeAuditor {
    /// Create a new auditor targeting `(expected_uid, expected_gid)`.
    pub fn new(expected_uid: u32, expected_gid: u32) -> Self {
        Self {
            expected_uid,
            expected_gid,
            known: HashMap::new(),
        }
    }

    /// Create a new auditor for `expected_uid` using the canonical protected
    /// GID (`60000 + expected_uid`). Returns `None` on invalid sentinel/overflow.
    pub fn for_uid(expected_uid: u32) -> Option<Self> {
        if expected_uid == 0 || expected_uid == u32::MAX {
            return None;
        }
        let expected_gid = expected_uid.checked_add(PROTECTED_GID_OFFSET)?;
        if expected_gid == u32::MAX {
            return None;
        }
        Some(Self::new(expected_uid, expected_gid))
    }

    /// Expected user ID for all protected processes.
    #[inline]
    pub const fn expected_uid(&self) -> u32 {
        self.expected_uid
    }

    /// Expected protected group ID (`60000 + uid`) for all protected processes.
    #[inline]
    pub const fn expected_gid(&self) -> u32 {
        self.expected_gid
    }

    /// Currently tracked protected tree (`pid -> birth_us`).
    #[inline]
    pub fn known(&self) -> &HashMap<u32, u64> {
        &self.known
    }

    /// Number of currently tracked protected-tree processes.
    #[inline]
    pub fn known_count(&self) -> usize {
        self.known.len()
    }

    /// Returns `true` if `pid` was present in the protected tree on the most
    /// recent valid snapshot.
    #[inline]
    pub fn is_known(&self, pid: u32) -> bool {
        self.known.contains_key(&pid)
    }

    /// Capture a live kernel snapshot via [`ffi::audit_processes`] and audit it
    /// using the bound `ps_evidence` returned from `Sources/status.c`.
    pub fn inspect_live(&mut self) -> Result<AuditTreeOutcome, ffi::FfiError> {
        let snapshot = ffi::audit_processes(self.expected_uid, self.expected_gid)?;
        Ok(self.check_snapshot(&snapshot))
    }

    /// Audit an [`AuditSnapshot`] using its bound `ps_evidence`.
    pub fn check_snapshot(&mut self, snapshot: &AuditSnapshot) -> AuditTreeOutcome {
        self.check_records_inner(
            &snapshot.processes,
            PsVerifier::BoundSnapshot(snapshot.ps_evidence),
        )
    }

    /// Audit raw process records using an explicit `cm_confirm_ps`-compatible
    /// verifier closure (`1` = confirmed, negative `-1..-8` = failure stage,
    /// `0` = unconfirmed).
    pub fn check_records_with_confirm_ps<F>(
        &mut self,
        rows: &[ProcessRecord],
        mut confirm_ps: F,
    ) -> AuditTreeOutcome
    where
        F: FnMut(&ProcessRecord) -> i32,
    {
        self.check_records_inner(rows, PsVerifier::Callback(&mut confirm_ps))
    }

    /// Audit raw process records falling back to the live [`ffi::confirm_ps`]
    /// kernel probe when a single setuid candidate appears.
    pub fn check_records_live_confirm(&mut self, rows: &[ProcessRecord]) -> AuditTreeOutcome {
        let expected_uid = self.expected_uid;
        let expected_gid = self.expected_gid;
        self.check_records_with_confirm_ps(rows, |rec| {
            let Ok(pid_i32) = i32::try_from(rec.pid) else {
                return -1;
            };
            let Ok(parent_i32) = i32::try_from(rec.parent) else {
                return -1;
            };
            if ffi::confirm_ps(pid_i32, rec.birth, parent_i32, expected_uid, expected_gid) {
                1
            } else {
                0
            }
        })
    }

    fn check_records_inner(
        &mut self,
        rows: &[ProcessRecord],
        verifier: PsVerifier<'_>,
    ) -> AuditTreeOutcome {
        if self.expected_uid == 0
            || self.expected_uid == u32::MAX
            || self.expected_gid == 0
            || self.expected_gid == u32::MAX
        {
            return AuditTreeOutcome::Failed(ProcessTreeFailure {
                kind: TreeFailureKind::InvalidConfig,
                reason: "受保护进程审计身份配置无效".to_owned(),
            });
        }

        if rows.is_empty() {
            return AuditTreeOutcome::Failed(ProcessTreeFailure {
                kind: TreeFailureKind::EmptySnapshot,
                reason: "进程身份快照为空".to_owned(),
            });
        }

        let mut processes: HashMap<u32, ProcessRecord> = HashMap::with_capacity(rows.len());
        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut pending: Vec<u32> = Vec::new();

        for &rec in rows {
            if rec.pid == 0 {
                return AuditTreeOutcome::Failed(ProcessTreeFailure {
                    kind: TreeFailureKind::InvalidPid,
                    reason: "进程身份快照含无效 PID=0".to_owned(),
                });
            }
            if processes.insert(rec.pid, rec).is_some() {
                return AuditTreeOutcome::Failed(ProcessTreeFailure {
                    kind: TreeFailureKind::DuplicatePid(rec.pid),
                    reason: format!("进程身份快照含重复 PID pid={}", rec.pid),
                });
            }
            children.entry(rec.parent).or_default().push(rec.pid);

            let matches_protected_group =
                rec.gid == self.expected_gid || rec.rgid == self.expected_gid;
            // Retain reparented descendants by matching exact (pid, birth_us),
            // while never attaching a reused PID or a zero-birth sentinel.
            let matches_known_birth =
                rec.birth > 0 && self.known.get(&rec.pid).copied() == Some(rec.birth);
            if matches_protected_group || matches_known_birth {
                pending.push(rec.pid);
            }
        }

        let mut tracked: HashMap<u32, u64> = HashMap::new();
        let mut failures: Vec<u32> = Vec::new();

        while let Some(pid) = pending.pop() {
            if tracked.contains_key(&pid) {
                continue;
            }
            let Some(&rec) = processes.get(&pid) else {
                continue;
            };
            tracked.insert(pid, rec.birth);
            if let Some(child_pids) = children.get(&pid) {
                pending.extend(child_pids.iter().copied());
            }
            if (rec.uid, rec.ruid, rec.gid, rec.rgid)
                != (
                    self.expected_uid,
                    self.expected_uid,
                    self.expected_gid,
                    self.expected_gid,
                )
            {
                failures.push(pid);
            }
        }

        // Update `known` BEFORE returning so reparented failing descendants
        // stay tracked on subsequent ticks even if their parent exits.
        self.known = tracked;

        if failures.is_empty() {
            return AuditTreeOutcome::Clean {
                process_count: self.known.len(),
            };
        }

        let primary_pid = failures[0];
        let rec = processes[&primary_pid];
        let base_reason = format!(
            "受保护进程身份异常 pid={} uid={}/{} gid={}/{} ppid={}",
            rec.pid, rec.uid, rec.ruid, rec.gid, rec.rgid, rec.parent
        );

        if failures.len() != 1 {
            return AuditTreeOutcome::Failed(ProcessTreeFailure {
                kind: TreeFailureKind::MultipleFailures {
                    count: failures.len(),
                    primary_pid,
                },
                reason: format!("{} · 同时出现 {} 个异常进程", base_reason, failures.len()),
            });
        }

        if (rec.uid, rec.ruid, rec.gid, rec.rgid)
            != (0, self.expected_uid, self.expected_gid, self.expected_gid)
        {
            return AuditTreeOutcome::Failed(ProcessTreeFailure {
                kind: TreeFailureKind::UnexpectedCredentials { pid: rec.pid },
                reason: format!("{base_reason} · 用户或专用组不符"),
            });
        }

        let has_children = children
            .get(&rec.pid)
            .map_or(false, |child_list| !child_list.is_empty());
        let parent_tracked = rec.parent != rec.pid && self.known.contains_key(&rec.parent);
        if has_children || !parent_tracked {
            return AuditTreeOutcome::Failed(ProcessTreeFailure {
                kind: TreeFailureKind::HasDescendantsOrUntrackedParent { pid: rec.pid },
                reason: format!("{base_reason} · 存在下级进程或父进程不在保护范围"),
            });
        }

        if rec.birth == 0 {
            return AuditTreeOutcome::Failed(ProcessTreeFailure {
                kind: TreeFailureKind::MissingBirthTimestamp { pid: rec.pid },
                reason: format!("{base_reason} · 缺少原生身份核验"),
            });
        }

        let raw_status: Option<i32> = match verifier {
            PsVerifier::BoundSnapshot(opt_evidence) => opt_evidence.and_then(|ev| {
                // Bind evidence strictly to the exact 7-tuple (pid, parent, uid, ruid, gid, rgid, birth).
                if ev.process == rec {
                    Some(ev.raw_status)
                } else {
                    None
                }
            }),
            PsVerifier::Callback(cb) => Some(cb(&rec)),
        };

        if raw_status != Some(PsCheckResult::Confirmed as i32) {
            let detail = ps_failure_description(raw_status);
            return AuditTreeOutcome::Failed(ProcessTreeFailure {
                kind: TreeFailureKind::PsVerificationFailed {
                    pid: rec.pid,
                    raw_status,
                },
                reason: format!("{base_reason} · {detail}"),
            });
        }

        AuditTreeOutcome::RecheckPs(RecheckPsCandidate {
            pid: rec.pid,
            parent: rec.parent,
            birth: rec.birth,
            reason: format!("{base_reason} · 已核实 Claude 辅助程序调用系统 ps"),
        })
    }
}

// ---------------------------------------------------------------------------
// PF Baseline Verification (Read-Only, Pure Validator + Async `/sbin/pfctl`)
// ---------------------------------------------------------------------------

/// Expected SHA-256 baseline digests for PF top-level rules and user-scoped anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PfBaseline {
    pub anchor: String,
    pub parent_sha256: String,
    pub anchor_sha256: String,
}

impl PfBaseline {
    /// Construct a baseline for the canonical user-scoped anchor
    /// `com.apple/clashforclaude-<uid>`.
    pub fn for_uid(
        uid: u32,
        parent_sha256: impl Into<String>,
        anchor_sha256: impl Into<String>,
    ) -> Self {
        Self {
            anchor: format!("com.apple/clashforclaude-{uid}"),
            parent_sha256: parent_sha256.into(),
            anchor_sha256: anchor_sha256.into(),
        }
    }
}

/// Pure validation and SHA-256 hashing of read-only `/sbin/pfctl` outputs
/// (`-s info`, `-sr`, `-a <anchor> -sr`), delegating directly to `crate::pf`'s
/// strict root-rule validator (rejecting `scrub-anchor`-only, scoped `com.apple/*`,
/// and unauthorized top-level `pass`/`block`/`anchor` rules).
pub fn compute_pf_signature(
    info_stdout: &str,
    parent_stdout: &str,
    anchor_stdout: &str,
) -> Result<(String, String), AuditError> {
    let baseline =
        crate::pf::compute_pf_signature_from_outputs(info_stdout, parent_stdout, anchor_stdout)
            .map_err(map_pf_error_to_audit)?;
    Ok((baseline[0].clone(), baseline[1].clone()))
}

fn map_pf_error_to_audit(err: crate::pf::PfError) -> AuditError {
    match err {
        crate::pf::PfError::PfDisabled => AuditError::PfDisabled,
        crate::pf::PfError::RootRulesInvalid | crate::pf::PfError::LoopbackSkipped => {
            AuditError::PfParentRulesInvalid
        }
        crate::pf::PfError::AnchorEmpty => AuditError::PfAnchorEmpty,
        crate::pf::PfError::RootRulesChanged => AuditError::PfParentChanged,
        crate::pf::PfError::AnchorRulesChanged => AuditError::PfAnchorChanged,
        other => AuditError::PfCommandFailed(other.to_string()),
    }
}

/// Pure verification of read-only `/sbin/pfctl` outputs against an expected
/// [`PfBaseline`], matching `firewall_watch.py::verify`.
pub fn verify_pf_snapshot(
    info_stdout: &str,
    parent_stdout: &str,
    anchor_stdout: &str,
    expected: &PfBaseline,
) -> Result<(), AuditError> {
    let (parent_hash, anchor_hash) =
        compute_pf_signature(info_stdout, parent_stdout, anchor_stdout)?;
    if parent_hash != expected.parent_sha256 {
        return Err(AuditError::PfParentChanged);
    }
    if anchor_hash != expected.anchor_sha256 {
        return Err(AuditError::PfAnchorChanged);
    }
    Ok(())
}

/// Pluggable async PF verification interface for [`AuditActor`].
pub trait PfChecker: Send + Sync {
    fn verify_pf(&self) -> BoxFuture<'_, Result<(), AuditError>>;
}

/// Live read-only `/sbin/pfctl` baseline verifier unified onto `crate::pf::verify_pf_baseline`
/// (enforcing strict root-rule validation, `set skip on lo0` rejection, `MAX_PFCTL_OUTPUT_BYTES`
/// output caps, and `CLOCK_MONOTONIC` 1s timeouts).
#[derive(Debug, Clone)]
pub struct PfctlVerifier {
    baseline: PfBaseline,
}

impl PfctlVerifier {
    pub fn new(baseline: PfBaseline) -> Self {
        Self { baseline }
    }

    pub fn baseline(&self) -> &PfBaseline {
        &self.baseline
    }
}

impl PfChecker for PfctlVerifier {
    fn verify_pf(&self) -> BoxFuture<'_, Result<(), AuditError>> {
        let anchor = self.baseline.anchor.clone();
        let expected = [
            self.baseline.parent_sha256.clone(),
            self.baseline.anchor_sha256.clone(),
        ];
        Box::pin(async move {
            tokio::task::spawn_blocking(move || crate::pf::verify_pf_baseline(&anchor, &expected))
                .await
                .map_err(|e| AuditError::PfCommandFailed(format!("pf verify task panicked: {e}")))?
                .map_err(map_pf_error_to_audit)
        })
    }
}

// ---------------------------------------------------------------------------
// macOS `kqueue(EVFILT_PROC | NOTE_EXIT)` Primitives
// ---------------------------------------------------------------------------

/// Owned RAII wrapper around a Darwin `kqueue` file descriptor.
///
/// Automatically closes the descriptor on drop and sets `FD_CLOEXEC` at
/// creation time.
struct OwnedKqueueFd(RawFd);

impl OwnedKqueueFd {
    fn create() -> Result<Self, std::io::Error> {
        // SAFETY: `libc::kqueue()` takes no arguments and returns a new fd or -1.
        // Note: On Darwin/XNU, `kqueue` descriptors do not support `F_SETFL`
        // (`O_NONBLOCK` returns `ENOTTY`); non-blocking polls pass a zero
        // `timespec` directly to `kevent(2)`.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let guard = Self(fd);
        // SAFETY: `fd` is a valid newly opened kqueue descriptor.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
        Ok(guard)
    }

    /// Register `EVFILT_PROC | EV_ADD | EV_ONESHOT` with `NOTE_EXIT` for `pid`.
    ///
    /// Returns `Ok(true)` if registered, `Ok(false)` if the kernel reported
    /// `ESRCH` (process already exited), or `Err(io_err)` on other OS errors.
    fn register_proc_exit(&self, pid: u32) -> Result<bool, std::io::Error> {
        let change = libc::kevent {
            ident: pid as libc::uintptr_t,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ONESHOT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        loop {
            // SAFETY: `self.0` is a valid kqueue fd; `change` points to 1 valid
            // `libc::kevent`; `nevents == 0` with NULL eventlist registers the
            // filter without blocking and surfaces `ESRCH` synchronously.
            let rc = unsafe {
                libc::kevent(
                    self.0,
                    &change,
                    1,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            };
            if rc == 0 {
                return Ok(true);
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ESRCH) => return Ok(false),
                _ => return Err(err),
            }
        }
    }
}

impl AsRawFd for OwnedKqueueFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

impl Drop for OwnedKqueueFd {
    fn drop(&mut self) {
        // SAFETY: `self.0` is owned exclusively by this wrapper and closed once.
        unsafe {
            libc::close(self.0);
        }
    }
}

/// Outcome of waiting for a transient `/bin/ps` process to exit via
/// `kqueue(EVFILT_PROC | NOTE_EXIT)`.
///
/// An exit notification ONLY wakes the audit sampler early — it NEVER grants
/// forwarding permission on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcExitWait {
    /// `EVFILT_PROC | NOTE_EXIT` delivered exit notification within budget.
    Exited,
    /// Target process was already gone (`ESRCH`) or could not be watched;
    /// caller MUST immediately resample and fail closed if identity still differs.
    AlreadyGoneOrUnwatchable,
    /// Budget was exhausted (`timeout_ns == 0`) or expired before exit.
    TimedOut,
}

/// Compute remaining `kqueue` exit-wait budget in nanoseconds for a `RecheckPS`
/// sample that started at `sample_started_ns`.
///
/// Strictly enforces BOTH the `120ms` (`exit_wait_limit_ns`) exit-wait cap and
/// the `200ms` (`recheck_limit_ns`) total recheck budget so the remaining time
/// is reserved for a complete PF + process-tree resample.
#[inline]
pub fn recheck_exit_wait_budget_ns(
    sample_started_ns: MonotonicNs,
    now_ns: MonotonicNs,
    exit_wait_limit_ns: u64,
    recheck_limit_ns: u64,
) -> u64 {
    if now_ns < sample_started_ns {
        return 0;
    }
    let elapsed = now_ns - sample_started_ns;
    exit_wait_limit_ns.min(recheck_limit_ns).saturating_sub(elapsed)
}

/// Compute remaining total `200ms` recheck budget in nanoseconds.
#[inline]
pub fn recheck_total_remaining_ns(
    sample_started_ns: MonotonicNs,
    now_ns: MonotonicNs,
    recheck_limit_ns: u64,
) -> u64 {
    if now_ns < sample_started_ns {
        return 0;
    }
    recheck_limit_ns.saturating_sub(now_ns - sample_started_ns)
}

/// Synchronously wait up to `timeout_ns` for `pid` to exit using macOS
/// `kqueue(EVFILT_PROC | NOTE_EXIT)`, bounded by `CLOCK_MONOTONIC`.
pub fn wait_for_proc_exit_kqueue(pid: u32, timeout_ns: u64) -> ProcExitWait {
    if timeout_ns == 0 {
        return ProcExitWait::TimedOut;
    }
    if pid == 0 || i32::try_from(pid).is_err() {
        return ProcExitWait::AlreadyGoneOrUnwatchable;
    }

    let Ok(kq) = OwnedKqueueFd::create() else {
        return ProcExitWait::AlreadyGoneOrUnwatchable;
    };
    match kq.register_proc_exit(pid) {
        Ok(true) => {}
        Ok(false) | Err(_) => return ProcExitWait::AlreadyGoneOrUnwatchable,
    }

    let deadline_ns = ffi::monotonic_now_ns().saturating_add(timeout_ns);
    let mut event: libc::kevent = unsafe { std::mem::zeroed() };

    loop {
        let now_ns = ffi::monotonic_now_ns();
        let remaining_ns = deadline_ns.saturating_sub(now_ns);
        if remaining_ns == 0 {
            return ProcExitWait::TimedOut;
        }
        let ts = libc::timespec {
            tv_sec: (remaining_ns / NS_PER_SEC) as libc::time_t,
            tv_nsec: (remaining_ns % NS_PER_SEC) as libc::c_long,
        };
        // SAFETY: `kq` is valid, `event` is writable for 1 element, `ts` is a
        // valid non-negative relative timeout.
        let rc = unsafe {
            libc::kevent(
                kq.as_raw_fd(),
                std::ptr::null(),
                0,
                &mut event,
                1,
                &ts,
            )
        };
        if rc > 0 {
            if (event.flags & libc::EV_ERROR) != 0 {
                return ProcExitWait::AlreadyGoneOrUnwatchable;
            }
            if (event.fflags & libc::NOTE_EXIT) != 0 {
                return ProcExitWait::Exited;
            }
            continue;
        }
        if rc == 0 {
            return ProcExitWait::TimedOut;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return ProcExitWait::AlreadyGoneOrUnwatchable;
    }
}

/// Non-blocking poll of an [`OwnedKqueueFd`] for a pending `NOTE_EXIT` event.
enum PollKqueueOutcome {
    Exited { raw_status: i64 },
    ErrorEvent { errno: i32 },
    Pending,
    OsError(std::io::Error),
}

fn poll_kqueue_once(kq: &OwnedKqueueFd) -> PollKqueueOutcome {
    let mut event: libc::kevent = unsafe { std::mem::zeroed() };
    let zero_ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    loop {
        // SAFETY: `kq` is a valid kqueue fd, `event` is writable for 1 slot,
        // and `zero_ts` requests an immediate non-blocking poll.
        let rc = unsafe {
            libc::kevent(
                kq.as_raw_fd(),
                std::ptr::null(),
                0,
                &mut event,
                1,
                &zero_ts,
            )
        };
        if rc > 0 {
            if (event.flags & libc::EV_ERROR) != 0 {
                return PollKqueueOutcome::ErrorEvent {
                    errno: event.data as i32,
                };
            }
            if (event.fflags & libc::NOTE_EXIT) != 0 {
                return PollKqueueOutcome::Exited {
                    raw_status: event.data as i64,
                };
            }
            continue;
        }
        if rc == 0 {
            return PollKqueueOutcome::Pending;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return PollKqueueOutcome::OsError(err);
    }
}

/// Outcome of [`watch_gateway_exit`] / [`watch_gateway_exit_pinned`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayExit {
    /// Target `cfc-gateway` process exited (`EVFILT_PROC | NOTE_EXIT` fired).
    Exited { pid: u32, raw_status: i64 },
    /// Target `cfc-gateway` was already gone (`ESRCH`) when `EVFILT_PROC` was registered.
    AlreadyGone { pid: u32 },
    /// Post-registration birth/credential/path check failed (PID reused or identity drifted).
    IdentityChanged { pid: u32 },
    /// Watcher was cleanly cancelled via `shutdown_tx` before the gateway exited.
    WatchCancelled { pid: u32 },
}

/// Asynchronously watch `gateway_pid` using macOS `kqueue(EVFILT_PROC | NOTE_EXIT)`
/// so `cm-helper` immediately terminates Mihomo and exits if `cfc-gateway` dies.
///
/// Backed by a nested Darwin `kqueue` descriptor registered in Tokio's reactor
/// via [`AsyncFd`]: zero polling, zero dedicated OS threads, and completely
/// cancellation-safe (dropping the future immediately closes the `kqueue` FD).
pub async fn watch_gateway_exit(gateway_pid: u32) -> Result<GatewayExit, AuditError> {
    if gateway_pid <= 1 || i32::try_from(gateway_pid).is_err() {
        return Err(AuditError::InvalidArgument(
            "gateway_pid must be in 2..=i32::MAX",
        ));
    }
    let kq = OwnedKqueueFd::create()
        .map_err(|e| AuditError::KqueueFailed(format!("kqueue() failed: {e}")))?;
    if !kq
        .register_proc_exit(gateway_pid)
        .map_err(|e| AuditError::KqueueFailed(format!("EVFILT_PROC register failed: {e}")))?
    {
        return Ok(GatewayExit::AlreadyGone { pid: gateway_pid });
    }
    await_kqueue_exit(kq, gateway_pid).await
}

/// Bracketed race-free gateway exit watcher: registers
/// `kqueue(EVFILT_PROC | NOTE_EXIT)` FIRST, then immediately verifies
/// [`ffi::process_birth`] against `(expected_uid, expected_gid, expected_birth_us,
/// expected_path)` so a rapid exit + PID reuse before registration is caught
/// fail-closed with [`GatewayExit::IdentityChanged`].
pub async fn watch_gateway_exit_pinned(
    gateway_pid: u32,
    expected_uid: u32,
    expected_gid: u32,
    expected_birth_us: u64,
    expected_path: Option<&str>,
) -> Result<GatewayExit, AuditError> {
    if gateway_pid <= 1 || i32::try_from(gateway_pid).is_err() {
        return Err(AuditError::InvalidArgument(
            "gateway_pid must be in 2..=i32::MAX",
        ));
    }
    if expected_birth_us == 0
        || expected_uid == u32::MAX
        || expected_gid == u32::MAX
        || expected_path == Some("")
    {
        return Err(AuditError::InvalidArgument(
            "invalid pinned gateway identity arguments",
        ));
    }

    let kq = OwnedKqueueFd::create()
        .map_err(|e| AuditError::KqueueFailed(format!("kqueue() failed: {e}")))?;
    if !kq
        .register_proc_exit(gateway_pid)
        .map_err(|e| AuditError::KqueueFailed(format!("EVFILT_PROC register failed: {e}")))?
    {
        return Ok(GatewayExit::AlreadyGone { pid: gateway_pid });
    }

    // Verify birth/credentials/path AFTER kqueue registration to close the
    // register-vs-PID-reuse TOCTOU gap.
    let observed = ffi::process_birth(
        gateway_pid as i32,
        expected_uid,
        expected_gid,
        expected_path,
    );
    if observed != Some(expected_birth_us) {
        // Distinguish "already exited between register and process_birth" from
        // "different live process now owns this PID".
        if let PollKqueueOutcome::Exited { raw_status } = poll_kqueue_once(&kq) {
            return Ok(GatewayExit::Exited {
                pid: gateway_pid,
                raw_status,
            });
        }
        return Ok(GatewayExit::IdentityChanged { pid: gateway_pid });
    }

    await_kqueue_exit(kq, gateway_pid).await
}

async fn await_kqueue_exit(kq: OwnedKqueueFd, pid: u32) -> Result<GatewayExit, AuditError> {
    // Fast-path check in case the process exited between register and AsyncFd wrap.
    match poll_kqueue_once(&kq) {
        PollKqueueOutcome::Exited { raw_status } => {
            return Ok(GatewayExit::Exited { pid, raw_status });
        }
        PollKqueueOutcome::ErrorEvent { errno } => {
            if errno == libc::ESRCH {
                return Ok(GatewayExit::AlreadyGone { pid });
            }
            return Err(AuditError::KqueueFailed(format!(
                "kevent EV_ERROR errno={errno}"
            )));
        }
        PollKqueueOutcome::OsError(e) => {
            return Err(AuditError::KqueueFailed(format!("kevent poll failed: {e}")));
        }
        PollKqueueOutcome::Pending => {}
    }

    let async_fd = AsyncFd::with_interest(kq, Interest::READABLE)
        .map_err(|e| AuditError::KqueueFailed(format!("AsyncFd registration failed: {e}")))?;

    loop {
        let mut guard = async_fd
            .readable()
            .await
            .map_err(|e| AuditError::KqueueFailed(format!("AsyncFd readable wait failed: {e}")))?;

        match poll_kqueue_once(async_fd.get_ref()) {
            PollKqueueOutcome::Exited { raw_status } => {
                return Ok(GatewayExit::Exited { pid, raw_status });
            }
            PollKqueueOutcome::ErrorEvent { errno } => {
                if errno == libc::ESRCH {
                    return Ok(GatewayExit::AlreadyGone { pid });
                }
                return Err(AuditError::KqueueFailed(format!(
                    "kevent EV_ERROR errno={errno}"
                )));
            }
            PollKqueueOutcome::OsError(e) => {
                return Err(AuditError::KqueueFailed(format!("kevent poll failed: {e}")));
            }
            PollKqueueOutcome::Pending => {
                guard.clear_ready();
            }
        }
    }
}

/// Asynchronously wait up to `timeout_ns` for transient `pid` to exit using
/// macOS `kqueue(EVFILT_PROC | NOTE_EXIT)` without blocking a Tokio worker
/// thread, bounded by `CLOCK_MONOTONIC`.
pub async fn wait_for_proc_exit_async(pid: u32, timeout_ns: u64) -> ProcExitWait {
    if timeout_ns == 0 {
        return ProcExitWait::TimedOut;
    }
    if pid == 0 || i32::try_from(pid).is_err() {
        return ProcExitWait::AlreadyGoneOrUnwatchable;
    }
    let Ok(kq) = OwnedKqueueFd::create() else {
        return ProcExitWait::AlreadyGoneOrUnwatchable;
    };
    match kq.register_proc_exit(pid) {
        Ok(true) => {}
        Ok(false) | Err(_) => return ProcExitWait::AlreadyGoneOrUnwatchable,
    }

    let deadline_ns = ffi::monotonic_now_ns().saturating_add(timeout_ns);
    let fut = await_kqueue_exit(kq, pid);
    tokio::pin!(fut);

    loop {
        let remaining_ns = deadline_ns.saturating_sub(ffi::monotonic_now_ns());
        if remaining_ns == 0 {
            return ProcExitWait::TimedOut;
        }
        match tokio::time::timeout(Duration::from_nanos(remaining_ns), &mut fut).await {
            Ok(Ok(GatewayExit::Exited { .. })) => return ProcExitWait::Exited,
            Ok(Ok(
                GatewayExit::AlreadyGone { .. }
                | GatewayExit::IdentityChanged { .. }
                | GatewayExit::WatchCancelled { .. },
            ))
            | Ok(Err(_)) => return ProcExitWait::AlreadyGoneOrUnwatchable,
            Err(_) => {
                // Re-verify against `CLOCK_MONOTONIC` (in case of short timer wakeup).
                if ffi::monotonic_now_ns() >= deadline_ns {
                    return ProcExitWait::TimedOut;
                }
            }
        }
    }
}

/// Spawn a detached background task that watches `gateway_pid` via
/// [`watch_gateway_exit`], invokes `on_gateway_exit` (e.g. `killpg` Mihomo +
/// cleanup `/private/var/run/clash-monitor-<uid>`), and flips `shutdown_tx` to
/// `true` so the Audit Actor and IPC server exit immediately.
pub fn spawn_gateway_exit_watcher<F, Fut>(
    gateway_pid: u32,
    shutdown_tx: watch::Sender<bool>,
    on_gateway_exit: F,
) -> tokio::task::JoinHandle<Result<GatewayExit, AuditError>>
where
    F: FnOnce(Result<GatewayExit, AuditError>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        let mut shutdown_rx = shutdown_tx.subscribe();
        let outcome = tokio::select! {
            biased;
            res = watch_gateway_exit(gateway_pid) => res,
            _ = async {
                while !*shutdown_rx.borrow() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            } => {
                return Ok(GatewayExit::WatchCancelled { pid: gateway_pid });
            }
        };
        let _ = shutdown_tx.send(true);
        on_gateway_exit(outcome.clone()).await;
        outcome
    })
}

// ---------------------------------------------------------------------------
// Listener Ownership Helpers (`status.c` FFI)
// ---------------------------------------------------------------------------

/// Verify that the supervised built-in Mihomo process exclusively owns
/// `127.0.0.1:<port>` with exact `(pid, birth_us, nobody_uid, nobody_gid,
/// expected_path)` and ZERO unexpected extra TCP listeners or sensitive UDP
/// binds (`strict_no_extra = true`, per §3.4 & §4.1).
pub fn verify_managed_mihomo_listener(
    pid: u32,
    birth_us: u64,
    nobody_uid: u32,
    nobody_gid: u32,
    expected_path: &str,
    port: u16,
) -> Result<(), ListenerResult> {
    let Ok(pid_i32) = i32::try_from(pid) else {
        return Err(ListenerResult::Invalid);
    };
    let res = ffi::check_listener(
        pid_i32,
        birth_us,
        nobody_uid,
        nobody_gid,
        Some(expected_path),
        port,
        true,
    );
    if res.is_owned() {
        Ok(())
    } else {
        Err(res)
    }
}

/// Verify that `cfc-gateway` exclusively owns Listener 1A `127.0.0.1:<app_port>`
/// (`strict_no_extra = false`, since the gateway legitimately binds Listener 1B
/// `<internal_port>` in parallel).
pub fn verify_gateway_listener(
    gateway_pid: u32,
    gateway_birth_us: u64,
    expected_uid: u32,
    expected_gid: u32,
    expected_path: Option<&str>,
    app_port: u16,
) -> Result<(), ListenerResult> {
    let Ok(pid_i32) = i32::try_from(gateway_pid) else {
        return Err(ListenerResult::Invalid);
    };
    let res = ffi::check_listener(
        pid_i32,
        gateway_birth_us,
        expected_uid,
        expected_gid,
        expected_path,
        app_port,
        false,
    );
    if res.is_owned() {
        Ok(())
    } else {
        Err(res)
    }
}

// ---------------------------------------------------------------------------
// Heartbeat Wire DTOs (§3.3) & Priority Outbound Channel
// ---------------------------------------------------------------------------

/// Operating mode of `cm-helper` for audit policy enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditMode {
    /// External Clash Verge Rev TUN mode: Mihomo is never started or probed.
    External,
    /// Built-in managed Mihomo mode: Mihomo listener & config invariants are
    /// audited, and PF tampering immediately kills Mihomo.
    Managed,
}

/// Managed Mihomo status snapshot embedded inside [`AuditHeartbeat`] (§3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoHeartbeatStatus {
    pub active: bool,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birth_us: Option<u64>,
    pub listener_owned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_epoch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_group: Option<String>,
    #[serde(default)]
    pub active_chain: Vec<String>,
    pub tun_disabled: bool,
    pub mode_global: bool,
    pub restart_count: u32,
}

/// Wire payload for `0x03 Heartbeat` (`Helper -> Gateway`), matching
/// `docs/M-1-ARCHITECTURE-DECISIONS.md` §3.3.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditHeartbeat {
    pub seq: u64,
    pub checked_monotonic_ns: MonotonicNs,
    pub ok: bool,
    // Local only. A clean process tree may start a stopped core. This flag
    // never grants network access and cannot be supplied by a wire message.
    #[serde(skip)]
    pub(crate) managed_bootstrap: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub pf_ok: bool,
    pub process_count: usize,
    pub recheck_ps: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub santa: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updates: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo: Option<MihomoHeartbeatStatus>,
}

impl AuditHeartbeat {
    pub fn allows_config_at(&self, now_ns: MonotonicNs) -> bool {
        self.is_valid_at(now_ns)
            && self.pf_ok
            && !self.recheck_ps
            && (self.ok || self.managed_bootstrap)
            && self.santa.as_ref().is_none_or(|s| s["ok"] == true)
    }

    /// Convert [`Self::checked_monotonic_ns`] to floating-point seconds for
    /// M1 `HelperResponse::AuditSample` compatibility.
    #[inline]
    pub fn checked_monotonic_secs(&self) -> f64 {
        (self.checked_monotonic_ns as f64) / (NS_PER_SEC as f64)
    }

    /// Check whether this heartbeat is internally consistent and fresh at
    /// `now_ns` (`0 <= now_ns - checked_monotonic_ns < AUDIT_LEASE_NS`).
    #[inline]
    pub fn is_valid_at(&self, now_ns: MonotonicNs) -> bool {
        !(self.ok && self.recheck_ps)
            && self.checked_monotonic_ns > 0
            && now_ns >= self.checked_monotonic_ns
            && (now_ns - self.checked_monotonic_ns) < AUDIT_LEASE_NS
    }
}

/// Outcome of publishing a heartbeat via [`HeartbeatSender::publish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatPublishOutcome {
    /// Enqueued immediately into the high-priority `mpsc` lane AND stored in `watch`.
    Queued,
    /// High-priority `mpsc` lane was temporarily full (e.g. stalled peer); the
    /// latest heartbeat was stored atomically in `watch` without blocking the
    /// Audit Actor.
    CoalescedInWatch,
    /// Outbound receiver has been dropped.
    Disconnected,
}

/// Item emitted by [`PriorityOutboundReceiver::recv`].
#[derive(Debug, Clone, PartialEq)]
pub enum OutboundItem<T> {
    /// High-priority `0x03 Heartbeat` frame — ALWAYS prioritized ahead of [`Self::Rpc`].
    Heartbeat(AuditHeartbeat),
    /// Normal-priority RPC response frame (e.g. `0x20 Response` for `DelayProbe` / `ApplyConfig`).
    Rpc(T),
}

/// High-priority heartbeat publisher owned by [`AuditActor`].
///
/// Combines a lock-free `watch` snapshot (for instant O(1) `QueryAuditSample`
/// reads and backpressure coalescing) with a dedicated high-priority `mpsc`
/// lane so ordered transitions (`recheck_ps=true` -> `recheck_ps=false`) are
/// never dropped and NEVER queue behind slow RPCs.
#[derive(Debug, Clone)]
pub struct HeartbeatSender {
    prio_tx: mpsc::Sender<AuditHeartbeat>,
    latest_tx: watch::Sender<Option<AuditHeartbeat>>,
}

impl HeartbeatSender {
    /// Publish a heartbeat without blocking the Audit Actor.
    pub fn publish(&self, hb: AuditHeartbeat) -> HeartbeatPublishOutcome {
        debug_assert!(
            !(hb.ok && hb.recheck_ps),
            "AuditHeartbeat invariant violated: ok=true with recheck_ps=true"
        );
        let _ = self.latest_tx.send(Some(hb.clone()));
        match self.prio_tx.try_send(hb) {
            Ok(()) => HeartbeatPublishOutcome::Queued,
            Err(mpsc::error::TrySendError::Full(_)) => HeartbeatPublishOutcome::CoalescedInWatch,
            Err(mpsc::error::TrySendError::Closed(_)) => HeartbeatPublishOutcome::Disconnected,
        }
    }

    /// Subscribe to the latest [`AuditHeartbeat`] snapshot (O(1) read for
    /// `QueryAuditSample` RPC handlers without touching the Audit Actor loop).
    pub fn subscribe_latest(&self) -> watch::Receiver<Option<AuditHeartbeat>> {
        self.latest_tx.subscribe()
    }

    /// Return a clone of the most recently published heartbeat, if any.
    pub fn latest(&self) -> Option<AuditHeartbeat> {
        self.latest_tx.borrow().clone()
    }
}

/// Normal-priority sender for RPC responses (`DelayProbe`, `ApplyConfig`,
/// `GetProxies`, etc.).
#[derive(Debug)]
pub struct RpcOutboundSender<T> {
    rpc_tx: mpsc::Sender<T>,
}

impl<T> Clone for RpcOutboundSender<T> {
    fn clone(&self) -> Self {
        Self {
            rpc_tx: self.rpc_tx.clone(),
        }
    }
}

impl<T> RpcOutboundSender<T> {
    /// Queue a normal-priority RPC outbound item (awaits backpressure if full).
    pub async fn send(&self, item: T) -> Result<(), mpsc::error::SendError<T>> {
        self.rpc_tx.send(item).await
    }

    /// Attempt to queue a normal-priority RPC item without awaiting.
    pub fn try_send(&self, item: T) -> Result<(), mpsc::error::TrySendError<T>> {
        self.rpc_tx.try_send(item)
    }
}

/// Strictly prioritized outbound multiplexer consumed by `cm-helper`'s IPC
/// socket writer task.
///
/// Invariant: whenever ANY heartbeat is ready (in the high-priority `mpsc` lane
/// OR coalesced in the `watch` lane with `seq > last_emitted_seq`), [`Self::recv`]
/// ALWAYS returns [`OutboundItem::Heartbeat`] before dequeuing ANY [`OutboundItem::Rpc`].
pub struct PriorityOutboundReceiver<T> {
    prio_rx: mpsc::Receiver<AuditHeartbeat>,
    latest_rx: watch::Receiver<Option<AuditHeartbeat>>,
    rpc_rx: mpsc::Receiver<T>,
    prio_closed: bool,
    watch_closed: bool,
    rpc_closed: bool,
    last_emitted_seq: Option<u64>,
}

impl<T> PriorityOutboundReceiver<T> {
    #[inline]
    fn is_newer_seq(&self, seq: u64) -> bool {
        self.last_emitted_seq.map_or(true, |prev| seq > prev)
    }

    /// Try to extract a pending heartbeat without blocking, checking the
    /// ordered `mpsc` lane first and the coalesced `watch` fallback second.
    fn try_recv_heartbeat(&mut self) -> Option<AuditHeartbeat> {
        if !self.prio_closed {
            loop {
                match self.prio_rx.try_recv() {
                    Ok(hb) => {
                        if self.is_newer_seq(hb.seq) {
                            self.last_emitted_seq = Some(hb.seq);
                            // Advance watch cursor if it matches or lags behind.
                            let _ = self.latest_rx.borrow_and_update();
                            return Some(hb);
                        }
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        self.prio_closed = true;
                        break;
                    }
                }
            }
        }
        self.take_newer_watch_heartbeat()
    }

    fn take_newer_watch_heartbeat(&mut self) -> Option<AuditHeartbeat> {
        let maybe_hb = self.latest_rx.borrow_and_update().clone();
        if let Some(hb) = maybe_hb {
            if self.is_newer_seq(hb.seq) {
                self.last_emitted_seq = Some(hb.seq);
                return Some(hb);
            }
        }
        None
    }

    /// Receive the next outbound item, strictly prioritizing heartbeats over
    /// normal RPC responses.
    pub async fn recv(&mut self) -> Option<OutboundItem<T>> {
        if let Some(hb) = self.try_recv_heartbeat() {
            return Some(OutboundItem::Heartbeat(hb));
        }

        loop {
            let hb_active = !self.prio_closed || !self.watch_closed;
            match (hb_active, !self.rpc_closed) {
                (false, false) => {
                    return self
                        .take_newer_watch_heartbeat()
                        .map(OutboundItem::Heartbeat);
                }
                (true, false) => {
                    if !self.prio_closed && !self.watch_closed {
                        tokio::select! {
                            biased;
                            hb = self.prio_rx.recv() => match hb {
                                Some(h) if self.is_newer_seq(h.seq) => {
                                    self.last_emitted_seq = Some(h.seq);
                                    let _ = self.latest_rx.borrow_and_update();
                                    return Some(OutboundItem::Heartbeat(h));
                                }
                                Some(_) => continue,
                                None => {
                                    self.prio_closed = true;
                                    if let Some(h) = self.take_newer_watch_heartbeat() {
                                        return Some(OutboundItem::Heartbeat(h));
                                    }
                                }
                            },
                            changed = self.latest_rx.changed() => {
                                if changed.is_ok() {
                                    if let Some(h) = self.take_newer_watch_heartbeat() {
                                        return Some(OutboundItem::Heartbeat(h));
                                    }
                                } else {
                                    self.watch_closed = true;
                                }
                            }
                        }
                    } else if !self.prio_closed {
                        match self.prio_rx.recv().await {
                            Some(h) if self.is_newer_seq(h.seq) => {
                                self.last_emitted_seq = Some(h.seq);
                                return Some(OutboundItem::Heartbeat(h));
                            }
                            Some(_) => continue,
                            None => self.prio_closed = true,
                        }
                    } else {
                        if self.latest_rx.changed().await.is_ok() {
                            if let Some(h) = self.take_newer_watch_heartbeat() {
                                return Some(OutboundItem::Heartbeat(h));
                            }
                        } else {
                            self.watch_closed = true;
                        }
                    }
                }
                (false, true) => {
                    if let Some(h) = self.take_newer_watch_heartbeat() {
                        return Some(OutboundItem::Heartbeat(h));
                    }
                    match self.rpc_rx.recv().await {
                        Some(rpc) => return Some(OutboundItem::Rpc(rpc)),
                        None => {
                            self.rpc_closed = true;
                            return None;
                        }
                    }
                }
                (true, true) => {
                    if !self.prio_closed && !self.watch_closed {
                        tokio::select! {
                            biased;
                            hb = self.prio_rx.recv() => match hb {
                                Some(h) if self.is_newer_seq(h.seq) => {
                                    self.last_emitted_seq = Some(h.seq);
                                    let _ = self.latest_rx.borrow_and_update();
                                    return Some(OutboundItem::Heartbeat(h));
                                }
                                Some(_) => continue,
                                None => {
                                    self.prio_closed = true;
                                    if let Some(h) = self.take_newer_watch_heartbeat() {
                                        return Some(OutboundItem::Heartbeat(h));
                                    }
                                }
                            },
                            changed = self.latest_rx.changed() => {
                                if changed.is_ok() {
                                    if let Some(h) = self.take_newer_watch_heartbeat() {
                                        return Some(OutboundItem::Heartbeat(h));
                                    }
                                } else {
                                    self.watch_closed = true;
                                }
                            }
                            rpc = self.rpc_rx.recv() => match rpc {
                                Some(r) => return Some(OutboundItem::Rpc(r)),
                                None => self.rpc_closed = true,
                            }
                        }
                    } else if !self.prio_closed {
                        tokio::select! {
                            biased;
                            hb = self.prio_rx.recv() => match hb {
                                Some(h) if self.is_newer_seq(h.seq) => {
                                    self.last_emitted_seq = Some(h.seq);
                                    return Some(OutboundItem::Heartbeat(h));
                                }
                                Some(_) => continue,
                                None => self.prio_closed = true,
                            },
                            rpc = self.rpc_rx.recv() => match rpc {
                                Some(r) => return Some(OutboundItem::Rpc(r)),
                                None => self.rpc_closed = true,
                            }
                        }
                    } else {
                        tokio::select! {
                            biased;
                            changed = self.latest_rx.changed() => {
                                if changed.is_ok() {
                                    if let Some(h) = self.take_newer_watch_heartbeat() {
                                        return Some(OutboundItem::Heartbeat(h));
                                    }
                                } else {
                                    self.watch_closed = true;
                                }
                            }
                            rpc = self.rpc_rx.recv() => match rpc {
                                Some(r) => return Some(OutboundItem::Rpc(r)),
                                None => self.rpc_closed = true,
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Construct a prioritized outbound channel pair separating high-priority
/// `0x03 Heartbeat` messages from normal-priority RPC responses (`0x20`).
pub fn outbound_priority_channel<T>(
    heartbeat_capacity: usize,
    rpc_capacity: usize,
) -> (
    HeartbeatSender,
    RpcOutboundSender<T>,
    PriorityOutboundReceiver<T>,
) {
    let hb_cap = heartbeat_capacity.max(1);
    let rpc_cap = rpc_capacity.max(1);
    let (prio_tx, prio_rx) = mpsc::channel(hb_cap);
    let (latest_tx, latest_rx) = watch::channel(None);
    let (rpc_tx, rpc_rx) = mpsc::channel(rpc_cap);

    (
        HeartbeatSender { prio_tx, latest_tx },
        RpcOutboundSender { rpc_tx },
        PriorityOutboundReceiver {
            prio_rx,
            latest_rx,
            rpc_rx,
            prio_closed: false,
            watch_closed: false,
            rpc_closed: false,
            last_emitted_seq: None,
        },
    )
}

// ---------------------------------------------------------------------------
// Independent Audit Actor (750ms `CLOCK_MONOTONIC` Loop)
// ---------------------------------------------------------------------------

/// Pluggable process snapshot source for [`AuditActor`].
pub trait ProcessSnapshotSource: Send + Sync {
    fn capture_snapshot(&self, uid: u32, gid: u32) -> BoxFuture<'_, Result<AuditSnapshot, String>>;
}

/// Live Darwin process snapshot source backed by [`ffi::audit_processes`] via
/// `spawn_blocking` so kernel sysctls never stall Tokio reactor polls.
#[derive(Debug, Clone, Copy, Default)]
pub struct LiveFfiProcessSource;

impl ProcessSnapshotSource for LiveFfiProcessSource {
    fn capture_snapshot(&self, uid: u32, gid: u32) -> BoxFuture<'_, Result<AuditSnapshot, String>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || ffi::audit_processes(uid, gid))
                .await
                .map_err(|e| format!("进程快照任务异常终止: {e}"))?
                .map_err(|e| format!("读取进程身份快照失败: {e}"))
        })
    }
}

/// Pluggable transient `/bin/ps` exit waiter for [`AuditActor`].
pub trait ProcExitWaiter: Send + Sync {
    fn wait_for_exit(&self, pid: u32, timeout_ns: u64) -> BoxFuture<'_, ProcExitWait>;
}

/// Production macOS `kqueue(EVFILT_PROC | NOTE_EXIT)` exit waiter.
#[derive(Debug, Clone, Copy, Default)]
pub struct KqueueExitWaiter;

impl ProcExitWaiter for KqueueExitWaiter {
    fn wait_for_exit(&self, pid: u32, timeout_ns: u64) -> BoxFuture<'_, ProcExitWait> {
        Box::pin(wait_for_proc_exit_async(pid, timeout_ns))
    }
}

/// Managed-mode Mihomo inspection and emergency-kill hook for [`AuditActor`].
pub trait MihomoAuditor: Send + Sync {
    /// Inspect managed Mihomo listener ownership (`cm_check_listener` with
    /// `strict_no_extra = true`) and runtime invariants (`tun_disabled`,
    /// `mode_global`).
    ///
    /// Returns `Ok(status)` when healthy or `Err((reason, optional_status))`
    /// when Mihomo is unhealthy or missing.
    fn inspect_mihomo(
        &self,
    ) -> BoxFuture<'_, Result<MihomoHeartbeatStatus, (String, Option<MihomoHeartbeatStatus>)>>;

    /// Invoked immediately when PF verification fails in [`AuditMode::Managed`]
    /// so the supervisor can `killpg` Mihomo before emitting the `ok=false`
    /// heartbeat (§3.4).
    fn on_pf_tampered(&self, reason: &str) -> BoxFuture<'_, ()>;
}

/// Pluggable live `cfc-gateway` Listener 1A ownership verifier (`M-1 §2.1`).
///
/// Checked every `750ms` (< 1s) inside [`AuditActor::run_once`]; loss of
/// `127.0.0.1:<app_port>` ownership immediately triggers Mihomo kill +
/// PF lockdown-only degradation.
pub trait GatewayListenerChecker: Send + Sync {
    fn check_gateway_listener(&self) -> BoxFuture<'_, Result<(), ListenerResult>>;
    fn on_gateway_listener_lost(&self, result: ListenerResult) -> BoxFuture<'_, ()>;
}

/// Configuration for [`AuditActor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditActorConfig {
    pub expected_uid: u32,
    pub expected_gid: u32,
    pub mode: AuditMode,
    pub interval_ns: u64,
    pub exit_wait_limit_ns: u64,
    pub recheck_limit_ns: u64,
}

impl AuditActorConfig {
    /// Canonical production configuration (`750ms` interval, `120ms` exit wait,
    /// `200ms` total recheck budget, `expected_gid = 60000 + expected_uid`).
    pub fn for_uid(expected_uid: u32, mode: AuditMode) -> Option<Self> {
        if expected_uid == 0 || expected_uid == u32::MAX {
            return None;
        }
        let expected_gid = expected_uid.checked_add(PROTECTED_GID_OFFSET)?;
        if expected_gid == u32::MAX {
            return None;
        }
        Some(Self {
            expected_uid,
            expected_gid,
            mode,
            interval_ns: AUDIT_INTERVAL_NS,
            exit_wait_limit_ns: EXIT_WAIT_LIMIT_NS,
            recheck_limit_ns: RECHECK_LIMIT_NS,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingRecheck {
    pid: u32,
    first_started_ns: MonotonicNs,
}

/// Independent Audit Actor running on a dedicated `750ms` (`CLOCK_MONOTONIC`)
/// loop, completely decoupled from slow RPC handlers (`DelayProbe`, `ApplyConfig`).
pub struct AuditActor {
    config: AuditActorConfig,
    clock: Arc<dyn AuditClock>,
    auditor: ProcessTreeAuditor,
    pf_checker: Arc<dyn PfChecker>,
    process_source: Arc<dyn ProcessSnapshotSource>,
    exit_waiter: Arc<dyn ProcExitWaiter>,
    mihomo_auditor: Option<Arc<dyn MihomoAuditor>>,
    gateway_listener_checker: Option<Arc<dyn GatewayListenerChecker>>,
    santa_rx: Option<watch::Receiver<Option<serde_json::Value>>>,
    updates_rx: Option<watch::Receiver<Option<serde_json::Value>>>,
    heartbeat_tx: HeartbeatSender,
    shutdown_rx: watch::Receiver<bool>,
    trigger_rx: Option<mpsc::Receiver<()>>,
    seq: u64,
    pending_recheck: Option<PendingRecheck>,
}

impl AuditActor {
    /// Construct an [`AuditActor`] with explicit pluggable dependencies.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: AuditActorConfig,
        clock: Arc<dyn AuditClock>,
        pf_checker: Arc<dyn PfChecker>,
        process_source: Arc<dyn ProcessSnapshotSource>,
        exit_waiter: Arc<dyn ProcExitWaiter>,
        mihomo_auditor: Option<Arc<dyn MihomoAuditor>>,
        heartbeat_tx: HeartbeatSender,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        let auditor = ProcessTreeAuditor::new(config.expected_uid, config.expected_gid);
        Self {
            config,
            clock,
            auditor,
            pf_checker,
            process_source,
            exit_waiter,
            mihomo_auditor,
            gateway_listener_checker: None,
            santa_rx: None,
            updates_rx: None,
            heartbeat_tx,
            shutdown_rx,
            trigger_rx: None,
            seq: 0,
            pending_recheck: None,
        }
    }

    /// Construct a production [`AuditActor`] using [`SystemMonotonicClock`],
    /// [`PfctlVerifier`], [`LiveFfiProcessSource`], and [`KqueueExitWaiter`].
    pub fn live(
        config: AuditActorConfig,
        pf_baseline: PfBaseline,
        mihomo_auditor: Option<Arc<dyn MihomoAuditor>>,
        heartbeat_tx: HeartbeatSender,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        Self::new(
            config,
            Arc::new(SystemMonotonicClock),
            Arc::new(PfctlVerifier::new(pf_baseline)),
            Arc::new(LiveFfiProcessSource),
            Arc::new(KqueueExitWaiter),
            mihomo_auditor,
            heartbeat_tx,
            shutdown_rx,
        )
    }

    /// Attach non-blocking asynchronous Santa / Claude-updates snapshot feeds.
    pub fn with_auxiliary_feeds(
        mut self,
        santa_rx: Option<watch::Receiver<Option<serde_json::Value>>>,
        updates_rx: Option<watch::Receiver<Option<serde_json::Value>>>,
    ) -> Self {
        self.santa_rx = santa_rx;
        self.updates_rx = updates_rx;
        self
    }

    /// Attach an optional `cfc-gateway` Listener 1A ownership verifier (`M-1 §2.1`).
    pub fn with_gateway_listener_checker(
        mut self,
        checker: Arc<dyn GatewayListenerChecker>,
    ) -> Self {
        self.gateway_listener_checker = Some(checker);
        self
    }

    /// Attach an optional event-driven wake trigger (e.g. Mihomo crash) that
    /// interrupts the `750ms` sleep to publish a fresh heartbeat immediately.
    pub fn with_trigger(mut self, trigger_rx: mpsc::Receiver<()>) -> Self {
        self.trigger_rx = Some(trigger_rx);
        self
    }

    /// Read-only access to the internal [`ProcessTreeAuditor`].
    pub fn tree_auditor(&self) -> &ProcessTreeAuditor {
        &self.auditor
    }

    /// Execute a single audit cycle and publish the resulting [`AuditHeartbeat`].
    ///
    /// Returns `(heartbeat, should_wait_exit)` where `should_wait_exit` is
    /// `Some((recheck_pid, started_ns))` ONLY on the first transient verified
    /// `RecheckPS` hit.
    pub async fn run_once(&mut self) -> (AuditHeartbeat, Option<(u32, MonotonicNs)>) {
        let started_ns = self.clock.now_ns();
        self.seq = self.seq.saturating_add(1);
        let santa = self.santa_rx.as_ref().and_then(|rx| rx.borrow().clone());
        let updates = self.updates_rx.as_ref().and_then(|rx| rx.borrow().clone());

        // 1. Verify PF baseline first. Tampering in Managed mode immediately
        //    kills Mihomo and emits `ok = false` without entering `recheck_ps`.
        if let Err(pf_err) = self.pf_checker.verify_pf().await {
            let reason = truncate_reason(&pf_err.to_string());
            self.pending_recheck = None;
            let mihomo = if self.config.mode == AuditMode::Managed {
                if let Some(m) = &self.mihomo_auditor {
                    m.on_pf_tampered(&reason).await;
                    match m.inspect_mihomo().await {
                        Ok(st) => Some(st),
                        Err((_, opt_st)) => opt_st,
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let hb = AuditHeartbeat {
                seq: self.seq,
                checked_monotonic_ns: started_ns,
                ok: false,
                managed_bootstrap: false,
                reason: Some(reason),
                pf_ok: false,
                process_count: self.auditor.known_count(),
                recheck_ps: false,
                santa,
                updates,
                mihomo,
            };
            let _ = self.heartbeat_tx.publish(hb.clone());
            return (hb, None);
        }

        // 1b. Verify `cfc-gateway` still exclusively owns Listener 1A `127.0.0.1:<app_port>`
        //     (`M-1 §2.1`). Loss of ownership immediately kills managed Mihomo and
        //     transitions PF to lockdown-only degradation within `< 1s`.
        if let Some(ref gw_checker) = self.gateway_listener_checker {
            if let Err(listener_err) = gw_checker.check_gateway_listener().await {
                let reason = truncate_reason(&format!(
                    "cfc-gateway 监听归属校验失败 ({listener_err})，已降级为仅锁定模式"
                ));
                self.pending_recheck = None;
                let mihomo = if self.config.mode == AuditMode::Managed {
                    if let Some(m) = &self.mihomo_auditor {
                        m.on_pf_tampered(&reason).await;
                        match m.inspect_mihomo().await {
                            Ok(st) => Some(st),
                            Err((_, opt_st)) => opt_st,
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                gw_checker.on_gateway_listener_lost(listener_err).await;
                let hb = AuditHeartbeat {
                    seq: self.seq,
                    checked_monotonic_ns: started_ns,
                    ok: false,
                    managed_bootstrap: false,
                    reason: Some(reason),
                    pf_ok: false,
                    process_count: self.auditor.known_count(),
                    recheck_ps: false,
                    santa,
                    updates,
                    mihomo,
                };
                let _ = self.heartbeat_tx.publish(hb.clone());
                return (hb, None);
            }
        }

        // 2. Capture and evaluate the protected process tree snapshot.
        let tree_result = match self
            .process_source
            .capture_snapshot(self.config.expected_uid, self.config.expected_gid)
            .await
        {
            Ok(snapshot) => Ok(self.auditor.check_snapshot(&snapshot)),
            Err(err) => Err(err),
        };

        // 3. In Managed mode, inspect Mihomo listener ownership & invariants.
        //    In External mode, NEVER touch or report Mihomo (§3.4).
        let (mihomo_status, mihomo_err) = match (self.config.mode, &self.mihomo_auditor) {
            (AuditMode::Managed, Some(m)) => match m.inspect_mihomo().await {
                Ok(st) => {
                    if !st.active || !st.listener_owned || !st.tun_disabled || !st.mode_global {
                        (
                            Some(st),
                            Some("内置 Mihomo 监听归属或安全不变量核验未通过".to_owned()),
                        )
                    } else {
                        (Some(st), None)
                    }
                }
                Err((err, opt_st)) => (opt_st, Some(err)),
            },
            _ => (None, None),
        };

        // 4. Combine PF + ProcessTree + RecheckPS + Mihomo into final fail-closed verdict.
        let prev_recheck = self.pending_recheck.take();
        let managed_bootstrap = matches!(&tree_result, Ok(AuditTreeOutcome::Clean { .. }))
            && !prev_recheck.as_ref().is_some_and(|prev| self.auditor.is_known(prev.pid))
            && mihomo_status.as_ref().is_some_and(|m| {
                !m.active && !m.listener_owned && m.state == "stopped"
                    && m.pid.is_none() && m.birth_us.is_none()
                    && m.tun_disabled && m.mode_global
            });
        let (ok, recheck_ps, reason, next_wait) = match tree_result {
            Err(err) => (false, false, Some(truncate_reason(&err)), None),
            Ok(AuditTreeOutcome::Failed(failure)) => {
                (false, false, Some(truncate_reason(&failure.reason)), None)
            }
            Ok(AuditTreeOutcome::RecheckPs(cand)) => {
                if prev_recheck.is_some() {
                    // Second consecutive RecheckPS MUST fail closed immediately.
                    let msg = format!("{} · 系统 ps 复核仍异常", cand.reason);
                    (false, false, Some(truncate_reason(&msg)), None)
                } else if let Some(ref m_err) = mihomo_err {
                    // Hard Mihomo failure always supersedes transient RecheckPS.
                    (false, false, Some(truncate_reason(m_err)), None)
                } else {
                    self.pending_recheck = Some(PendingRecheck {
                        pid: cand.pid,
                        first_started_ns: started_ns,
                    });
                    (
                        false,
                        true,
                        Some(truncate_reason(&cand.reason)),
                        Some((cand.pid, started_ns)),
                    )
                }
            }
            Ok(AuditTreeOutcome::Clean { .. }) => {
                if let Some(prev) = prev_recheck {
                    if self.auditor.is_known(prev.pid) {
                        // Original setuid `/bin/ps` PID is still in the protected
                        // tree (e.g. dropped euid back without exiting) -> fail closed!
                        let msg = format!("系统 ps 复核时原进程仍在保护组中 pid={}", prev.pid);
                        (false, false, Some(truncate_reason(&msg)), None)
                    } else if let Some(ref m_err) = mihomo_err {
                        (false, false, Some(truncate_reason(m_err)), None)
                    } else {
                        (true, false, None, None)
                    }
                } else if let Some(ref m_err) = mihomo_err {
                    (false, false, Some(truncate_reason(m_err)), None)
                } else {
                    (true, false, None, None)
                }
            }
        };

        let hb = AuditHeartbeat {
            seq: self.seq,
            checked_monotonic_ns: started_ns,
            ok,
            managed_bootstrap,
            reason,
            pf_ok: true,
            process_count: self.auditor.known_count(),
            recheck_ps,
            santa,
            updates,
            mihomo: mihomo_status,
        };
        let _ = self.heartbeat_tx.publish(hb.clone());
        (hb, next_wait)
    }

    /// Run the dedicated audit loop until `shutdown_rx` becomes `true` or the
    /// shutdown channel closes.
    pub async fn run(mut self) {
        while !*self.shutdown_rx.borrow() {
            let (hb, maybe_wait) = self.run_once().await;
            if *self.shutdown_rx.borrow() {
                break;
            }

            if let Some((recheck_pid, first_started_ns)) = maybe_wait {
                // Bounded kqueue(EVFILT_PROC | NOTE_EXIT) wait (<= 120ms within
                // 200ms total budget), cancellable immediately on shutdown.
                let wait_budget_ns = recheck_exit_wait_budget_ns(
                    first_started_ns,
                    self.clock.now_ns(),
                    self.config.exit_wait_limit_ns,
                    self.config.recheck_limit_ns,
                );
                if wait_budget_ns > 0 {
                    let wait_fut = self.exit_waiter.wait_for_exit(recheck_pid, wait_budget_ns);
                    tokio::select! {
                        biased;
                        changed = self.shutdown_rx.changed() => {
                            if changed.is_err() || *self.shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = wait_fut => {}
                    }
                }
                // Resample immediately without sleeping `750ms`.
                continue;
            }

            // Pace next audit cycle strictly using `CLOCK_MONOTONIC`.
            let elapsed_ns = self
                .clock
                .now_ns()
                .saturating_sub(hb.checked_monotonic_ns);
            let sleep_ns = self.config.interval_ns.saturating_sub(elapsed_ns);
            if sleep_ns == 0 {
                tokio::task::yield_now().await;
                continue;
            }

            let sleep = tokio::time::sleep(Duration::from_nanos(sleep_ns));
            tokio::pin!(sleep);

            match self.trigger_rx.as_mut() {
                Some(trigger_rx) => {
                    tokio::select! {
                        biased;
                        changed = self.shutdown_rx.changed() => {
                            if changed.is_err() || *self.shutdown_rx.borrow() {
                                break;
                            }
                        }
                        triggered = trigger_rx.recv() => {
                            if triggered.is_none() {
                                self.trigger_rx = None;
                            }
                        }
                        _ = &mut sleep => {}
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        changed = self.shutdown_rx.changed() => {
                            if changed.is_err() || *self.shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = &mut sleep => {}
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::process::Command as StdCommand;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::Mutex;

    const UID: u32 = 501;
    const GID: u32 = 60_501;

    fn proc_rec(
        pid: u32,
        parent: u32,
        uid: u32,
        ruid: u32,
        gid: u32,
        rgid: u32,
        birth: u64,
    ) -> ProcessRecord {
        ProcessRecord {
            pid,
            parent,
            uid,
            ruid,
            gid,
            rgid,
            birth,
        }
    }

    fn clean_proc(pid: u32, parent: u32, birth: u64) -> ProcessRecord {
        proc_rec(pid, parent, UID, UID, GID, GID, birth)
    }

    fn unrelated_proc(pid: u32, parent: u32, birth: u64) -> ProcessRecord {
        proc_rec(pid, parent, UID, UID, 20, 20, birth)
    }

    fn bound_snapshot(
        processes: Vec<ProcessRecord>,
        ps_evidence: Option<PsCandidateEvidence>,
    ) -> AuditSnapshot {
        AuditSnapshot {
            processes,
            ps_evidence,
        }
    }

    fn ps_evidence_for(index: usize, process: ProcessRecord, raw_status: i32) -> PsCandidateEvidence {
        PsCandidateEvidence {
            index,
            process,
            raw_status,
            status: PsCheckResult::from_raw(raw_status),
        }
    }

    // -----------------------------------------------------------------------
    // 1. Pure ProcessTreeAuditor Tests
    // -----------------------------------------------------------------------

    #[test]
    fn process_tree_normal_tree_and_unrelated_processes() {
        let mut tree = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        assert_eq!(tree.expected_uid(), UID);
        assert_eq!(tree.expected_gid(), GID);

        let rows = vec![
            unrelated_proc(300, 1, 10_000),
            clean_proc(201, 1, 10_001),
            clean_proc(202, 201, 10_002),
            clean_proc(203, 202, 10_003),
        ];

        assert_eq!(
            tree.check_snapshot(&bound_snapshot(rows, None)),
            AuditTreeOutcome::Clean { process_count: 3 }
        );
        assert_eq!(tree.known_count(), 3);
        assert!(tree.is_known(201));
        assert!(tree.is_known(202));
        assert!(tree.is_known(203));
        assert!(!tree.is_known(300));

        // Snapshot with only unrelated processes is valid and tracks 0 protected procs.
        assert_eq!(
            tree.check_snapshot(&bound_snapshot(vec![unrelated_proc(300, 1, 10_000)], None)),
            AuditTreeOutcome::Clean { process_count: 0 }
        );
        assert_eq!(tree.known_count(), 0);
    }

    #[test]
    fn process_tree_reparented_orphan_and_pid_reuse_isolation() {
        let mut tree = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        let plain = unrelated_proc(300, 1, 10_000);
        let main = clean_proc(201, 1, 10_001);
        let child = clean_proc(202, 201, 10_002);
        // Descendant dropped both gid and rgid to staff (20).
        let bad = proc_rec(203, 202, UID, UID, 20, 20, 10_003);

        // Initial clean tree.
        assert_eq!(
            tree.check_snapshot(&bound_snapshot(vec![plain, main, child], None)),
            AuditTreeOutcome::Clean { process_count: 2 }
        );

        // `bad` is caught via parent `202` -> tracked in `known` as (203 -> 10_003).
        match tree.check_snapshot(&bound_snapshot(vec![bad, child, main, plain], None)) {
            AuditTreeOutcome::Failed(f) => {
                assert_eq!(f.kind, TreeFailureKind::UnexpectedCredentials { pid: 203 });
                assert!(f.reason.contains("pid=203"));
            }
            other => panic!("expected Failed for descendant gid drop, got {other:?}"),
        }
        assert_eq!(tree.known().get(&203), Some(&10_003));

        // Parent `202` and `201` exit; `bad` is reparented to `ppid=1`.
        // Because (203 -> 10_003) is in `known`, it MUST still be caught!
        let reparented_bad = proc_rec(203, 1, UID, UID, 20, 20, 10_003);
        match tree.check_snapshot(&bound_snapshot(vec![plain, reparented_bad], None)) {
            AuditTreeOutcome::Failed(f) => {
                assert_eq!(f.kind, TreeFailureKind::UnexpectedCredentials { pid: 203 });
                assert!(f.reason.contains("pid=203"));
            }
            other => panic!("expected Failed for reparented orphan, got {other:?}"),
        }

        // Grandchild spawned by the reparented orphan is ALSO pulled into tracked tree.
        let orphan_child = proc_rec(204, 203, UID, UID, 20, 20, 10_004);
        match tree.check_snapshot(&bound_snapshot(
            vec![plain, reparented_bad, orphan_child],
            None,
        )) {
            AuditTreeOutcome::Failed(f) => {
                assert!(matches!(
                    f.kind,
                    TreeFailureKind::MultipleFailures { count: 2, .. }
                ));
            }
            other => panic!("expected MultipleFailures for reparented orphan + child, got {other:?}"),
        }

        // Old PID 203 exits; an unrelated process reuses PID 203 with a NEW birth timestamp.
        // Reused PID MUST NOT be conflated with the exited protected process!
        let reused_pid = proc_rec(203, 1, UID, UID, 20, 20, 99_999);
        assert_eq!(
            tree.check_snapshot(&bound_snapshot(vec![plain, reused_pid], None)),
            AuditTreeOutcome::Clean { process_count: 0 }
        );
        assert!(tree.known().is_empty());
    }

    #[test]
    fn process_tree_detects_every_credential_field_mismatch() {
        let mut tree = ProcessTreeAuditor::for_uid(UID).expect("valid uid");

        // Each tuple differs from (UID, UID, GID, GID) in a single credential field.
        let mutated_creds = [
            (UID, UID, 20, GID),  // effective gid changed
            (UID, UID, GID, 20),  // real gid changed
            (UID, 0, GID, GID),   // real uid changed
            (0, 0, GID, GID),     // both uid and ruid changed to root
            (502, UID, GID, GID), // effective uid changed to another non-root user
        ];

        for (uid, ruid, gid, rgid) in mutated_creds {
            let bad = proc_rec(201, 1, uid, ruid, gid, rgid, 50_000);
            match tree.check_snapshot(&bound_snapshot(vec![bad], None)) {
                AuditTreeOutcome::Failed(f) => {
                    assert_eq!(f.kind, TreeFailureKind::UnexpectedCredentials { pid: 201 });
                    assert!(f.reason.contains("pid=201"));
                }
                other => panic!("expected Failed for creds ({uid},{ruid},{gid},{rgid}), got {other:?}"),
            }
        }
    }

    #[test]
    fn process_tree_rejects_empty_duplicate_pid_zero_and_invalid_config() {
        let mut tree = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        let valid = clean_proc(201, 1, 10_000);
        assert_eq!(
            tree.check_snapshot(&bound_snapshot(vec![valid], None)),
            AuditTreeOutcome::Clean { process_count: 1 }
        );

        // Empty snapshot fails closed and preserves `known`.
        match tree.check_snapshot(&bound_snapshot(vec![], None)) {
            AuditTreeOutcome::Failed(f) => assert_eq!(f.kind, TreeFailureKind::EmptySnapshot),
            other => panic!("expected EmptySnapshot, got {other:?}"),
        }
        assert_eq!(tree.known().get(&201), Some(&10_000));

        // Duplicate PID fails closed and preserves `known`.
        match tree.check_snapshot(&bound_snapshot(vec![valid, valid], None)) {
            AuditTreeOutcome::Failed(f) => assert_eq!(f.kind, TreeFailureKind::DuplicatePid(201)),
            other => panic!("expected DuplicatePid, got {other:?}"),
        }
        assert_eq!(tree.known().get(&201), Some(&10_000));

        // PID 0 fails closed.
        let pid_zero = proc_rec(0, 0, 0, 0, 0, 0, 1);
        match tree.check_snapshot(&bound_snapshot(vec![pid_zero, valid], None)) {
            AuditTreeOutcome::Failed(f) => assert_eq!(f.kind, TreeFailureKind::InvalidPid),
            other => panic!("expected InvalidPid, got {other:?}"),
        }

        // Invalid sentinel configuration fails closed.
        assert!(ProcessTreeAuditor::for_uid(0).is_none());
        assert!(ProcessTreeAuditor::for_uid(u32::MAX).is_none());
        let mut bad_cfg = ProcessTreeAuditor::new(UID, u32::MAX);
        match bad_cfg.check_snapshot(&bound_snapshot(vec![valid], None)) {
            AuditTreeOutcome::Failed(f) => assert_eq!(f.kind, TreeFailureKind::InvalidConfig),
            other => panic!("expected InvalidConfig, got {other:?}"),
        }
    }

    #[test]
    fn process_tree_valid_single_recheck_ps_and_all_rejections() {
        let claude = clean_proc(10, 1, 1_000);
        let disclaimer = clean_proc(12, 10, 1_001);
        let ps_leaf = proc_rec(13, 12, 0, UID, GID, GID, 1_002);

        // (a) Valid single RecheckPS via bound snapshot evidence.
        let mut tree = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        let snap = bound_snapshot(
            vec![claude, disclaimer, ps_leaf],
            Some(ps_evidence_for(2, ps_leaf, 1)),
        );
        match tree.check_snapshot(&snap) {
            AuditTreeOutcome::RecheckPs(cand) => {
                assert_eq!(cand.pid, 13);
                assert_eq!(cand.parent, 12);
                assert_eq!(cand.birth, 1_002);
                assert!(cand.reason.contains("pid=13"));
                assert!(cand.reason.contains("系统 ps"));
            }
            other => panic!("expected RecheckPs, got {other:?}"),
        }
        assert!(tree.is_known(13));

        // (b) Valid single RecheckPS via callback (`cm_confirm_ps == 1`).
        let mut tree_cb = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        match tree_cb.check_records_with_confirm_ps(&[claude, disclaimer, ps_leaf], |rec| {
            assert_eq!(rec.pid, 13);
            1
        }) {
            AuditTreeOutcome::RecheckPs(cand) => assert_eq!(cand.pid, 13),
            other => panic!("expected RecheckPs via callback, got {other:?}"),
        }

        // (c) Multi-failure rejection: second bad process alongside verified `/bin/ps`.
        let second_bad = proc_rec(14, 12, 0, UID, GID, GID, 1_003);
        let mut tree_multi = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        match tree_multi.check_snapshot(&bound_snapshot(
            vec![claude, disclaimer, ps_leaf, second_bad],
            Some(ps_evidence_for(2, ps_leaf, 1)),
        )) {
            AuditTreeOutcome::Failed(f) => {
                assert!(matches!(
                    f.kind,
                    TreeFailureKind::MultipleFailures { count: 2, .. }
                ));
                assert!(f.reason.contains("同时出现 2 个异常进程"));
            }
            other => panic!("expected MultipleFailures, got {other:?}"),
        }

        // (d) Descendant rejection: setuid leaf has a child (even with clean credentials!).
        let child_of_ps = clean_proc(15, 13, 1_004);
        let mut tree_desc = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        match tree_desc.check_snapshot(&bound_snapshot(
            vec![claude, disclaimer, ps_leaf, child_of_ps],
            Some(ps_evidence_for(2, ps_leaf, 1)),
        )) {
            AuditTreeOutcome::Failed(f) => {
                assert_eq!(
                    f.kind,
                    TreeFailureKind::HasDescendantsOrUntrackedParent { pid: 13 }
                );
            }
            other => panic!("expected HasDescendantsOrUntrackedParent for child, got {other:?}"),
        }

        // (e) Wrong ancestry: parent is untracked (ppid=1 or unrelated ppid=300).
        let orphan_ps = proc_rec(13, 1, 0, UID, GID, GID, 1_002);
        let mut tree_orphan = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        match tree_orphan.check_snapshot(&bound_snapshot(
            vec![claude, disclaimer, orphan_ps],
            Some(ps_evidence_for(2, orphan_ps, 1)),
        )) {
            AuditTreeOutcome::Failed(f) => {
                assert_eq!(
                    f.kind,
                    TreeFailureKind::HasDescendantsOrUntrackedParent { pid: 13 }
                );
            }
            other => panic!("expected HasDescendantsOrUntrackedParent for untracked parent, got {other:?}"),
        }

        // (f) Missing birth timestamp (`birth == 0`) fails closed.
        let zero_birth_ps = proc_rec(13, 12, 0, UID, GID, GID, 0);
        let mut tree_birth = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        match tree_birth.check_snapshot(&bound_snapshot(
            vec![claude, disclaimer, zero_birth_ps],
            Some(ps_evidence_for(2, zero_birth_ps, 1)),
        )) {
            AuditTreeOutcome::Failed(f) => {
                assert_eq!(f.kind, TreeFailureKind::MissingBirthTimestamp { pid: 13 });
            }
            other => panic!("expected MissingBirthTimestamp, got {other:?}"),
        }

        // (g) Unverified `cm_confirm_ps` (all negative stages -1..-8, None, or mismatched bound record).
        for stage in [-1, -2, -3, -4, -5, -6, -7, -8, 0] {
            let mut t = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
            match t.check_snapshot(&bound_snapshot(
                vec![claude, disclaimer, ps_leaf],
                Some(ps_evidence_for(2, ps_leaf, stage)),
            )) {
                AuditTreeOutcome::Failed(f) => {
                    assert_eq!(
                        f.kind,
                        TreeFailureKind::PsVerificationFailed {
                            pid: 13,
                            raw_status: Some(stage),
                        }
                    );
                }
                other => panic!("expected PsVerificationFailed for stage {stage}, got {other:?}"),
            }
        }

        // Bound evidence missing (None) fails closed.
        let mut tree_none = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        match tree_none.check_snapshot(&bound_snapshot(vec![claude, disclaimer, ps_leaf], None)) {
            AuditTreeOutcome::Failed(f) => {
                assert_eq!(
                    f.kind,
                    TreeFailureKind::PsVerificationFailed {
                        pid: 13,
                        raw_status: None,
                    }
                );
            }
            other => panic!("expected PsVerificationFailed for None evidence, got {other:?}"),
        }

        // Bound evidence for a mismatched birth timestamp MUST NOT satisfy `ps_leaf`.
        let stale_ps = proc_rec(13, 12, 0, UID, GID, GID, 9_999);
        let mut tree_mismatch = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        match tree_mismatch.check_snapshot(&bound_snapshot(
            vec![claude, disclaimer, ps_leaf],
            Some(ps_evidence_for(2, stale_ps, 1)),
        )) {
            AuditTreeOutcome::Failed(f) => {
                assert_eq!(
                    f.kind,
                    TreeFailureKind::PsVerificationFailed {
                        pid: 13,
                        raw_status: None,
                    }
                );
            }
            other => panic!("expected PsVerificationFailed for mismatched evidence, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // 2. PF Baseline Pure Verification Tests
    // -----------------------------------------------------------------------

    #[test]
    fn pf_signature_and_baseline_verification() {
        let info_ok = "Status: Enabled for 0 days 01:00:00\n";
        let parent_ok = "scrub-anchor \"com.apple/*\" all\nanchor \"com.apple/*\" all\n";
        let anchor_ok = "block return out quick proto { tcp udp } from any to any group 60501\n";

        let (p_hash, a_hash) =
            compute_pf_signature(info_ok, parent_ok, anchor_ok).expect("valid PF signature");
        let baseline = PfBaseline::for_uid(UID, p_hash, a_hash);
        assert_eq!(baseline.anchor, "com.apple/clashforclaude-501");

        verify_pf_snapshot(info_ok, parent_ok, anchor_ok, &baseline).expect("matches baseline");

        assert_eq!(
            verify_pf_snapshot("Status: Disabled\n", parent_ok, anchor_ok, &baseline),
            Err(AuditError::PfDisabled)
        );
        assert_eq!(
            verify_pf_snapshot(info_ok, "no apple anchor\n", anchor_ok, &baseline),
            Err(AuditError::PfParentRulesInvalid)
        );
        assert_eq!(
            verify_pf_snapshot(
                info_ok,
                &format!("{parent_ok}pass all\n"),
                anchor_ok,
                &baseline
            ),
            Err(AuditError::PfParentRulesInvalid)
        );
        assert_eq!(
            verify_pf_snapshot(
                info_ok,
                "scrub-anchor \"com.apple/*\" all\n",
                anchor_ok,
                &baseline
            ),
            Err(AuditError::PfParentRulesInvalid)
        );
        assert_eq!(
            verify_pf_snapshot(
                info_ok,
                "anchor \"com.apple/*\" in all\n",
                anchor_ok,
                &baseline
            ),
            Err(AuditError::PfParentRulesInvalid)
        );
        assert_eq!(
            verify_pf_snapshot(
                info_ok,
                &format!("{parent_ok}anchor \"other\" all\n"),
                anchor_ok,
                &baseline
            ),
            Err(AuditError::PfParentRulesInvalid)
        );
        assert_eq!(
            verify_pf_snapshot(
                info_ok,
                "anchor \"com.apple/*\" all\n",
                anchor_ok,
                &baseline
            ),
            Err(AuditError::PfParentChanged)
        );
        assert_eq!(
            verify_pf_snapshot(info_ok, parent_ok, "   \n", &baseline),
            Err(AuditError::PfAnchorEmpty)
        );
        assert_eq!(
            verify_pf_snapshot(info_ok, parent_ok, "block drop all\n", &baseline),
            Err(AuditError::PfAnchorChanged)
        );
    }

    // -----------------------------------------------------------------------
    // 3. Recheck Budget & Real macOS `kqueue(EVFILT_PROC | NOTE_EXIT)` Tests
    // -----------------------------------------------------------------------

    #[test]
    fn recheck_exit_wait_budget_enforces_120ms_and_200ms_bounds() {
        let t0 = 100 * NS_PER_SEC;
        // 50ms elapsed -> 70ms remaining of 120ms exit wait cap.
        assert_eq!(
            recheck_exit_wait_budget_ns(t0, t0 + 50 * NS_PER_MS, EXIT_WAIT_LIMIT_NS, RECHECK_LIMIT_NS),
            70 * NS_PER_MS
        );
        // Exactly 120ms elapsed -> 0ns left for exit wait, 80ms left in total 200ms budget.
        assert_eq!(
            recheck_exit_wait_budget_ns(
                t0,
                t0 + EXIT_WAIT_LIMIT_NS,
                EXIT_WAIT_LIMIT_NS,
                RECHECK_LIMIT_NS
            ),
            0
        );
        assert_eq!(
            recheck_total_remaining_ns(t0, t0 + EXIT_WAIT_LIMIT_NS, RECHECK_LIMIT_NS),
            80 * NS_PER_MS
        );
        // Past 200ms total budget -> 0.
        assert_eq!(
            recheck_total_remaining_ns(t0, t0 + RECHECK_LIMIT_NS, RECHECK_LIMIT_NS),
            0
        );
        // Clock anomaly (`now < started`) fails safe to 0.
        assert_eq!(
            recheck_exit_wait_budget_ns(t0, t0 - 1, EXIT_WAIT_LIMIT_NS, RECHECK_LIMIT_NS),
            0
        );
    }

    #[test]
    fn kqueue_sync_exit_wait_detects_short_lived_child_and_bounds_long_lived_child() {
        // 1. Short-lived real child process exits quickly (~30ms) -> Exited well under 120ms!
        let mut short_child = StdCommand::new("/bin/sleep")
            .arg("0.03")
            .spawn()
            .expect("spawn short /bin/sleep");
        let short_pid = short_child.id();
        let t0 = ffi::monotonic_now_ns();
        let wait_res = wait_for_proc_exit_kqueue(short_pid, EXIT_WAIT_LIMIT_NS);
        let elapsed_ns = ffi::monotonic_now_ns().saturating_sub(t0);
        let _ = short_child.wait();
        assert_eq!(wait_res, ProcExitWait::Exited);
        assert!(
            elapsed_ns < EXIT_WAIT_LIMIT_NS,
            "expected prompt exit wake (<120ms), took {}ms",
            elapsed_ns / NS_PER_MS
        );

        // 2. Reaped (already gone) PID returns immediately without sleeping.
        let t_dead = ffi::monotonic_now_ns();
        assert_eq!(
            wait_for_proc_exit_kqueue(short_pid, EXIT_WAIT_LIMIT_NS),
            ProcExitWait::AlreadyGoneOrUnwatchable
        );
        assert!(
            ffi::monotonic_now_ns().saturating_sub(t_dead) < 30 * NS_PER_MS,
            "already-gone PID should return immediately"
        );

        // 3. Zero budget returns TimedOut immediately.
        assert_eq!(wait_for_proc_exit_kqueue(short_pid, 0), ProcExitWait::TimedOut);

        // 4. Running process outliving 120ms does NOT return prematurely; waits ~120ms then TimedOut.
        let mut long_child = StdCommand::new("/bin/sleep")
            .arg("0.35")
            .spawn()
            .expect("spawn long /bin/sleep");
        let long_pid = long_child.id();
        let t_long = ffi::monotonic_now_ns();
        let long_res = wait_for_proc_exit_kqueue(long_pid, EXIT_WAIT_LIMIT_NS);
        let long_elapsed = ffi::monotonic_now_ns().saturating_sub(t_long);
        let _ = long_child.kill();
        let _ = long_child.wait();
        assert_eq!(long_res, ProcExitWait::TimedOut);
        assert!(
            long_elapsed >= (EXIT_WAIT_LIMIT_NS * 8) / 10,
            "expected wait >= 80% of 120ms, got {}ms",
            long_elapsed / NS_PER_MS
        );
    }

    #[tokio::test]
    async fn kqueue_async_watch_gateway_exit_and_proc_exit_on_real_child() {
        // 1. `watch_gateway_exit` wakes promptly when a real short-lived child exits.
        let mut child = StdCommand::new("/bin/sleep")
            .arg("0.04")
            .spawn()
            .expect("spawn simulated gateway child");
        let pid = child.id();
        let t0 = ffi::monotonic_now_ns();
        let res = tokio::time::timeout(Duration::from_secs(2), watch_gateway_exit(pid))
            .await
            .expect("watch_gateway_exit timed out")
            .expect("watch_gateway_exit error");
        let elapsed_ms = ffi::monotonic_now_ns().saturating_sub(t0) / NS_PER_MS;
        let _ = child.wait();
        assert!(
            matches!(res, GatewayExit::Exited { pid: p, .. } if p == pid),
            "expected GatewayExit::Exited for pid={pid}, got {res:?}"
        );
        assert!(elapsed_ms < 1_000, "gateway exit watch took {elapsed_ms}ms");

        // 2. Reaped PID immediately reports AlreadyGone.
        let gone = watch_gateway_exit(pid).await.expect("already gone check");
        assert_eq!(gone, GatewayExit::AlreadyGone { pid });

        // 3. `watch_gateway_exit_pinned` detects birth mismatch immediately (PID reuse defense).
        let mut pinned_child = StdCommand::new("/bin/sleep")
            .arg("5")
            .spawn()
            .expect("spawn pinned child");
        let pinned_pid = pinned_child.id();
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let real_birth = ffi::process_birth(pinned_pid as i32, uid, gid, Some("/bin/sleep"))
            .expect("child process_birth");

        let mismatched = watch_gateway_exit_pinned(
            pinned_pid,
            uid,
            gid,
            real_birth.saturating_add(1),
            Some("/bin/sleep"),
        )
        .await
        .expect("pinned mismatch check");
        assert_eq!(mismatched, GatewayExit::IdentityChanged { pid: pinned_pid });

        // Correct pinned birth waits until killed, then immediately fires Exited.
        let watcher = tokio::spawn(async move {
            watch_gateway_exit_pinned(pinned_pid, uid, gid, real_birth, Some("/bin/sleep")).await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(!watcher.is_finished(), "watcher must still be waiting while child is alive");
        let _ = pinned_child.kill();
        let _ = pinned_child.wait();
        let pinned_res = tokio::time::timeout(Duration::from_secs(2), watcher)
            .await
            .expect("pinned watcher join timeout")
            .expect("pinned watcher panicked")
            .expect("pinned watcher error");
        assert!(matches!(
            pinned_res,
            GatewayExit::Exited { pid: p, .. } if p == pinned_pid
        ));

        // 4. `wait_for_proc_exit_async` on real short-lived child returns Exited promptly.
        let mut ps_sim = StdCommand::new("/bin/sleep")
            .arg("0.025")
            .spawn()
            .expect("spawn simulated ps child");
        let ps_pid = ps_sim.id();
        let t_async = ffi::monotonic_now_ns();
        let async_res = wait_for_proc_exit_async(ps_pid, EXIT_WAIT_LIMIT_NS).await;
        let async_elapsed = ffi::monotonic_now_ns().saturating_sub(t_async);
        let _ = ps_sim.wait();
        assert_eq!(async_res, ProcExitWait::Exited);
        assert!(async_elapsed < EXIT_WAIT_LIMIT_NS);

        // 5. Invalid PIDs fail closed.
        assert!(matches!(
            watch_gateway_exit(0).await,
            Err(AuditError::InvalidArgument(_))
        ));
        assert!(matches!(
            watch_gateway_exit(1).await,
            Err(AuditError::InvalidArgument(_))
        ));
    }

    // -----------------------------------------------------------------------
    // 4. Heartbeat Prioritization Channel Tests
    // -----------------------------------------------------------------------

    fn dummy_heartbeat(seq: u64, ok: bool, recheck_ps: bool) -> AuditHeartbeat {
        AuditHeartbeat {
            seq,
            checked_monotonic_ns: 1_000 * NS_PER_SEC + seq * NS_PER_MS,
            ok,
            managed_bootstrap: false,
            reason: None,
            pf_ok: ok || recheck_ps,
            process_count: 2,
            recheck_ps,
            santa: None,
            updates: None,
            mihomo: None,
        }
    }

    #[tokio::test]
    async fn priority_channel_drains_heartbeats_strictly_ahead_of_flooded_rpcs() {
        let (hb_tx, rpc_tx, mut out_rx) = outbound_priority_channel::<String>(8, 64);

        // Flood normal RPC lane with 40 DelayProbe responses first.
        for i in 0..40 {
            rpc_tx
                .send(format!("delay_probe_resp_{i}"))
                .await
                .expect("send rpc");
        }

        // Publish 3 heartbeats AFTER the 40 RPCs are already queued.
        for seq in 1..=3 {
            assert_eq!(
                hb_tx.publish(dummy_heartbeat(seq, true, false)),
                HeartbeatPublishOutcome::Queued
            );
        }

        // Latest snapshot is immediately visible via `watch` for `QueryAuditSample`.
        let latest_rx = hb_tx.subscribe_latest();
        assert_eq!(latest_rx.borrow().as_ref().map(|h| h.seq), Some(3));

        // ALL 3 heartbeats MUST dequeue strictly before the first RPC response!
        for expected_seq in 1..=3 {
            match out_rx.recv().await {
                Some(OutboundItem::Heartbeat(hb)) => assert_eq!(hb.seq, expected_seq),
                other => panic!("expected Heartbeat(seq={expected_seq}), got {other:?}"),
            }
        }

        // Next item is the first RPC response.
        assert_eq!(
            out_rx.recv().await,
            Some(OutboundItem::Rpc("delay_probe_resp_0".to_owned()))
        );

        // Inject a fresh urgent heartbeat mid-drain -> immediately preempts remaining 39 RPCs!
        assert_eq!(
            hb_tx.publish(dummy_heartbeat(4, false, true)),
            HeartbeatPublishOutcome::Queued
        );
        match out_rx.recv().await {
            Some(OutboundItem::Heartbeat(hb)) => {
                assert_eq!(hb.seq, 4);
                assert!(hb.recheck_ps);
            }
            other => panic!("expected preempting Heartbeat(seq=4), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn priority_channel_coalesces_in_watch_without_blocking_actor_on_saturation() {
        // Tiny high-priority queue (capacity 2) to test saturation backpressure.
        let (hb_tx, rpc_tx, mut out_rx) = outbound_priority_channel::<u32>(2, 8);
        rpc_tx.send(999).await.unwrap();

        assert_eq!(
            hb_tx.publish(dummy_heartbeat(1, true, false)),
            HeartbeatPublishOutcome::Queued
        );
        assert_eq!(
            hb_tx.publish(dummy_heartbeat(2, true, false)),
            HeartbeatPublishOutcome::Queued
        );
        // Queue is now full -> Audit Actor MUST NOT block; falls back to watch!
        assert_eq!(
            hb_tx.publish(dummy_heartbeat(3, true, false)),
            HeartbeatPublishOutcome::CoalescedInWatch
        );
        assert_eq!(
            hb_tx.publish(dummy_heartbeat(4, false, false)),
            HeartbeatPublishOutcome::CoalescedInWatch
        );

        // Receiver gets queued seq 1, queued seq 2, then watch-coalesced seq 4,
        // ALL strictly before RPC 999, with zero duplicates!
        let mut received_seqs = Vec::new();
        for _ in 0..3 {
            match out_rx.recv().await {
                Some(OutboundItem::Heartbeat(hb)) => received_seqs.push(hb.seq),
                other => panic!("expected heartbeat, got {other:?}"),
            }
        }
        assert_eq!(received_seqs, vec![1, 2, 4]);
        assert_eq!(out_rx.recv().await, Some(OutboundItem::Rpc(999)));
    }

    // -----------------------------------------------------------------------
    // 5. AuditActor Integration & Decoupling Tests
    // -----------------------------------------------------------------------

    struct MockPfChecker {
        results: Mutex<VecDeque<Result<(), AuditError>>>,
        calls: AtomicUsize,
    }

    impl MockPfChecker {
        fn always_ok() -> Self {
            Self {
                results: Mutex::new(VecDeque::new()),
                calls: AtomicUsize::new(0),
            }
        }

        fn from_sequence(seq: Vec<Result<(), AuditError>>) -> Self {
            Self {
                results: Mutex::new(seq.into()),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl PfChecker for MockPfChecker {
        fn verify_pf(&self) -> BoxFuture<'_, Result<(), AuditError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let next = self
                .results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(()));
            Box::pin(async move { next })
        }
    }

    struct MockProcessSource {
        snapshots: Mutex<VecDeque<Result<AuditSnapshot, String>>>,
    }

    impl MockProcessSource {
        fn from_sequence(seq: Vec<Result<AuditSnapshot, String>>) -> Self {
            Self {
                snapshots: Mutex::new(seq.into()),
            }
        }
    }

    impl ProcessSnapshotSource for MockProcessSource {
        fn capture_snapshot(&self, _uid: u32, _gid: u32) -> BoxFuture<'_, Result<AuditSnapshot, String>> {
            let next = self.snapshots.lock().unwrap().pop_front().unwrap_or_else(|| {
                Ok(bound_snapshot(vec![clean_proc(201, 1, 10_001)], None))
            });
            Box::pin(async move { next })
        }
    }

    struct MockExitWaiter {
        waited: Mutex<Vec<(u32, u64)>>,
        clock: Arc<VirtualClock>,
        advance_ns: u64,
    }

    impl ProcExitWaiter for MockExitWaiter {
        fn wait_for_exit(&self, pid: u32, timeout_ns: u64) -> BoxFuture<'_, ProcExitWait> {
            self.waited.lock().unwrap().push((pid, timeout_ns));
            self.clock.advance_ns(self.advance_ns);
            Box::pin(async move { ProcExitWait::Exited })
        }
    }

    struct MockMihomoAuditor {
        tampered_kills: AtomicUsize,
        healthy: AtomicBool,
    }

    impl MockMihomoAuditor {
        fn new(healthy: bool) -> Self {
            Self {
                tampered_kills: AtomicUsize::new(0),
                healthy: AtomicBool::new(healthy),
            }
        }

        fn status(&self) -> MihomoHeartbeatStatus {
            let ok = self.healthy.load(Ordering::SeqCst);
            MihomoHeartbeatStatus {
                active: ok,
                state: if ok { "running" } else { "stopped" }.to_owned(),
                pid: if ok { Some(4242) } else { None },
                birth_us: if ok { Some(77_777) } else { None },
                listener_owned: ok,
                config_digest: Some("v2:abc".to_owned()),
                route_epoch: Some("epoch-1".to_owned()),
                entry_group: Some("Claude".to_owned()),
                active_chain: vec!["Claude".to_owned(), "NodeA".to_owned()],
                tun_disabled: true,
                mode_global: true,
                restart_count: 0,
            }
        }
    }

    impl MihomoAuditor for MockMihomoAuditor {
        fn inspect_mihomo(
            &self,
        ) -> BoxFuture<'_, Result<MihomoHeartbeatStatus, (String, Option<MihomoHeartbeatStatus>)>>
        {
            let st = self.status();
            let ok = self.healthy.load(Ordering::SeqCst);
            Box::pin(async move {
                if ok {
                    Ok(st)
                } else {
                    Err(("Mihomo 进程已停止".to_owned(), Some(st)))
                }
            })
        }

        fn on_pf_tampered(&self, _reason: &str) -> BoxFuture<'_, ()> {
            self.tampered_kills.fetch_add(1, Ordering::SeqCst);
            self.healthy.store(false, Ordering::SeqCst);
            Box::pin(async move {})
        }
    }

    #[tokio::test]
    async fn audit_actor_recheck_ps_never_repeats_and_rejects_persistent_pid() {
        let claude = clean_proc(10, 1, 1_000);
        let disclaimer = clean_proc(12, 10, 1_001);
        let ps_leaf = proc_rec(13, 12, 0, UID, GID, GID, 1_002);
        let ps_restored = clean_proc(13, 12, 1_002);

        // Case A: RecheckPS -> second consecutive RecheckPS MUST fail closed immediately!
        {
            let clock = Arc::new(VirtualClock::from_secs(1_000));
            let pf = Arc::new(MockPfChecker::always_ok());
            let ps_snap = bound_snapshot(
                vec![claude, disclaimer, ps_leaf],
                Some(ps_evidence_for(2, ps_leaf, 1)),
            );
            let source = Arc::new(MockProcessSource::from_sequence(vec![
                Ok(ps_snap.clone()),
                Ok(ps_snap),
            ]));
            let waiter = Arc::new(MockExitWaiter {
                waited: Mutex::new(Vec::new()),
                clock: clock.clone(),
                advance_ns: 25 * NS_PER_MS,
            });
            let (hb_tx, _rpc_tx, _out_rx) = outbound_priority_channel::<()>(8, 8);
            let (_sd_tx, sd_rx) = watch::channel(false);
            let cfg = AuditActorConfig::for_uid(UID, AuditMode::External).unwrap();

            let mut actor = AuditActor::new(
                cfg,
                clock.clone(),
                pf.clone(),
                source,
                waiter,
                None,
                hb_tx,
                sd_rx,
            );

            let (hb1, wait1) = actor.run_once().await;
            assert!(!hb1.ok);
            assert!(hb1.recheck_ps);
            assert_eq!(wait1, Some((13, 1_000 * NS_PER_SEC)));

            clock.advance_ms(30);
            let (hb2, wait2) = actor.run_once().await;
            assert!(!hb2.ok);
            assert!(!hb2.recheck_ps, "second consecutive RecheckPS MUST fail closed");
            assert!(hb2.reason.as_deref().unwrap_or("").contains("复核仍异常"));
            assert_eq!(wait2, None);
            assert_eq!(pf.calls.load(Ordering::SeqCst), 2);
        }

        // Case B: RecheckPS -> PID 13 drops euid back to UID without exiting -> MUST fail closed!
        {
            let clock = Arc::new(VirtualClock::from_secs(2_000));
            let pf = Arc::new(MockPfChecker::always_ok());
            let source = Arc::new(MockProcessSource::from_sequence(vec![
                Ok(bound_snapshot(
                    vec![claude, disclaimer, ps_leaf],
                    Some(ps_evidence_for(2, ps_leaf, 1)),
                )),
                Ok(bound_snapshot(vec![claude, disclaimer, ps_restored], None)),
            ]));
            let waiter = Arc::new(MockExitWaiter {
                waited: Mutex::new(Vec::new()),
                clock: clock.clone(),
                advance_ns: 20 * NS_PER_MS,
            });
            let (hb_tx, _rpc_tx, _out_rx) = outbound_priority_channel::<()>(8, 8);
            let (_sd_tx, sd_rx) = watch::channel(false);
            let cfg = AuditActorConfig::for_uid(UID, AuditMode::External).unwrap();

            let mut actor = AuditActor::new(
                cfg,
                clock.clone(),
                pf,
                source,
                waiter,
                None,
                hb_tx,
                sd_rx,
            );

            let (hb1, wait1) = actor.run_once().await;
            assert!(!hb1.ok && hb1.recheck_ps);
            assert!(wait1.is_some());

            clock.advance_ms(20);
            let (hb2, wait2) = actor.run_once().await;
            assert!(!hb2.ok);
            assert!(!hb2.recheck_ps);
            assert!(hb2.reason.as_deref().unwrap_or("").contains("原进程仍在"));
            assert_eq!(wait2, None);
        }

        // Case C: RecheckPS -> real short-lived child exits via kqueue -> immediate clean resample!
        {
            let mut real_ps_sim = StdCommand::new("/bin/sleep")
                .arg("0.03")
                .spawn()
                .expect("spawn simulated ps child");
            let real_pid = real_ps_sim.id();
            let real_ps_rec = proc_rec(real_pid, 12, 0, UID, GID, GID, 5_002);

            let pf = Arc::new(MockPfChecker::always_ok());
            let source = Arc::new(MockProcessSource::from_sequence(vec![
                Ok(bound_snapshot(
                    vec![claude, disclaimer, real_ps_rec],
                    Some(ps_evidence_for(2, real_ps_rec, 1)),
                )),
                Ok(bound_snapshot(vec![claude, disclaimer], None)),
            ]));
            let (hb_tx, _rpc_tx, mut out_rx) = outbound_priority_channel::<()>(8, 8);
            let (sd_tx, sd_rx) = watch::channel(false);
            let cfg = AuditActorConfig::for_uid(UID, AuditMode::External).unwrap();

            let actor = AuditActor::new(
                cfg,
                Arc::new(SystemMonotonicClock),
                pf.clone(),
                source,
                Arc::new(KqueueExitWaiter),
                None,
                hb_tx,
                sd_rx,
            );

            let handle = tokio::spawn(actor.run());
            let first = match tokio::time::timeout(Duration::from_secs(1), out_rx.recv())
                .await
                .unwrap()
            {
                Some(OutboundItem::Heartbeat(h)) => h,
                other => panic!("expected first heartbeat, got {other:?}"),
            };
            assert!(!first.ok && first.recheck_ps);

            // Second heartbeat MUST arrive promptly right after the 30ms child exits,
            // NOT after the 750ms regular interval!
            let second = match tokio::time::timeout(Duration::from_millis(250), out_rx.recv())
                .await
                .unwrap()
            {
                Some(OutboundItem::Heartbeat(h)) => h,
                other => panic!("expected second heartbeat, got {other:?}"),
            };
            let _ = real_ps_sim.wait();
            let _ = sd_tx.send(true);
            let _ = handle.await;

            assert!(second.ok && !second.recheck_ps);
            assert_eq!(second.process_count, 2);
            let delta_ms = (second.checked_monotonic_ns - first.checked_monotonic_ns) / NS_PER_MS;
            assert!(
                delta_ms < 200,
                "expected immediate kqueue-driven resample (<200ms), got {delta_ms}ms"
            );
            assert!(pf.calls.load(Ordering::SeqCst) >= 2);
        }
    }

    #[tokio::test]
    async fn audit_actor_pf_tampering_kills_mihomo_in_managed_mode_and_stays_isolated_in_external() {
        // Managed mode: PF tamper triggers `on_pf_tampered` kill hook + `ok=false, pf_ok=false`.
        let pf = Arc::new(MockPfChecker::from_sequence(vec![Err(
            AuditError::PfAnchorChanged,
        )]));
        let source = Arc::new(MockProcessSource::from_sequence(vec![]));
        let mihomo = Arc::new(MockMihomoAuditor::new(true));
        let (hb_tx, _rpc_tx, _out_rx) = outbound_priority_channel::<()>(8, 8);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let cfg = AuditActorConfig::for_uid(UID, AuditMode::Managed).unwrap();

        let mut actor = AuditActor::new(
            cfg,
            Arc::new(VirtualClock::from_secs(500)),
            pf,
            source,
            Arc::new(KqueueExitWaiter),
            Some(mihomo.clone()),
            hb_tx,
            sd_rx,
        );
        let (hb, wait) = actor.run_once().await;
        assert!(!hb.ok);
        assert!(!hb.pf_ok);
        assert!(!hb.recheck_ps);
        assert_eq!(wait, None);
        assert_eq!(mihomo.tampered_kills.load(Ordering::SeqCst), 1);
        assert!(!hb.mihomo.as_ref().unwrap().active);

        // External mode: Mihomo auditor is NEVER queried even if supplied.
        let pf_ext = Arc::new(MockPfChecker::always_ok());
        let source_ext = Arc::new(MockProcessSource::from_sequence(vec![Ok(bound_snapshot(
            vec![clean_proc(201, 1, 10_000)],
            None,
        ))]));
        let mihomo_ext = Arc::new(MockMihomoAuditor::new(false));
        let (hb_tx2, _rpc_tx2, _out_rx2) = outbound_priority_channel::<()>(8, 8);
        let (_sd_tx2, sd_rx2) = watch::channel(false);
        let cfg_ext = AuditActorConfig::for_uid(UID, AuditMode::External).unwrap();

        let mut actor_ext = AuditActor::new(
            cfg_ext,
            Arc::new(VirtualClock::from_secs(600)),
            pf_ext,
            source_ext,
            Arc::new(KqueueExitWaiter),
            Some(mihomo_ext),
            hb_tx2,
            sd_rx2,
        );
        let (hb_ext, _) = actor_ext.run_once().await;
        assert!(hb_ext.ok);
        assert!(hb_ext.mihomo.is_none());
    }

    #[tokio::test]
    async fn audit_actor_decoupled_from_slow_delay_probe_and_shuts_down_on_gateway_exit() {
        // Spawn a real short-lived child simulating `cfc-gateway`.
        let mut fake_gw = StdCommand::new("/bin/sleep")
            .arg("0.22")
            .spawn()
            .expect("spawn simulated gateway");
        let fake_gw_pid = fake_gw.id();

        let (hb_tx, rpc_tx, mut out_rx) = outbound_priority_channel::<String>(16, 64);
        let (sd_tx, sd_rx) = watch::channel(false);

        let mihomo_killed = Arc::new(AtomicBool::new(false));
        let mihomo_killed_flag = mihomo_killed.clone();
        let gw_watcher = spawn_gateway_exit_watcher(fake_gw_pid, sd_tx.clone(), move |_exit| async move {
            mihomo_killed_flag.store(true, Ordering::SeqCst);
        });

        // Simulate a slow concurrent `DelayProbe` task (350ms) flooding RPCs.
        let rpc_task = tokio::spawn(async move {
            for i in 0..20 {
                let _ = rpc_tx.send(format!("slow_rpc_{i}")).await;
            }
            tokio::time::sleep(Duration::from_millis(350)).await;
            let _ = rpc_tx.send("delay_probe_done".to_owned()).await;
        });

        // Dedicated Audit Actor ticking every 40ms (fast interval for test).
        let mut cfg = AuditActorConfig::for_uid(UID, AuditMode::External).unwrap();
        cfg.interval_ns = 40 * NS_PER_MS;
        let actor = AuditActor::new(
            cfg,
            Arc::new(SystemMonotonicClock),
            Arc::new(MockPfChecker::always_ok()),
            Arc::new(MockProcessSource::from_sequence(vec![])),
            Arc::new(KqueueExitWaiter),
            None,
            hb_tx,
            sd_rx,
        );
        let actor_handle = tokio::spawn(actor.run());

        // Drain outbound items while slow DelayProbe runs: heartbeats must keep
        // arriving cleanly without waiting for the 350ms DelayProbe!
        let mut heartbeats = Vec::new();
        let deadline = ffi::monotonic_now_ns() + 1_500 * NS_PER_MS;
        while heartbeats.len() < 3 && ffi::monotonic_now_ns() < deadline {
            if let Ok(Some(item)) =
                tokio::time::timeout(Duration::from_millis(200), out_rx.recv()).await
            {
                if let OutboundItem::Heartbeat(hb) = item {
                    heartbeats.push(hb);
                }
            }
        }
        assert!(
            heartbeats.len() >= 3,
            "expected >= 3 heartbeats despite slow DelayProbe, got {}",
            heartbeats.len()
        );
        for pair in heartbeats.windows(2) {
            assert!(pair[1].seq > pair[0].seq);
            assert!(pair[1].checked_monotonic_ns > pair[0].checked_monotonic_ns);
        }

        // Wait for simulated gateway exit -> must trigger Mihomo kill callback & stop actor!
        let gw_res = tokio::time::timeout(Duration::from_secs(2), gw_watcher)
            .await
            .expect("gateway watcher timeout")
            .expect("gateway watcher join error")
            .expect("gateway watcher error");
        let _ = fake_gw.wait();
        assert!(matches!(gw_res, GatewayExit::Exited { pid, .. } if pid == fake_gw_pid));
        assert!(mihomo_killed.load(Ordering::SeqCst));

        tokio::time::timeout(Duration::from_secs(1), actor_handle)
            .await
            .expect("AuditActor did not stop promptly after gateway exit")
            .expect("AuditActor panicked");
        rpc_task.abort();
    }

    #[test]
    fn process_tree_handles_cyclic_parent_links_and_self_parenting_safely() {
        let mut tree = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        // Cyclic parent pointers between two clean protected procs must terminate.
        let a = clean_proc(201, 202, 1_000);
        let b = clean_proc(202, 201, 1_001);
        assert_eq!(
            tree.check_snapshot(&bound_snapshot(vec![a, b], None)),
            AuditTreeOutcome::Clean { process_count: 2 }
        );

        // Self-parented setuid candidate MUST fail closed (never RecheckPS).
        let self_parented = proc_rec(203, 203, 0, UID, GID, GID, 1_002);
        let mut tree2 = ProcessTreeAuditor::for_uid(UID).expect("valid uid");
        match tree2.check_snapshot(&bound_snapshot(
            vec![self_parented],
            Some(ps_evidence_for(0, self_parented, 1)),
        )) {
            AuditTreeOutcome::Failed(f) => {
                assert_eq!(
                    f.kind,
                    TreeFailureKind::HasDescendantsOrUntrackedParent { pid: 203 }
                );
            }
            other => panic!("expected HasDescendantsOrUntrackedParent, got {other:?}"),
        }
    }

    #[test]
    fn cold_start_is_local_only_and_never_renews_an_audit() {
        let mut hb = dummy_heartbeat(1, false, false);
        let now = hb.checked_monotonic_ns;
        hb.pf_ok = true;
        assert!(!hb.allows_config_at(now));
        hb.managed_bootstrap = true;
        assert!(hb.allows_config_at(now));
        assert!(!hb.ok);
        assert!(!hb.allows_config_at(now + AUDIT_LEASE_NS));
        let wire = serde_json::to_value(&hb).unwrap();
        assert!(wire.get("managed_bootstrap").is_none());
        assert!(!serde_json::from_value::<AuditHeartbeat>(wire).unwrap().allows_config_at(now));
        hb.recheck_ps = true;
        assert!(!hb.allows_config_at(now));
        hb.recheck_ps = false;
        hb.pf_ok = false;
        assert!(!hb.allows_config_at(now));
        hb.pf_ok = true;
        hb.santa = Some(serde_json::json!({"ok": false}));
        assert!(!hb.allows_config_at(now));
    }

    #[test]
    fn heartbeat_json_schema_matches_spec_and_lease_bounds() {
        let checked = 1_000 * NS_PER_SEC;
        let hb = AuditHeartbeat {
            seq: 7,
            checked_monotonic_ns: checked,
            ok: true,
            managed_bootstrap: false,
            reason: None,
            pf_ok: true,
            process_count: 3,
            recheck_ps: false,
            santa: Some(serde_json::json!({"ok": true})),
            updates: Some(serde_json::json!({"pending": false})),
            mihomo: Some(MihomoHeartbeatStatus {
                active: true,
                state: "running".to_owned(),
                pid: Some(9001),
                birth_us: Some(123_456),
                listener_owned: true,
                config_digest: Some("v2:deadbeef".to_owned()),
                route_epoch: Some("epoch-7".to_owned()),
                entry_group: Some("Claude".to_owned()),
                active_chain: vec!["Claude".to_owned(), "Node-1".to_owned()],
                tun_disabled: true,
                mode_global: true,
                restart_count: 1,
            }),
        };

        let val = serde_json::to_value(&hb).expect("serialize heartbeat");
        for key in [
            "seq",
            "checked_monotonic_ns",
            "ok",
            "pf_ok",
            "process_count",
            "recheck_ps",
            "santa",
            "updates",
            "mihomo",
        ] {
            assert!(val.get(key).is_some(), "missing heartbeat key {key}");
        }
        let m = val.get("mihomo").unwrap();
        for key in [
            "active",
            "state",
            "pid",
            "birth_us",
            "listener_owned",
            "config_digest",
            "route_epoch",
            "entry_group",
            "active_chain",
            "tun_disabled",
            "mode_global",
            "restart_count",
        ] {
            assert!(m.get(key).is_some(), "missing mihomo key {key}");
        }
        let roundtrip: AuditHeartbeat = serde_json::from_value(val).expect("deserialize heartbeat");
        assert_eq!(roundtrip, hb);

        // Lease boundary: strictly `< 2.5s`, rejecting `== 2.5s` and future timestamps.
        assert!(hb.is_valid_at(checked));
        assert!(hb.is_valid_at(checked + AUDIT_LEASE_NS - 1));
        assert!(!hb.is_valid_at(checked + AUDIT_LEASE_NS));
        assert!(!hb.is_valid_at(checked - 1));

        // Contradictory ok=true + recheck_ps=true is never valid.
        let mut contradictory = hb.clone();
        contradictory.recheck_ps = true;
        assert!(!contradictory.is_valid_at(checked));

        // UTF-8 safe truncation on multi-byte Chinese strings.
        let long_cn = "警".repeat(MAX_REASON_CHARS + 50);
        let truncated = truncate_reason(&long_cn);
        assert_eq!(truncated.chars().count(), MAX_REASON_CHARS);
    }

    #[test]
    fn listener_ownership_helpers_validate_args_and_live_child_status() {
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };

        // Invalid PIDs (0 and > i32::MAX) and port 0 fail closed immediately.
        assert_eq!(
            verify_managed_mihomo_listener(0, 1, uid, gid, "/bin/sleep", 17893),
            Err(ListenerResult::Invalid)
        );
        assert_eq!(
            verify_managed_mihomo_listener(u32::MAX, 1, uid, gid, "/bin/sleep", 17893),
            Err(ListenerResult::Invalid)
        );
        assert_eq!(
            verify_gateway_listener(u32::MAX, 1, uid, gid, None, 7893),
            Err(ListenerResult::Invalid)
        );
        assert_eq!(
            verify_gateway_listener(10, 1, uid, gid, None, 0),
            Err(ListenerResult::Invalid)
        );

        // Verify live child process checks without binding sockets in the
        // multi-threaded test runner PID (avoids racing with `ffi::tests`).
        let mut child = StdCommand::new("/bin/sleep")
            .arg("5")
            .spawn()
            .expect("spawn /bin/sleep");
        let cpid = child.id();
        let cbirth =
            ffi::process_birth(cpid as i32, uid, gid, Some("/bin/sleep")).expect("child birth");

        assert_eq!(
            verify_gateway_listener(cpid, cbirth, uid, gid, Some("/bin/sleep"), 17893),
            Err(ListenerResult::NotFound)
        );
        assert_eq!(
            verify_managed_mihomo_listener(cpid, cbirth, uid, gid, "/bin/sleep", 17893),
            Err(ListenerResult::NotFound)
        );
        assert_eq!(
            verify_managed_mihomo_listener(cpid, cbirth + 1, uid, gid, "/bin/sleep", 17893),
            Err(ListenerResult::BirthMismatch)
        );
        assert_eq!(
            verify_managed_mihomo_listener(cpid, cbirth, uid, gid, "/bin/other", 17893),
            Err(ListenerResult::PathMismatch)
        );
        assert_eq!(
            verify_managed_mihomo_listener(
                cpid,
                cbirth,
                4_294_967_294,
                4_294_967_294,
                "/bin/sleep",
                17893
            ),
            Err(ListenerResult::CredMismatch)
        );

        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(
            verify_managed_mihomo_listener(cpid, cbirth, uid, gid, "/bin/sleep", 17893),
            Err(ListenerResult::NoProc)
        );
    }

    #[tokio::test]
    async fn spawn_gateway_exit_watcher_cancels_cleanly_on_shutdown() {
        let mut child = StdCommand::new("/bin/sleep")
            .arg("5")
            .spawn()
            .expect("spawn long child");
        let pid = child.id();

        let (sd_tx, _sd_rx) = watch::channel(false);
        let called = Arc::new(AtomicBool::new(false));
        let called_flag = called.clone();
        let handle = spawn_gateway_exit_watcher(pid, sd_tx.clone(), move |_| async move {
            called_flag.store(true, Ordering::SeqCst);
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = sd_tx.send(true);
        let res = tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("watcher should cancel immediately")
            .expect("watcher join");
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(res, Ok(GatewayExit::WatchCancelled { pid }));
        assert!(!called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn priority_channel_closes_cleanly_in_all_sender_drop_orders() {
        // Drop heartbeat sender first, RPC sender still works, then both closed -> None.
        {
            let (hb_tx, rpc_tx, mut out_rx) = outbound_priority_channel::<u32>(4, 4);
            assert_eq!(
                hb_tx.publish(dummy_heartbeat(0, true, false)),
                HeartbeatPublishOutcome::Queued
            );
            drop(hb_tx);
            rpc_tx.send(42).await.unwrap();
            drop(rpc_tx);

            assert!(matches!(
                out_rx.recv().await,
                Some(OutboundItem::Heartbeat(hb)) if hb.seq == 0
            ));
            assert_eq!(out_rx.recv().await, Some(OutboundItem::Rpc(42)));
            assert_eq!(out_rx.recv().await, None);
        }

        // Drop RPC sender first while heartbeat sender stays live, then drop heartbeat sender.
        {
            let (hb_tx, rpc_tx, mut out_rx) = outbound_priority_channel::<u32>(4, 4);
            drop(rpc_tx);
            assert_eq!(
                hb_tx.publish(dummy_heartbeat(1, true, false)),
                HeartbeatPublishOutcome::Queued
            );
            assert!(matches!(
                out_rx.recv().await,
                Some(OutboundItem::Heartbeat(hb)) if hb.seq == 1
            ));
            drop(hb_tx);
            assert_eq!(out_rx.recv().await, None);
        }
    }

    #[tokio::test]
    async fn audit_actor_gateway_listener_loss_kills_mihomo_and_triggers_lockdown() {
        struct MockGwChecker {
            owned: AtomicBool,
            lockdowns: AtomicUsize,
        }
        impl GatewayListenerChecker for MockGwChecker {
            fn check_gateway_listener(&self) -> BoxFuture<'_, Result<(), ListenerResult>> {
                let ok = self.owned.load(Ordering::SeqCst);
                Box::pin(async move {
                    if ok {
                        Ok(())
                    } else {
                        Err(ListenerResult::NotFound)
                    }
                })
            }
            fn on_gateway_listener_lost(&self, _result: ListenerResult) -> BoxFuture<'_, ()> {
                self.lockdowns.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {})
            }
        }

        let gw_checker = Arc::new(MockGwChecker {
            owned: AtomicBool::new(false),
            lockdowns: AtomicUsize::new(0),
        });
        let mihomo = Arc::new(MockMihomoAuditor::new(true));
        let (hb_tx, _rpc_tx, _out_rx) = outbound_priority_channel::<()>(8, 8);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let cfg = AuditActorConfig::for_uid(UID, AuditMode::Managed).unwrap();
        let mut actor = AuditActor::new(
            cfg,
            Arc::new(VirtualClock::from_secs(700)),
            Arc::new(MockPfChecker::always_ok()),
            Arc::new(MockProcessSource::from_sequence(vec![])),
            Arc::new(KqueueExitWaiter),
            Some(mihomo.clone()),
            hb_tx,
            sd_rx,
        )
        .with_gateway_listener_checker(gw_checker.clone());

        let (hb, wait) = actor.run_once().await;
        assert!(!hb.ok);
        assert!(!hb.pf_ok);
        assert_eq!(wait, None);
        assert_eq!(gw_checker.lockdowns.load(Ordering::SeqCst), 1);
        assert_eq!(mihomo.tampered_kills.load(Ordering::SeqCst), 1);
    }
}

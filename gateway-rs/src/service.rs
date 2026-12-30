//! Resident daemon orchestration (`cfc-gateway --service`) for Claude Monitor 0.7.
//!
//! Coordinates every subsystem in `cfc-gateway` behind a single linearizable,
//! fail-closed service lifecycle (`docs/M-1-ARCHITECTURE-DECISIONS.md` §0, §2,
//! §3, §8, §9, §10 and 0.6.2 `Sources/guard.py` parity):
//!
//! 1. **Exclusive `guard.lock` Mutual Exclusion**:
//!    - Acquires `flock(LOCK_EX | LOCK_NB)` on `<support_dir>/guard.lock` BEFORE
//!      binding `console-v2.sock`, `proxy-panel.sock`, Listener 1A, or Listener 1B.
//!    - If a 0.6.2 (`console-v1.sock`) or 0.7.0 gateway already holds the lock,
//!      returns [`ServiceError::LockHeld`] immediately without touching the running
//!      gateway's sockets or files.
//! 2. **Strict Persisted State Loading**:
//!    - Persisted `gateway.json` port (`version == 1`, rejecting conflicts with
//!      `7893`/`17893` and refusing silent port fallback on corruption/busy).
//!    - Persisted `manual-block` marker (`O_NOFOLLOW`, `0o600`, preserved across
//!      restarts; `resume` never immediately reopens traffic).
//!    - Explicit `proxy-mode.json` via [`crate::mihomo::ProxyModeStore`], strictly
//!      defaulting to [`ProxyMode::ExternalTun`] and NEVER auto-switching to
//!      [`ProxyMode::BuiltinAppOnly`] based on file or binary existence.
//! 3. **Dual Listeners Default-Blocked (`ready = false`, `generation = 0`)**:
//!    - Listener 1A (`127.0.0.1:<app_port>`, [`Gate`]) with single monotonic
//!      deadline watchdog and zero-cache [`RouteAdmissionCoalescer`].
//!    - Listener 1B (`127.0.0.1:<internal_port>`, ephemeral memory-only
//!      [`InternalProxyServer`]) with per-scope 256-bit Basic Auth tokens and
//!      strict host allowlists, sharing the exact same `Arc<Gate>` revocation fence.
//! 4. **Authenticated `HelperClient` (One-Shot Rendezvous + Binary IPC `0x01..0x20`)**:
//!    - Creates `0o700` `<rendezvous_root>/clash-monitor-<32hex>/helper.sock`
//!      (default `/private/tmp`), accepts `cm-helper`, **IMMEDIATELY** unlinks
//!      `helper.sock` and rmdirs its parent directory, verifies `peer_euid == 0` +
//!      `LOCAL_PEERTOKEN` + sibling `cm-helper` executable path, runs `0x01 Hello` /
//!      `0x02 HelloAck`, and consumes priority `0x03 Heartbeat` frames directly into
//!      [`PolicyEngine`] + [`Gate`].
//! 5. **Complete [`ConsoleBackend`] Wiring**:
//!    - Connects all 8 `proxy.*` RPC groups (10 endpoints: `proxy.list`,
//!      `proxy.set_mode`, `proxy.select`, `proxy.probe_delay`,
//!      `proxy.trust_failover`, `proxy.revoke_failover_trust`,
//!      `proxy.import_preview`, `proxy.import_commit`, `proxy.rollback_info`,
//!      `proxy.rollback`), all standard console actions (`block`, `resume`,
//!      `setup`, `authorize`, `auto-authorize`, `santa`, `launch`,
//!      `check-updates`, `update-interval`, `auto-upgrade`, `sample-dns`,
//!      `issue-checks-token`, `desktop-*`, `monitor-apply`, `santa-install`,
//!      `console-ready`, `quit`), and restricted `proxy-panel.sock` (5 primitives +
//!      `claude-guard` launcher channel).
//! 6. **Probe Supervision & 500ms Broadcasts**:
//!    - Supervises `cfc-checks health`, `cfc-checks vpn-serve` (with monotonic
//!      `ExitBackoff`), `cfc-checks resolver-sample`, external TUN + route watcher,
//!      failover `recheck_pool` (30s monotonic cooldown), and `CMStatus.dylib`
//!      `cm_outside_claude` / `cm_peers` monitoring.
//! 7. **Clean Shutdown**:
//!    - Sends `0x16 Shutdown` to `cm-helper` (stopping Mihomo and cleaning
//!      `/private/var/run/clash-monitor-<uid>` while preserving the PF anchor),
//!      closes `Gate`, shuts down Listener 1B, `console-v2.sock`, and
//!      `proxy-panel.sock`, and releases `guard.lock`.

use crate::anti_location::{
    chromium_anti_location_policy_for, chromium_launch_flags_for, AntiLocationShield,
};
use crate::clock::{ns_to_secs_f64, Clock, SystemMonotonicClock};
use crate::console::{
    ensure_private_support_dir, format_backup_summary, inspect_unix_peer, proc_pidpath_for_pid,
    sibling_executable_path, validate_expected_digest, validate_expected_generation, BoxFuture,
    ChainDeleteRequest, ChainDeleteResult, ChainImportMihomoResult, ChainImportRequest,
    ChainImportResult, ChainListResult,
    ChainProbeRequest, ChainProbeResult, CodeStatusResponse, ConsoleBackend, ConsoleError,
    ConsoleEvent, ConsoleRpcError, ConsoleServer, ConsoleServerConfig,
    ConsoleServerHandle, ConsoleStopReason, EgressEvaluateRequest, EgressEvaluateResult,
    EgressPinGetRequest, EgressPinGetResult, EgressPinSetRequest, EgressPinSetResult,
    FailoverTrustState, GatewayLock, GatewayStatusEvent, HandshakeInfo,
    IpHygieneCorrectionDossierRequest, IpHygieneCorrectionDossierResult, IpHygieneListRequest,
    IpHygieneListResult, IpHygieneProbeGeoDriftRequest, IpHygieneProbeGeoDriftResult,
    IpHygieneQuarantineRequest, IpHygieneRecordResult, IpHygieneRecordSubmissionRequest,
    IpHygieneReleaseRequest, PanelGroupView, PanelGroupsResponse, PanelNodeView,
    PanelStatusResponse, PeerIdentity, PolicyPacksApplyRequest, PolicyPacksApplyResult,
    PolicyPacksListResult, ProxyCmDeleteRequest, ProxyCmDeleteResult, ProxyCmImportRequest,
    ProxyCmImportResult, ProxyConfigSummary, ProxyFailoverMutationResult, ProxyFailoverSummary,
    ProxyImportCommitRequest, ProxyImportCommitResult, ProxyImportPreviewRequest,
    ProxyLeasesSummary, ProxyListGroup, ProxyListMember, ProxyListView, ProxyMemberKind,
    ProxyNodeProbeView, ProxyPanelServer, ProxyPanelServerConfig, ProxyPanelServerHandle,
    ProxyProbeDelayRequest, ProxyProbeDelayResult, ProxyRevokeFailoverRequest,
    ProxyRollbackInfoResult, ProxyRollbackRequest, ProxyRollbackResult, ProxySelectRequest,
    ProxySelectResult, ProxySelectionMode, ProxySetModeRequest, ProxySetModeResult,
    ProxyStatusSummary, ProxyTrustFailoverRequest, ShieldSetLevelRequest, ShieldSetLevelResult,
    ShieldStatusRequest, ShieldStatusResult, SlotSingleResult, SlotsBrowserPolicyResult,
    SlotsCreateRequest, SlotsDeleteResult, SlotsListResult, SlotsRevokeRequest, SlotsStartRequest,
    SlotsStopRequest, SlotsUpdateRequest, StandardAction, StandardActionResult,
    TrafficKillFlowResult, GATEWAY_VERSION, SIBLING_CLI_BINARY, SIBLING_CONSOLE_BINARY,
    SIBLING_HELPER_BINARY,
};
use crate::egress_guard::{EgressGuard, EgressPinPolicy};
use crate::intercept::{
    AntiLocationShieldFilter, ClientAttributor, DarwinClientAttributor, NoopClientAttributor,
    TrafficMonitor, TrafficPolicyConfig, TrafficSnapshot,
};
use crate::ip_hygiene::{
    generate_correction_dossier, HygieneObservation, IpHealthState, IpHygieneLedger,
    HONEST_CORRECTION_DISCLAIMER,
};
use crate::os_isolation::{
    default_os_isolation_backend, OsIsolationBackend, PortableLoopbackBackend,
};
use crate::outbound::{CmCoreManager, CoreNodeConfig, CoreProfile};
use crate::policy_packs::{get_policy_pack, list_policy_packs};
use crate::slots::{enforce_tier_health_check, SlotConfig, SlotManager, SlotStatus, SlotTier, MAX_SLOTS};
use crate::digest::{parse_strict_json_bytes, sha256_hex as digest_sha256_hex, TEST_URLS};
use crate::gate::{
    AdmissionVerdict, BoxRouteProbeFuture, FencePhase, Gate, GateConfig, RouteAdmissionCoalescer,
    RouteProbe,
};
use crate::internal_proxy::{
    InternalAllowlist, InternalProxyConfig, InternalProxyError, InternalProxyHandle,
    InternalProxyServer, InternalScope, InternalScopeTokens,
};
use crate::ipc::{
    ct_eq_slices, is_valid_sha256_hex, protected_gid_for_uid, validate_helper_config_payload,
    IpcError, FRAME_HEADER_LEN, MAX_CMD_FRAME, MAX_IPC_FRAME, MAX_MANAGED_CONFIG_BYTES,
};
use crate::layer2::{ProxyCredentials, UpstreamMode, ZeroizingBuf};
use crate::mihomo::{
    ControllerProxyEntry, DelayLimiter, ExternalFailoverCandidate, ManagedConfigSnapshot,
    ManagedConfigStore, MihomoError, PinStore, ProxyMode, ProxyModeStore, RestartBackoff,
    RestartDecision, SnapshotStatus, UnixHttpClient, DEFAULT_DELAY_TEST_URL,
    DELAY_PROBE_TIMEOUT_MS,
};
use crate::policy::PolicyEngine;
use crate::privileged::{
    current_process_birth_us, has_unprotected_running_target, AppOpener,
    OsascriptPrivilegedLauncher, PrivilegedLauncher, SystemAppOpener,
};
use crate::setup::{
    extract_external_listeners_from_yaml, inspect_setup_json, read_info_plist_strings,
    santa_enrolled_at, validate_external_entry, ClaudeBinding, ManagedProxyLiveStatus,
    SetupContext, SetupError, SANTA_CTL_PATH, SANTA_VAR_ROOT,
};
use crate::types::{
    Event, MonotonicNs, PolicyConfig, ProbeErrorKind, APP_SCOPE, AUDIT_LEASE_NS,
    EXTERNAL_UPSTREAM_PORT, HEALTH_RPC_TIMEOUT_EXTERNAL_NS, HEALTH_RPC_TIMEOUT_MANAGED_NS,
    MANAGED_UPSTREAM_PORT, NS_PER_MS, NS_PER_SEC, PROXY_LEASE_NS, RECHECK_POOL_COOLDOWN_NS,
    TUN_LEASE_NS, VPN_INTERVAL_NS, VPN_LEASE_NS, VPN_RETRY_INTERVAL_NS, VPN_RPC_TIMEOUT_NS,
};
use crate::updates::{
    atomic_swap_apps, confirm_claude_desktop, desktop_storage, inspect_desktop_slots,
    publish_claude_desktop, queue_claude_desktop_rollback, resident_fingerprint, verify_santa_pkg,
    CheckChannel, DesktopBundleVerifier, MacosDesktopVerifier, PreparedMonitorHandoff,
    ReleaseCheckSchedule, UpdateError, UpdaterHttpClient, BUNDLED_RELEASE_SIGNERS, MAIN_APP,
    SANTA_FILE,
};
use crate::yaml_import::{
    is_remote_subscription_input, parse_local_yaml_import, parse_node_uris,
    parse_verge_one_shot_import, BootstrapDnsChoice, ImportSourceKind, PreviewStore,
    RedactedPreviewSummary,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{c_char, c_int, c_void, CString};
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::hint::black_box;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{compiler_fence, AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;

// ---------------------------------------------------------------------------
// Canonical Constants
// ---------------------------------------------------------------------------

/// Persisted Listener 1A port record filename (`0.6.2` `guard.py` compatible).
pub const GATEWAY_PORT_FILE: &str = "gateway.json";

/// Persisted manual-block marker filename (`0.6.2` `guard.py` compatible).
pub const MANUAL_BLOCK_FILE: &str = "manual-block";

/// Gateway log file read tail for `proxy-panel.sock` status response.
pub const GATEWAY_LOG_FILE: &str = "gateway.log";

/// Default macOS rendezvous parent directory (`/private/tmp`, §3.2).
pub const DEFAULT_RENDEZVOUS_ROOT: &str = "/private/tmp";

/// Prefix for one-shot rendezvous directories (`/private/tmp/clash-monitor-<32hex>`).
pub const RENDEZVOUS_DIR_PREFIX: &str = "clash-monitor-";

/// One-shot helper rendezvous socket filename (`helper.sock`).
pub const HELPER_SOCKET_NAME: &str = "helper.sock";

/// Helper IPC protocol version (§3.3).
pub const HELPER_IPC_PROTOCOL: u32 = 2;

/// Binary frame tag constants (`docs/M-1-ARCHITECTURE-DECISIONS.md` §3.3 & `helper-rs/src/config.rs`).
pub const TAG_HELLO: u8 = 0x01;
pub const TAG_HELLO_ACK: u8 = 0x02;
pub const TAG_HEARTBEAT: u8 = 0x03;
pub const TAG_APPLY_CONFIG: u8 = 0x10;
pub const TAG_STOP_CORE: u8 = 0x11;
pub const TAG_GET_CONFIGS: u8 = 0x12;
pub const TAG_GET_PROXIES: u8 = 0x13;
pub const TAG_PROXY_SELECT: u8 = 0x14;
pub const TAG_DELAY_PROBE: u8 = 0x15;
pub const TAG_SHUTDOWN: u8 = 0x16;
pub const TAG_QUERY_AUDIT: u8 = 0x17;
pub const TAG_VERIFY_BASELINE: u8 = 0x18;
pub const TAG_RESPONSE: u8 = 0x20;

/// Helper IPC size and timeout ceilings (§3.3).
pub const HELPER_MAX_SMALL_RPC_FRAME: usize = 16 * 1024;
pub const HELPER_FRAME_READ_TIMEOUT: Duration = Duration::from_secs(2);
pub const HELPER_FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
pub const HELPER_DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(6);
pub const HELPER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
pub const HELPER_ACCEPT_TIMEOUT: Duration = crate::privileged::OSASCRIPT_TIMEOUT;

/// Honest DNS boundary disclosure for Built-in App-Only mode (§1.4, §10.1).
pub const BUILTIN_DNS_BOUNDARY_NOTE: &str =
    "内置模式仅作用于受保护应用（未启用系统 TUN），不拦截系统 mDNSResponder / trustd / ICMP 侧信道";

/// Honest DNS boundary disclosure for External Clash Verge TUN mode (§1.4, §10.1).
pub const EXTERNAL_DNS_BOUNDARY_NOTE: &str =
    "外部 Clash Verge TUN 接管系统路由（受局域网排除路由、IPv6 与 Verge 规则模式影响）";

/// Shared external group warning matching `Sources/failover.py::UNSHARED`.
pub const FAILOVER_UNSHARED_NOTE: &str = "专用组可能与其他应用共用，仅观察，不改动代理";

/// Changed external failover group warning matching `Sources/failover.py::INVALID`.
pub const FAILOVER_INVALID_NOTE: &str = "自动切换组或节点配置有变，请重新确认可信节点";

const MAX_GATEWAY_PORT_FILE_BYTES: usize = 4096;
const MAX_PANEL_LOG_READ_BYTES: usize = 24_000;
const MAX_PANEL_LOG_LINES: usize = 40;
const RESOLVER_INTERVAL_NS: MonotonicNs = 300 * NS_PER_SEC;
const RESOLVER_RETRY_NS: MonotonicNs = 30 * NS_PER_SEC;
const RESOLVER_TIMEOUT: Duration = Duration::from_secs(13);
const PEER_MONITOR_INTERVAL_NS: MonotonicNs = 5 * NS_PER_SEC;
const POLICY_TICK_INTERVAL: Duration = Duration::from_millis(500);
const EXTERNAL_TUN_INTERVAL: Duration = Duration::from_millis(500);
const EXTERNAL_ROUTE_WATCH_INTERVAL: Duration = Duration::from_secs(1);
const OUTSIDE_CLAUDE_INTERVAL: Duration = Duration::from_secs(1);
const MAX_VPN_OUTPUT_BYTES: usize = 262_144;
const MAX_HEALTH_OUTPUT_BYTES: usize = 8192;
const MAX_RESOLVER_OUTPUT_BYTES: usize = 8192;

const REDACTED_TEXT: &str = "[REDACTED]";

/// Async-signal-safe termination flag set by `SIGTERM`/`SIGINT` in `run_daemon`.
static SIGNAL_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_termination_signal(_sig: c_int) {
    SIGNAL_STOP_REQUESTED.store(true, Ordering::Release);
}

// ---------------------------------------------------------------------------
// 1. Service Error Type (Zero Secret Interpolation)
// ---------------------------------------------------------------------------

/// Structured fatal or operational error returned by [`GatewayService`] and [`HelperClient`].
#[derive(Debug)]
pub enum ServiceError {
    /// Another 0.6.2 or 0.7.0 gateway already holds `guard.lock`.
    LockHeld,
    /// Persisted `gateway.json` port record is corrupt or its port is busy/conflicting.
    InvalidGatewayPort(String),
    /// Persisted `proxy-mode.json`, pin, or snapshot error.
    Mihomo(MihomoError),
    /// `console-v2.sock`, `proxy-panel.sock`, or support-dir error.
    Console(ConsoleError),
    /// Listener 1B bind or allowlist error.
    InternalProxy(InternalProxyError),
    /// Helper IPC framing or validation error.
    Ipc(IpcError),
    /// Helper rendezvous, peer auth, handshake, or RPC error.
    Helper(String),
    /// Setup or native environment error.
    Setup(SetupError),
    /// OS / filesystem / socket I/O error.
    Io(String),
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LockHeld => {
                f.write_str("统一网关已在运行，请使用已有窗口 (guard.lock held)")
            }
            Self::InvalidGatewayPort(msg) => write!(f, "{msg}"),
            Self::Mihomo(e) => write!(f, "mihomo/mode persistence error: {e}"),
            Self::Console(e) => write!(f, "console control plane error: {e}"),
            Self::InternalProxy(e) => write!(f, "internal proxy error: {e}"),
            Self::Ipc(e) => write!(f, "helper IPC error: {e}"),
            Self::Helper(msg) => write!(f, "cm-helper error: {msg}"),
            Self::Setup(e) => write!(f, "setup error: {e}"),
            Self::Io(msg) => write!(f, "service I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ServiceError {}

impl From<ConsoleError> for ServiceError {
    fn from(err: ConsoleError) -> Self {
        match err {
            ConsoleError::LockHeld => Self::LockHeld,
            other => Self::Console(other),
        }
    }
}

impl From<MihomoError> for ServiceError {
    fn from(err: MihomoError) -> Self {
        Self::Mihomo(err)
    }
}

impl From<InternalProxyError> for ServiceError {
    fn from(err: InternalProxyError) -> Self {
        Self::InternalProxy(err)
    }
}

impl From<IpcError> for ServiceError {
    fn from(err: IpcError) -> Self {
        Self::Ipc(err)
    }
}

impl From<SetupError> for ServiceError {
    fn from(err: SetupError) -> Self {
        Self::Setup(err)
    }
}

// ---------------------------------------------------------------------------
// 2. Persisted `gateway.json` Port & `manual-block` Marker Helpers
// ---------------------------------------------------------------------------

#[inline]
fn current_uid() -> u32 {
    // SAFETY: POSIX `getuid(2)` cannot fail and accesses no memory.
    unsafe { libc::getuid() }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

const EGRESS_PIN_FILE: &str = "egress-pin.json";
const MAX_EGRESS_PIN_BYTES: usize = 64 * 1024;
static EGRESS_PIN_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn load_global_egress_pin(path: &Path) -> Result<Option<EgressPinPolicy>, ServiceError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(ServiceError::Io(
                "refusing symlink at managed/egress-pin.json".into(),
            ));
        }
    }
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ServiceError::Io(format!("open egress-pin.json failed: {e}"))),
    };
    let meta = file
        .metadata()
        .map_err(|e| ServiceError::Io(format!("stat egress-pin.json failed: {e}")))?;
    if !meta.file_type().is_file() || meta.size() > MAX_EGRESS_PIN_BYTES as u64 {
        return Err(ServiceError::Io(
            "egress-pin.json must be a regular file <= 64 KiB".into(),
        ));
    }
    let mut buf = String::new();
    file.take((MAX_EGRESS_PIN_BYTES as u64) + 1)
        .read_to_string(&mut buf)
        .map_err(|e| ServiceError::Io(format!("read egress-pin.json failed: {e}")))?;
    if buf.len() > MAX_EGRESS_PIN_BYTES {
        return Err(ServiceError::Io("egress-pin.json exceeds 64 KiB".into()));
    }
    let policy: EgressPinPolicy = serde_json::from_str(&buf)
        .map_err(|e| ServiceError::Io(format!("parse egress-pin.json failed: {e}")))?;
    policy
        .validate()
        .map_err(|e| ServiceError::Io(format!("invalid egress-pin.json: {e}")))?;
    Ok(Some(policy))
}

fn save_global_egress_pin_atomic(path: &Path, policy: &EgressPinPolicy) -> Result<(), String> {
    policy.validate().map_err(|e| e.to_string())?;
    let data = serde_json::to_vec_pretty(policy)
        .map_err(|e| format!("serialize egress-pin.json failed: {e}"))?;
    if data.len() > MAX_EGRESS_PIN_BYTES {
        return Err("serialized egress-pin.json exceeds 64 KiB".into());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "egress-pin.json has no parent dir".to_string())?;
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() {
            return Err("refusing symlink at managed directory".into());
        }
    }
    fs::create_dir_all(parent).map_err(|e| format!("create managed dir failed: {e}"))?;
    let _ = fs::set_permissions(parent, Permissions::from_mode(0o700));
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err("refusing to overwrite symlink at egress-pin.json".into());
        }
    }
    let seq = EGRESS_PIN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{EGRESS_PIN_FILE}.tmp.{}.{}.{}",
        std::process::id(),
        unix_now_ms(),
        seq
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("create temp egress-pin.json failed: {e}"))?;
    let write_res = f
        .write_all(&data)
        .and_then(|_| f.sync_all())
        .and_then(|_| fs::set_permissions(&tmp, Permissions::from_mode(0o600)));
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write temp egress-pin.json failed: {e}"));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename egress-pin.json failed: {e}"));
    }
    Ok(())
}

fn random_hex(num_bytes: usize) -> Result<String, ServiceError> {
    let mut raw = vec![0u8; num_bytes];
    let mut urandom = File::open("/dev/urandom")
        .map_err(|e| ServiceError::Io(format!("open /dev/urandom failed: {e}")))?;
    urandom
        .read_exact(&mut raw)
        .map_err(|e| ServiceError::Io(format!("read /dev/urandom failed: {e}")))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(num_bytes * 2);
    for &b in &raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    raw.fill(0);
    black_box(raw.as_mut_slice());
    compiler_fence(Ordering::SeqCst);
    Ok(out)
}

/// On-disk schema for `gateway.json` (100% compatible with 0.6.2 `Sources/guard.py`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayPortRecord {
    pub version: u32,
    pub port: u16,
    #[serde(default)]
    pub managed: bool,
}

/// Load persisted `gateway.json` port record safely (`O_NOFOLLOW | O_NONBLOCK`,
/// `S_ISREG`, `uid == self`, `<= 4 KiB`).
///
/// Returns `Ok(None)` when `gateway.json` is absent. Fails closed with
/// [`ServiceError::InvalidGatewayPort`] on corrupt JSON, wrong version, port 0,
/// or port collision with `7893`/`17893` (never silently picks a random port!).
pub fn load_gateway_port_record(
    support_dir: &Path,
) -> Result<Option<GatewayPortRecord>, ServiceError> {
    let path = support_dir.join(GATEWAY_PORT_FILE);
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(ServiceError::InvalidGatewayPort(
                "网关端口记录为符号链接，保持断网；不会自动改用随机端口".into(),
            ));
        }
        Err(e) => {
            return Err(ServiceError::InvalidGatewayPort(format!(
                "无法读取网关端口记录（{e}），保持断网；不会自动改用随机端口"
            )));
        }
    };

    let meta = file.metadata().map_err(|e| {
        ServiceError::InvalidGatewayPort(format!("无法核验网关端口记录：{e}"))
    })?;
    if !meta.file_type().is_file()
        || meta.uid() != current_uid()
        || meta.size() == 0
        || meta.size() > MAX_GATEWAY_PORT_FILE_BYTES as u64
    {
        return Err(ServiceError::InvalidGatewayPort(
            "网关端口记录无效，保持断网；为保留现有连接地址，不自动改用随机端口".into(),
        ));
    }

    let mut buf = Vec::with_capacity(meta.size() as usize);
    file.take((MAX_GATEWAY_PORT_FILE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| ServiceError::InvalidGatewayPort(format!("读取网关端口记录失败：{e}")))?;

    let canonical = parse_strict_json_bytes(&buf).map_err(|_| {
        ServiceError::InvalidGatewayPort(
            "网关端口记录无效，保持断网；为保留现有连接地址，不自动改用随机端口".into(),
        )
    })?;
    let val = canonical.to_json_value().map_err(|_| {
        ServiceError::InvalidGatewayPort(
            "网关端口记录无效，保持断网；为保留现有连接地址，不自动改用随机端口".into(),
        )
    })?;
    let record: GatewayPortRecord = serde_json::from_value(val).map_err(|_| {
        ServiceError::InvalidGatewayPort(
            "网关端口记录无效，保持断网；为保留现有连接地址，不自动改用随机端口".into(),
        )
    })?;

    if record.version != 1 || record.port == 0 {
        return Err(ServiceError::InvalidGatewayPort(
            "网关端口记录无效，保持断网；为保留现有连接地址，不自动改用随机端口".into(),
        ));
    }
    if record.port == EXTERNAL_UPSTREAM_PORT || record.port == MANAGED_UPSTREAM_PORT {
        return Err(ServiceError::InvalidGatewayPort(
            "应用网关端口与代理内核端口冲突".into(),
        ));
    }
    Ok(Some(record))
}

/// Atomically persist Listener 1A's `<app_port>` to `gateway.json` (`0o600`,
/// temp + `fsync` + `rename` + dir `fsync`). Never persists Listener 1B's ephemeral port.
pub fn save_gateway_port_record(
    support_dir: &Path,
    port: u16,
    managed: bool,
) -> Result<(), ServiceError> {
    if port == 0 || port == EXTERNAL_UPSTREAM_PORT || port == MANAGED_UPSTREAM_PORT {
        return Err(ServiceError::InvalidGatewayPort(
            "应用网关端口无效或与代理内核端口冲突".into(),
        ));
    }
    let dir_file = ensure_private_support_dir(support_dir)?;
    let target = support_dir.join(GATEWAY_PORT_FILE);
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(ServiceError::InvalidGatewayPort(
                "拒绝覆盖符号链接 gateway.json".into(),
            ));
        }
    }

    let record = GatewayPortRecord {
        version: 1,
        port,
        managed,
    };
    let payload = serde_json::to_vec(&record)
        .map_err(|e| ServiceError::Io(format!("serialize gateway.json failed: {e}")))?;

    let tmp_name = format!(".gateway-{}.tmp", random_hex(8)?);
    let tmp_path = support_dir.join(tmp_name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| ServiceError::Io(format!("create temp gateway.json failed: {e}")))?;

    let write_res = (|| -> io::Result<()> {
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(&payload)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ServiceError::Io(format!("write gateway.json failed: {e}")));
    }

    if let Err(e) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ServiceError::Io(format!(
            "atomic rename gateway.json failed: {e}"
        )));
    }
    let _ = dir_file.sync_all();
    Ok(())
}

/// Check whether `<support_dir>/manual-block` exists (`lstat`, fail-closed on any non-ENOENT error).
pub fn manual_block_marker_present(support_dir: &Path) -> bool {
    !matches!(
        fs::symlink_metadata(support_dir.join(MANUAL_BLOCK_FILE)),
        Err(ref e) if e.kind() == io::ErrorKind::NotFound
    )
}

/// Persist `<support_dir>/manual-block` (`O_CREAT | O_NOFOLLOW`, `0o600`).
pub fn write_manual_block_marker(support_dir: &Path) -> Result<(), ServiceError> {
    let dir_file = ensure_private_support_dir(support_dir)?;
    let path = support_dir.join(MANUAL_BLOCK_FILE);
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
    {
        Ok(file) => {
            file.set_permissions(Permissions::from_mode(0o600))
                .map_err(|e| ServiceError::Io(format!("chmod 0600 manual-block failed: {e}")))?;
            file.sync_all()
                .map_err(|e| ServiceError::Io(format!("fsync manual-block failed: {e}")))?;
            dir_file
                .sync_all()
                .map_err(|e| ServiceError::Io(format!("fsync support dir failed: {e}")))?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(&path).map_err(|err| {
                ServiceError::Io(format!("lstat manual-block failed: {err}"))
            })?;
            if !meta.file_type().is_file() || meta.uid() != current_uid() {
                return Err(ServiceError::Io(
                    "manual-block marker must be a user-owned regular file".into(),
                ));
            }
            if (meta.mode() & 0o777) != 0o600 {
                fs::set_permissions(&path, Permissions::from_mode(0o600)).map_err(|err| {
                    ServiceError::Io(format!("chmod 0600 manual-block failed: {err}"))
                })?;
            }
            dir_file
                .sync_all()
                .map_err(|err| ServiceError::Io(format!("fsync support dir failed: {err}")))?;
            Ok(())
        }
        Err(e) => Err(ServiceError::Io(format!(
            "当前已阻断，但无法保存断网状态，请勿重启网关：{e}"
        ))),
    }
}

/// Remove `<support_dir>/manual-block` if present (refusing symlinks/foreign entries).
pub fn remove_manual_block_marker(support_dir: &Path) -> Result<(), ServiceError> {
    let dir_file = ensure_private_support_dir(support_dir)?;
    let path = support_dir.join(MANUAL_BLOCK_FILE);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.uid() != current_uid() {
                return Err(ServiceError::Io(
                    "refusing to unlink non-regular or foreign manual-block".into(),
                ));
            }
            fs::remove_file(&path)
                .map_err(|e| ServiceError::Io(format!("unlink manual-block failed: {e}")))?;
            dir_file
                .sync_all()
                .map_err(|e| ServiceError::Io(format!("fsync support dir failed: {e}")))?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ServiceError::Io(format!(
            "lstat manual-block failed: {e}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// 3. `HelperClient` & One-Shot Rendezvous (`0x01..0x20` Binary Frame IPC)
// ---------------------------------------------------------------------------

/// Wire operating mode for `cm-helper` (`helper-rs/src/config.rs::HelperMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperModeWire {
    #[serde(alias = "external_tun")]
    External,
    #[serde(alias = "builtin_app_only")]
    Managed,
}

impl HelperModeWire {
    pub const fn from_proxy_mode(mode: ProxyMode) -> Self {
        match mode {
            ProxyMode::ExternalTun => Self::External,
            ProxyMode::BuiltinAppOnly => Self::Managed,
        }
    }

    pub const fn as_cli_arg(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::Managed => "managed",
        }
    }
}

/// `0x01 Hello` frame payload (`Helper -> Gateway`, §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperHello {
    pub protocol: u32,
    pub helper_pid: u32,
    pub mode: HelperModeWire,
    pub pf_baseline: [String; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_sha256: Option<String>,
}

/// `0x02 HelloAck` frame payload (`Gateway -> Helper`, §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperHelloAck {
    pub protocol: u32,
    pub gateway_pid: u32,
    pub gateway_port: u16,
    pub mode: HelperModeWire,
}

/// Embedded managed Mihomo status inside `0x03 Heartbeat` (§3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperMihomoHeartbeat {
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

/// Priority `0x03 Heartbeat` frame payload (`Helper -> Gateway`, every 750ms or event-driven, §3.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperHeartbeat {
    pub seq: u64,
    pub checked_monotonic_ns: MonotonicNs,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub pf_ok: bool,
    pub process_count: u32,
    pub recheck_ps: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub santa: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updates: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo: Option<HelperMihomoHeartbeat>,
}

/// `0x20 Response` JSON envelope (`Helper -> Gateway`, §3.3).
///
/// Redacts `data` in [`fmt::Debug`] so `ApplyManagedConfigBytes` replies
/// containing per-session `proxy_auth` credentials never leak into logs.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperRpcResponse {
    pub req_id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl fmt::Debug for HelperRpcResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelperRpcResponse")
            .field("req_id", &self.req_id)
            .field("ok", &self.ok)
            .field("data", &self.data.as_ref().map(|_| REDACTED_TEXT))
            .field("error_code", &self.error_code)
            .field("message", &self.message)
            .finish()
    }
}

/// Parsed outcome of `0x10 ApplyManagedConfigBytes` carrying rotated per-session
/// 256-bit Layer-2 credentials (redacted in [`fmt::Debug`]).
pub struct HelperApplyResult {
    pub config_digest: String,
    pub route_epoch: String,
    pub proxy_credentials: Arc<ProxyCredentials>,
    pub mihomo_pid: Option<u32>,
    pub mihomo_birth_us: Option<u64>,
}

impl fmt::Debug for HelperApplyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelperApplyResult")
            .field("config_digest", &self.config_digest)
            .field("route_epoch", &self.route_epoch)
            .field("proxy_credentials", &REDACTED_TEXT)
            .field("mihomo_pid", &self.mihomo_pid)
            .field("mihomo_birth_us", &self.mihomo_birth_us)
            .finish()
    }
}

/// Peer authentication policy for accepted `helper.sock` connections (§3.2).
///
/// Production policy strictly enforces:
/// - `peer.uid == 0` (`euid == 0`, root `cm-helper`)
/// - `peer.pid > 1` with consistent `LOCAL_PEERTOKEN` (`pid_version.is_some()`)
/// - `proc_pidpath == <bundle>/Contents/MacOS/cm-helper`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperPeerPolicy {
    pub expected_uid: u32,
    pub allowed_executables: Vec<PathBuf>,
}

impl HelperPeerPolicy {
    /// Strict production policy requiring `peer_euid == 0` and sibling `cm-helper`.
    pub fn production() -> Result<Self, ServiceError> {
        let helper_path = sibling_executable_path(SIBLING_HELPER_BINARY)?;
        Ok(Self {
            expected_uid: 0,
            allowed_executables: vec![helper_path],
        })
    }

    /// Test policy for unprivileged in-process mock `cm-helper` tests: uses real
    /// Darwin `getpeereid` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN` + `proc_pidpath`
    /// pinning the current test executable.
    pub fn allow_current_process_for_tests() -> Result<Self, ServiceError> {
        let self_path = proc_pidpath_for_pid(std::process::id())?;
        Ok(Self {
            expected_uid: current_uid(),
            allowed_executables: vec![self_path],
        })
    }

    /// Verify an accepted Unix peer against this policy (fail-closed).
    pub fn verify(&self, peer: &PeerIdentity) -> Result<(), ServiceError> {
        if peer.pid <= 1 || peer.pid_version.is_none() {
            return Err(ServiceError::Helper(
                "cm-helper peer missing valid PID or LOCAL_PEERTOKEN".into(),
            ));
        }
        if peer.uid != self.expected_uid {
            return Err(ServiceError::Helper(format!(
                "cm-helper peer euid {} != expected {}",
                peer.uid, self.expected_uid
            )));
        }
        if self.allowed_executables.is_empty() {
            return Err(ServiceError::Helper(
                "cm-helper executable allowlist is empty".into(),
            ));
        }
        let actual_norm = fs::canonicalize(&peer.executable_path)
            .unwrap_or_else(|_| peer.executable_path.clone());
        let matched = self.allowed_executables.iter().any(|allowed| {
            let allowed_norm = fs::canonicalize(allowed).unwrap_or_else(|_| allowed.clone());
            peer.executable_path == allowed.as_path() || actual_norm == allowed_norm
        });
        if !matched {
            return Err(ServiceError::Helper(
                "cm-helper peer executable path does not match sibling cm-helper".into(),
            ));
        }
        Ok(())
    }
}

fn max_payload_for_helper_tag(kind: u8) -> Result<usize, ServiceError> {
    let max_frame = match kind {
        TAG_HELLO | TAG_HELLO_ACK | TAG_HEARTBEAT | TAG_STOP_CORE | TAG_QUERY_AUDIT
        | TAG_VERIFY_BASELINE => MAX_CMD_FRAME,
        TAG_GET_CONFIGS | TAG_GET_PROXIES | TAG_PROXY_SELECT | TAG_DELAY_PROBE | TAG_SHUTDOWN => {
            HELPER_MAX_SMALL_RPC_FRAME
        }
        TAG_APPLY_CONFIG | TAG_RESPONSE => MAX_IPC_FRAME,
        other => {
            return Err(ServiceError::Helper(format!(
                "unknown helper IPC frame kind 0x{other:02x}"
            )));
        }
    };
    Ok(max_frame - 1)
}

/// Encode a single `[len:u32 BE][kind:u8][payload]` binary frame for `cm-helper` IPC.
pub fn encode_helper_frame(kind: u8, payload: &[u8]) -> Result<Vec<u8>, ServiceError> {
    let max_payload = max_payload_for_helper_tag(kind)?;
    if payload.len() > max_payload {
        return Err(ServiceError::Helper(format!(
            "helper frame kind 0x{kind:02x} payload {} exceeds limit {max_payload}",
            payload.len()
        )));
    }
    let body_len = 1usize
        .checked_add(payload.len())
        .ok_or_else(|| ServiceError::Helper("helper frame length overflow".into()))?;
    let body_len_u32 = u32::try_from(body_len)
        .map_err(|_| ServiceError::Helper("helper frame exceeds u32 length".into()))?;
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + body_len);
    out.extend_from_slice(&body_len_u32.to_be_bytes());
    out.push(kind);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encode a `0x10 ApplyManagedConfigBytes` frame matching `helper-rs/src/config.rs`:
/// `[len:u32 BE][0x10][meta_len:u16 BE][meta_json][raw_config_bytes]`.
pub fn encode_apply_config_frame(
    request_id: u64,
    config_bytes: &[u8],
    expected_digest_v2: &str,
) -> Result<Vec<u8>, ServiceError> {
    if config_bytes.is_empty() || config_bytes.len() > MAX_MANAGED_CONFIG_BYTES {
        return Err(ServiceError::Helper(format!(
            "managed config size {} invalid (must be 1..={MAX_MANAGED_CONFIG_BYTES})",
            config_bytes.len()
        )));
    }
    if !is_valid_sha256_hex(expected_digest_v2) {
        return Err(ServiceError::Helper(
            "expected_digest_v2 must be 64 lowercase hex chars".into(),
        ));
    }
    let expected_sha256 = digest_sha256_hex(config_bytes);
    let meta = json!({
        "version": HELPER_IPC_PROTOCOL,
        "expected_digest_v2": expected_digest_v2,
        "expected_mode": "managed",
        "request_id": request_id,
        "expected_sha256": expected_sha256,
    });
    let meta_json = serde_json::to_vec(&meta)
        .map_err(|e| ServiceError::Helper(format!("serialize ApplyConfig meta failed: {e}")))?;
    let meta_len = u16::try_from(meta_json.len())
        .map_err(|_| ServiceError::Helper("ApplyConfig meta_len overflow".into()))?;
    let mut payload = Vec::with_capacity(2 + meta_json.len() + config_bytes.len());
    payload.extend_from_slice(&meta_len.to_be_bytes());
    payload.extend_from_slice(&meta_json);
    payload.extend_from_slice(config_bytes);
    let encoded = encode_helper_frame(TAG_APPLY_CONFIG, &payload);
    payload.fill(0);
    black_box(payload.as_mut_slice());
    compiler_fence(Ordering::SeqCst);
    encoded
}

/// Read the remainder of a helper binary frame after the first header byte `first_byte`
/// has already been read, enforcing `midframe_timeout` (2.0s) over the rest of the frame.
async fn read_helper_frame_after_first_byte<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    first_byte: u8,
    midframe_timeout: Duration,
) -> Result<(u8, Vec<u8>), ServiceError> {
    let rest_fut = async {
        let mut hdr = [first_byte, 0, 0, 0];
        reader
            .read_exact(&mut hdr[1..])
            .await
            .map_err(|e| ServiceError::Helper(format!("helper frame header EOF/error: {e}")))?;
        let frame_len = u32::from_be_bytes(hdr) as usize;
        if frame_len == 0 {
            return Err(ServiceError::Helper("empty helper frame (len=0)".into()));
        }
        if frame_len > MAX_IPC_FRAME {
            return Err(ServiceError::Helper(format!(
                "helper frame len {frame_len} exceeds hard cap {MAX_IPC_FRAME}"
            )));
        }

        let mut kind_buf = [0u8; 1];
        reader
            .read_exact(&mut kind_buf)
            .await
            .map_err(|e| ServiceError::Helper(format!("helper frame kind read error: {e}")))?;
        let kind = kind_buf[0];
        let payload_len = frame_len - 1;
        let max_payload = max_payload_for_helper_tag(kind)?;
        if payload_len > max_payload {
            return Err(ServiceError::Helper(format!(
                "helper frame kind 0x{kind:02x} payload {payload_len} exceeds cap {max_payload}"
            )));
        }

        let mut payload = Vec::with_capacity(payload_len.min(8192));
        let mut chunk = [0u8; 8192];
        let mut got = 0usize;
        while got < payload_len {
            let want = (payload_len - got).min(chunk.len());
            let n = reader
                .read(&mut chunk[..want])
                .await
                .map_err(|e| ServiceError::Helper(format!("helper frame body read error: {e}")))?;
            if n == 0 {
                crate::layer2::volatile_zeroize_vec(&mut payload);
                return Err(ServiceError::Helper(format!(
                    "truncated helper frame payload: got {got} of {payload_len} bytes"
                )));
            }
            payload.extend_from_slice(&chunk[..n]);
            got += n;
        }
        Ok((kind, payload))
    };

    tokio::time::timeout(midframe_timeout, rest_fut)
        .await
        .map_err(|_| {
            ServiceError::Helper("helper mid-frame read timed out after 2.0s".into())
        })?
}

/// Incrementally read a bounded `[len:u32 BE][kind:u8][payload]` binary frame
/// from an async reader without pre-allocating untrusted declared lengths.
pub async fn read_helper_frame_async<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Option<Duration>,
) -> Result<(u8, Vec<u8>), ServiceError> {
    let read_fut = async {
        let mut first = [0u8; 1];
        reader
            .read_exact(&mut first)
            .await
            .map_err(|e| ServiceError::Helper(format!("helper frame header EOF/error: {e}")))?;
        read_helper_frame_after_first_byte(reader, first[0], HELPER_FRAME_READ_TIMEOUT).await
    };

    match timeout {
        Some(limit) => tokio::time::timeout(limit, read_fut)
            .await
            .map_err(|_| ServiceError::Helper("helper frame read timed out".into()))?,
        None => read_fut.await,
    }
}

/// Write a pre-encoded helper binary frame with a bounded timeout (default 1.0s).
pub async fn write_helper_frame_async<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
    timeout: Duration,
) -> Result<(), ServiceError> {
    tokio::time::timeout(timeout, async {
        writer
            .write_all(frame)
            .await
            .map_err(|e| ServiceError::Helper(format!("helper frame write error: {e}")))?;
        writer
            .flush()
            .await
            .map_err(|e| ServiceError::Helper(format!("helper frame flush error: {e}")))?;
        Ok(())
    })
    .await
    .map_err(|_| ServiceError::Helper("helper frame write timed out".into()))?
}

/// One-shot `0o700` rendezvous directory (`/private/tmp/clash-monitor-<32hex>/helper.sock`)
/// created by `cfc-gateway` before launching `cm-helper prepare` (§3.2).
///
/// Unlinks `helper.sock` and rmdirs its parent directory **IMMEDIATELY** upon
/// `accept()` (and also in [`Drop`] if abandoned before accept).
pub struct HelperRendezvous {
    listener: Option<UnixListener>,
    dir_path: PathBuf,
    socket_path: PathBuf,
    session_token: String,
    cleaned: bool,
}

impl fmt::Debug for HelperRendezvous {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelperRendezvous")
            .field("dir_path", &self.dir_path)
            .field("socket_path", &self.socket_path)
            .field("session_token", &REDACTED_TEXT)
            .field("cleaned", &self.cleaned)
            .finish()
    }
}

impl HelperRendezvous {
    /// Create a fresh `0o700` `<rendezvous_root>/clash-monitor-<32hex>` directory
    /// (failing immediately on `EEXIST`) and bind a `0o600` `helper.sock` listener.
    pub fn create(rendezvous_root: &Path) -> Result<Self, ServiceError> {
        let session_token = random_hex(16)?; // 32 lowercase hex chars
        let dir_name = format!("{RENDEZVOUS_DIR_PREFIX}{session_token}");
        let dir_path = rendezvous_root.join(&dir_name);

        // `DirBuilder::create` fails immediately on `EEXIST` — never reuses an existing dir!
        DirBuilder::new()
            .mode(0o700)
            .create(&dir_path)
            .map_err(|e| {
                ServiceError::Helper(format!(
                    "failed to create 0700 rendezvous dir {}: {e}",
                    dir_path.display()
                ))
            })?;

        // Explicitly enforce 0o700 against process umask and verify ownership.
        if let Err(e) = fs::set_permissions(&dir_path, Permissions::from_mode(0o700)) {
            let _ = fs::remove_dir(&dir_path);
            return Err(ServiceError::Helper(format!(
                "chmod 0700 on rendezvous dir failed: {e}"
            )));
        }
        let dir_meta = fs::symlink_metadata(&dir_path).map_err(|e| {
            let _ = fs::remove_dir(&dir_path);
            ServiceError::Helper(format!("lstat rendezvous dir failed: {e}"))
        })?;
        if !dir_meta.file_type().is_dir()
            || dir_meta.uid() != current_uid()
            || (dir_meta.mode() & 0o077) != 0
        {
            let _ = fs::remove_dir(&dir_path);
            return Err(ServiceError::Helper(
                "rendezvous dir failed ownership/0700 verification".into(),
            ));
        }

        let socket_path = dir_path.join(HELPER_SOCKET_NAME);
        if socket_path.as_os_str().len() >= 100 {
            let _ = fs::remove_dir(&dir_path);
            return Err(ServiceError::Helper(format!(
                "helper.sock path length {} exceeds macOS sun_path limit",
                socket_path.as_os_str().len()
            )));
        }
        let listener = match UnixListener::bind(&socket_path) {
            Ok(l) => l,
            Err(e) => {
                let _ = fs::remove_dir(&dir_path);
                return Err(ServiceError::Helper(format!(
                    "failed to bind helper.sock: {e}"
                )));
            }
        };
        if let Err(e) = fs::set_permissions(&socket_path, Permissions::from_mode(0o600)) {
            drop(listener);
            let _ = fs::remove_file(&socket_path);
            let _ = fs::remove_dir(&dir_path);
            return Err(ServiceError::Helper(format!(
                "chmod 0600 on helper.sock failed: {e}"
            )));
        }

        Ok(Self {
            listener: Some(listener),
            dir_path,
            socket_path,
            session_token,
            cleaned: false,
        })
    }

    pub fn dir_path(&self) -> &Path {
        &self.dir_path
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// One-shot 32-hex CSPRNG session token passed to `cm-helper prepare --session-token`.
    pub fn session_token(&self) -> &str {
        &self.session_token
    }

    fn unlink_and_rmdir_now(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        drop(self.listener.take());
        let _ = fs::remove_file(&self.socket_path);
        let _ = fs::remove_dir(&self.dir_path);
    }

    /// Accept the single `cm-helper` connection, **IMMEDIATELY** unlink `helper.sock`
    /// and rmdir its parent directory, authenticate the peer (`euid == 0` + sibling
    /// `cm-helper` path in production), execute the `0x01 Hello` / `0x02 HelloAck`
    /// handshake, and start consuming priority `0x03 Heartbeat` frames directly.
    pub async fn accept_and_handshake<FH, FD>(
        self,
        peer_policy: &HelperPeerPolicy,
        gateway_port: u16,
        expected_helper_mode: HelperModeWire,
        accept_timeout: Duration,
        on_heartbeat: FH,
        on_disconnect: FD,
    ) -> Result<HelperClient, ServiceError>
    where
        FH: Fn(HelperHeartbeat) + Send + Sync + 'static,
        FD: Fn(String) + Send + Sync + 'static,
    {
        self.accept_and_handshake_with_clock_and_hook(
            peer_policy,
            gateway_port,
            expected_helper_mode,
            accept_timeout,
            Arc::new(SystemMonotonicClock::new()),
            || {},
            on_heartbeat,
            on_disconnect,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn accept_and_handshake_with_clock_and_hook<FA, FH, FD>(
        mut self,
        peer_policy: &HelperPeerPolicy,
        gateway_port: u16,
        expected_helper_mode: HelperModeWire,
        accept_timeout: Duration,
        clock: Arc<dyn Clock>,
        on_attached: FA,
        on_heartbeat: FH,
        on_disconnect: FD,
    ) -> Result<HelperClient, ServiceError>
    where
        FA: FnOnce(),
        FH: Fn(HelperHeartbeat) + Send + Sync + 'static,
        FD: Fn(String) + Send + Sync + 'static,
    {
        let listener = self.listener.take().ok_or_else(|| {
            ServiceError::Helper("rendezvous listener already consumed".into())
        })?;

        let accept_res = tokio::time::timeout(accept_timeout, listener.accept()).await;

        // CRITICAL (§3.2): Drop listener, unlink `helper.sock`, and rmdir parent
        // directory IMMEDIATELY after `accept()` returns (before reading a byte
        // and regardless of accept/auth outcome!).
        drop(listener);
        self.unlink_and_rmdir_now();

        let (mut stream, _addr) = accept_res
            .map_err(|_| ServiceError::Helper("timed out waiting for cm-helper rendezvous".into()))?
            .map_err(|e| ServiceError::Helper(format!("helper.sock accept failed: {e}")))?;

        // Authenticate peer via Darwin kernel `getpeereid` + `LOCAL_PEERPID` +
        // `LOCAL_PEERTOKEN` + `proc_pidpath_audittoken`.
        let peer = inspect_unix_peer(stream.as_raw_fd())?;
        peer_policy.verify(&peer)?;

        // 1. Read `0x01 Hello` (Helper -> Gateway, <= 8 KiB, 2.0s timeout).
        let (kind, payload) =
            read_helper_frame_async(&mut stream, Some(HELPER_FRAME_READ_TIMEOUT)).await?;
        if kind != TAG_HELLO {
            return Err(ServiceError::Helper(format!(
                "expected 0x01 Hello from cm-helper, got frame kind 0x{kind:02x}"
            )));
        }
        let canonical = parse_strict_json_bytes(&payload)
            .map_err(|e| ServiceError::Helper(format!("invalid Hello JSON: {e}")))?;
        let hello_val = canonical
            .to_json_value()
            .map_err(|e| ServiceError::Helper(format!("invalid Hello value: {e}")))?;
        let hello: HelperHello = serde_json::from_value(hello_val)
            .map_err(|e| ServiceError::Helper(format!("invalid Hello schema: {e}")))?;

        if hello.protocol != HELPER_IPC_PROTOCOL {
            return Err(ServiceError::Helper(format!(
                "unsupported cm-helper protocol version {} (expected {HELPER_IPC_PROTOCOL})",
                hello.protocol
            )));
        }
        if hello.helper_pid != peer.pid {
            return Err(ServiceError::Helper(format!(
                "Hello helper_pid {} does not match kernel peer PID {}",
                hello.helper_pid, peer.pid
            )));
        }
        if hello.mode != expected_helper_mode {
            return Err(ServiceError::Helper(format!(
                "Hello mode {:?} does not match expected helper mode {:?}",
                hello.mode, expected_helper_mode
            )));
        }
        for h in &hello.pf_baseline {
            if !is_valid_sha256_hex(h) {
                return Err(ServiceError::Helper(
                    "Hello pf_baseline contains invalid SHA-256 hex".into(),
                ));
            }
        }
        if let Some(ref mh) = hello.mihomo_sha256 {
            if !is_valid_sha256_hex(mh) {
                return Err(ServiceError::Helper(
                    "Hello mihomo_sha256 contains invalid SHA-256 hex".into(),
                ));
            }
        }

        // 2. Write `0x02 HelloAck` (Gateway -> Helper, 1.0s timeout).
        let ack = HelperHelloAck {
            protocol: HELPER_IPC_PROTOCOL,
            gateway_pid: std::process::id(),
            gateway_port,
            mode: expected_helper_mode,
        };
        let ack_json = serde_json::to_vec(&ack)
            .map_err(|e| ServiceError::Helper(format!("serialize HelloAck failed: {e}")))?;
        let ack_frame = encode_helper_frame(TAG_HELLO_ACK, &ack_json)?;
        write_helper_frame_async(&mut stream, &ack_frame, HELPER_FRAME_WRITE_TIMEOUT).await?;

        // Activate this helper's session ID right BEFORE spawning reader/writer so
        // any late callback from a previous helper session is immediately ignored.
        on_attached();

        Ok(HelperClient::spawn_connected(
            stream,
            peer,
            hello,
            clock,
            Arc::new(on_heartbeat),
            Arc::new(on_disconnect),
        ))
    }
}

impl Drop for HelperRendezvous {
    fn drop(&mut self) {
        self.unlink_and_rmdir_now();
    }
}

type PendingRpcMap = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<HelperRpcResponse, ServiceError>>>>>;

/// Authenticated persistent IPC client to the session-scoped root `cm-helper`.
///
/// Consumes priority `0x03 Heartbeat` frames directly in its reader task and
/// multiplexes correlated RPC frames (`0x10..0x18` -> `0x20`).
pub struct HelperClient {
    hello: HelperHello,
    peer: PeerIdentity,
    connected: Arc<AtomicBool>,
    disconnect_notified: Arc<AtomicBool>,
    next_req_id: AtomicU64,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    pending_rpcs: PendingRpcMap,
    shutdown_tx: watch::Sender<bool>,
    reader_handle: Mutex<Option<JoinHandle<()>>>,
    writer_handle: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for HelperClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelperClient")
            .field("helper_pid", &self.hello.helper_pid)
            .field("mode", &self.hello.mode)
            .field("connected", &self.is_connected())
            .finish()
    }
}

impl HelperClient {
    fn spawn_connected(
        stream: UnixStream,
        peer: PeerIdentity,
        hello: HelperHello,
        clock: Arc<dyn Clock>,
        on_heartbeat: Arc<dyn Fn(HelperHeartbeat) + Send + Sync + 'static>,
        on_disconnect: Arc<dyn Fn(String) + Send + Sync + 'static>,
    ) -> Self {
        let (read_half, write_half) = stream.into_split();
        let connected = Arc::new(AtomicBool::new(true));
        let disconnect_notified = Arc::new(AtomicBool::new(false));
        let pending_rpcs: PendingRpcMap = Arc::new(Mutex::new(HashMap::new()));
        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(32);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let writer_handle = tokio::spawn(run_helper_writer(
            write_half,
            outbound_rx,
            Arc::clone(&connected),
            Arc::clone(&disconnect_notified),
            Arc::clone(&pending_rpcs),
            Arc::clone(&on_disconnect),
            shutdown_tx.clone(),
            shutdown_rx.clone(),
        ));

        let reader_handle = tokio::spawn(run_helper_reader(
            read_half,
            clock,
            Arc::clone(&connected),
            Arc::clone(&disconnect_notified),
            Arc::clone(&pending_rpcs),
            on_heartbeat,
            on_disconnect,
            shutdown_tx.clone(),
            shutdown_rx,
        ));

        Self {
            hello,
            peer,
            connected,
            disconnect_notified,
            next_req_id: AtomicU64::new(1),
            outbound_tx,
            pending_rpcs,
            shutdown_tx,
            reader_handle: Mutex::new(Some(reader_handle)),
            writer_handle: Mutex::new(Some(writer_handle)),
        }
    }

    pub fn hello(&self) -> &HelperHello {
        &self.hello
    }

    pub fn peer(&self) -> &PeerIdentity {
        &self.peer
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    fn alloc_req_id(&self) -> u64 {
        self.next_req_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn send_rpc_raw(
        &self,
        req_id: u64,
        frame: Vec<u8>,
        timeout: Duration,
    ) -> Result<HelperRpcResponse, ServiceError> {
        if !self.is_connected() {
            return Err(ServiceError::Helper("cm-helper connection is closed".into()));
        }
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.pending_rpcs.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(req_id, tx);
        }

        let rpc_fut = async {
            if self.outbound_tx.send(frame).await.is_err() {
                return Err(ServiceError::Helper(
                    "cm-helper outbound channel closed".into(),
                ));
            }
            match rx.await {
                Ok(res) => res,
                Err(_) => Err(ServiceError::Helper(
                    "cm-helper closed before sending RPC response".into(),
                )),
            }
        };

        match tokio::time::timeout(timeout, rpc_fut).await {
            Ok(res) => res,
            Err(_) => {
                let mut map = self.pending_rpcs.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&req_id);
                Err(ServiceError::Helper(format!(
                    "cm-helper RPC req_id={req_id} timed out after {}ms",
                    timeout.as_millis()
                )))
            }
        }
    }

    /// `0x10 ApplyManagedConfigBytes`: stream validated Stage-1 JSON bytes to `cm-helper`.
    pub async fn apply_managed_config_bytes(
        &self,
        config_bytes: &[u8],
        expected_digest_v2: &str,
    ) -> Result<HelperApplyResult, ServiceError> {
        let req_id = self.alloc_req_id();
        let frame = encode_apply_config_frame(req_id, config_bytes, expected_digest_v2)?;
        let resp = self
            .send_rpc_raw(req_id, frame, HELPER_DEFAULT_RPC_TIMEOUT)
            .await?;
        if !resp.ok {
            return Err(ServiceError::Helper(
                resp.message
                    .or(resp.error_code)
                    .unwrap_or_else(|| "cm-helper rejected ApplyManagedConfigBytes".into()),
            ));
        }
        let data = resp.data.ok_or_else(|| {
            ServiceError::Helper("ApplyManagedConfigBytes response missing data".into())
        })?;
        let obj = data.as_object().ok_or_else(|| {
            ServiceError::Helper("ApplyManagedConfigBytes data must be an object".into())
        })?;
        let config_digest = obj
            .get("config_digest")
            .and_then(Value::as_str)
            .filter(|s| is_valid_sha256_hex(s))
            .ok_or_else(|| {
                ServiceError::Helper("ApplyManagedConfigBytes missing valid config_digest".into())
            })?
            .to_string();
        if !ct_eq_slices(config_digest.as_bytes(), expected_digest_v2.as_bytes()) {
            return Err(ServiceError::Helper(
                "cm-helper returned mismatched config_digest".into(),
            ));
        }
        let route_epoch = obj
            .get("route_epoch")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ServiceError::Helper("ApplyManagedConfigBytes missing route_epoch".into())
            })?
            .to_string();
        let auth = obj
            .get("proxy_auth")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                ServiceError::Helper("ApplyManagedConfigBytes missing proxy_auth".into())
            })?;
        let username = auth
            .get("username")
            .and_then(Value::as_str)
            .ok_or_else(|| ServiceError::Helper("proxy_auth missing username".into()))?;
        let password = auth
            .get("password")
            .and_then(Value::as_str)
            .ok_or_else(|| ServiceError::Helper("proxy_auth missing password".into()))?;
        let creds = ProxyCredentials::from_parts(username, password.as_bytes().to_vec())
            .map_err(|e| ServiceError::Helper(format!("invalid helper proxy_auth: {e}")))?;

        let mihomo_pid = obj
            .get("mihomo_pid")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let mihomo_birth_us = obj.get("mihomo_birth_us").and_then(Value::as_u64);

        Ok(HelperApplyResult {
            config_digest,
            route_epoch,
            proxy_credentials: Arc::new(creds),
            mihomo_pid,
            mihomo_birth_us,
        })
    }

    /// `0x11 StopManagedCore`: stop built-in Mihomo and remove its runtime `cfg/config.json`.
    pub async fn stop_managed_core(&self, reason: &str) -> Result<(), ServiceError> {
        let req_id = self.alloc_req_id();
        let body = serde_json::to_vec(&json!({
            "request_id": req_id,
            "reason": reason,
        }))
        .map_err(|e| ServiceError::Helper(e.to_string()))?;
        let frame = encode_helper_frame(TAG_STOP_CORE, &body)?;
        let resp = self
            .send_rpc_raw(req_id, frame, HELPER_DEFAULT_RPC_TIMEOUT)
            .await?;
        if !resp.ok {
            return Err(ServiceError::Helper(
                resp.message
                    .or(resp.error_code)
                    .unwrap_or_else(|| "StopManagedCore rejected".into()),
            ));
        }
        Ok(())
    }

    /// `0x12 GetConfigs`: query trimmed non-secret Mihomo runtime configs.
    pub async fn get_configs(&self) -> Result<Value, ServiceError> {
        let req_id = self.alloc_req_id();
        let body = serde_json::to_vec(&json!({ "req_id": req_id }))
            .map_err(|e| ServiceError::Helper(e.to_string()))?;
        let frame = encode_helper_frame(TAG_GET_CONFIGS, &body)?;
        let resp = self
            .send_rpc_raw(req_id, frame, HELPER_DEFAULT_RPC_TIMEOUT)
            .await?;
        if !resp.ok {
            return Err(ServiceError::Helper(
                resp.message
                    .or(resp.error_code)
                    .unwrap_or_else(|| "GetConfigs rejected".into()),
            ));
        }
        Ok(resp.data.unwrap_or(Value::Null))
    }

    /// `0x13 GetProxies`: query sanitized non-secret Mihomo proxy graph.
    pub async fn get_proxies(&self) -> Result<Value, ServiceError> {
        let req_id = self.alloc_req_id();
        let body = serde_json::to_vec(&json!({ "req_id": req_id }))
            .map_err(|e| ServiceError::Helper(e.to_string()))?;
        let frame = encode_helper_frame(TAG_GET_PROXIES, &body)?;
        let resp = self
            .send_rpc_raw(req_id, frame, HELPER_DEFAULT_RPC_TIMEOUT)
            .await?;
        if !resp.ok {
            return Err(ServiceError::Helper(
                resp.message
                    .or(resp.error_code)
                    .unwrap_or_else(|| "GetProxies rejected".into()),
            ));
        }
        Ok(resp.data.unwrap_or(Value::Null))
    }

    /// `0x14 ProxySelect`: ask `cm-helper` to select `member` in allowlisted `group`.
    pub async fn proxy_select(
        &self,
        group: &str,
        member: &str,
    ) -> Result<Option<String>, ServiceError> {
        let req_id = self.alloc_req_id();
        let body = serde_json::to_vec(&json!({
            "req_id": req_id,
            "group": group,
            "member": member,
        }))
        .map_err(|e| ServiceError::Helper(e.to_string()))?;
        let frame = encode_helper_frame(TAG_PROXY_SELECT, &body)?;
        let resp = self
            .send_rpc_raw(req_id, frame, HELPER_DEFAULT_RPC_TIMEOUT)
            .await?;
        if !resp.ok {
            return Err(ServiceError::Helper(
                resp.message
                    .or(resp.error_code)
                    .unwrap_or_else(|| "ProxySelect rejected".into()),
            ));
        }
        let route_epoch = resp
            .data
            .as_ref()
            .and_then(|d| d.get("route_epoch"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        Ok(route_epoch)
    }

    /// `0x15 DelayProbe`: run a single-shot leaf delay probe via `cm-helper`.
    pub async fn delay_probe(
        &self,
        proxy: &str,
        url: &str,
        timeout_ms: u32,
    ) -> Result<u64, ServiceError> {
        let req_id = self.alloc_req_id();
        let body = serde_json::to_vec(&json!({
            "req_id": req_id,
            "proxy": proxy,
            "url": url,
            "timeout_ms": timeout_ms,
        }))
        .map_err(|e| ServiceError::Helper(e.to_string()))?;
        let frame = encode_helper_frame(TAG_DELAY_PROBE, &body)?;
        let resp = self
            .send_rpc_raw(req_id, frame, Duration::from_secs(5))
            .await?;
        if !resp.ok {
            return Err(ServiceError::Helper(
                resp.message
                    .or(resp.error_code)
                    .unwrap_or_else(|| "DelayProbe rejected".into()),
            ));
        }
        let delay = resp
            .data
            .as_ref()
            .and_then(|d| d.get("delay_ms").or_else(|| d.get("delay")))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if delay == 0 {
            return Err(ServiceError::Helper(
                "DelayProbe returned zero/missing delay".into(),
            ));
        }
        Ok(delay)
    }

    /// `0x16 Shutdown`: cleanly stop Mihomo & clean `/private/var/run/clash-monitor-<uid>`
    /// while **preserving the PF anchor** so residual protected apps remain blocked (§3.3).
    pub async fn shutdown(&self) -> Result<(), ServiceError> {
        let req_id = self.alloc_req_id();
        let body = serde_json::to_vec(&json!({ "req_id": req_id }))
            .map_err(|e| ServiceError::Helper(e.to_string()))?;
        let frame = encode_helper_frame(TAG_SHUTDOWN, &body)?;
        let res = self
            .send_rpc_raw(req_id, frame, HELPER_SHUTDOWN_TIMEOUT)
            .await;
        self.close().await;
        match res {
            Ok(resp) if resp.ok => Ok(()),
            Ok(resp) => Err(ServiceError::Helper(
                resp.message
                    .or(resp.error_code)
                    .unwrap_or_else(|| "Shutdown rejected".into()),
            )),
            Err(e) => Err(e),
        }
    }

    /// `0x17 QueryAuditSample`: on-demand audit sample pull.
    pub async fn query_audit_sample(&self) -> Result<Value, ServiceError> {
        let req_id = self.alloc_req_id();
        let body = serde_json::to_vec(&json!({ "request_id": req_id }))
            .map_err(|e| ServiceError::Helper(e.to_string()))?;
        let frame = encode_helper_frame(TAG_QUERY_AUDIT, &body)?;
        let resp = self
            .send_rpc_raw(req_id, frame, HELPER_DEFAULT_RPC_TIMEOUT)
            .await?;
        if !resp.ok {
            return Err(ServiceError::Helper(
                resp.message
                    .or(resp.error_code)
                    .unwrap_or_else(|| "QueryAuditSample rejected".into()),
            ));
        }
        Ok(resp.data.unwrap_or(Value::Null))
    }

    /// `0x18 VerifyFirewallBaseline`: verify live PF anchor matches `app_port` & `mode`.
    pub async fn verify_firewall_baseline(
        &self,
        app_port: u16,
        mode: ProxyMode,
    ) -> Result<Value, ServiceError> {
        let req_id = self.alloc_req_id();
        let body = serde_json::to_vec(&json!({
            "request_id": req_id,
            "app_port": app_port,
            "expected_mode": HelperModeWire::from_proxy_mode(mode),
        }))
        .map_err(|e| ServiceError::Helper(e.to_string()))?;
        let frame = encode_helper_frame(TAG_VERIFY_BASELINE, &body)?;
        let resp = self
            .send_rpc_raw(req_id, frame, HELPER_DEFAULT_RPC_TIMEOUT)
            .await?;
        if !resp.ok {
            return Err(ServiceError::Helper(
                resp.message
                    .or(resp.error_code)
                    .unwrap_or_else(|| "VerifyFirewallBaseline rejected".into()),
            ));
        }
        Ok(resp.data.unwrap_or(Value::Null))
    }

    /// Close reader/writer tasks and abort pending RPC waiters.
    pub async fn close(&self) {
        // Intentional close/shutdown suppresses spurious unexpected-disconnect callbacks.
        self.disconnect_notified.store(true, Ordering::Release);
        self.connected.store(false, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        let reader = self
            .reader_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let writer = self
            .writer_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = reader {
            h.abort();
            let _ = h.await;
        }
        if let Some(h) = writer {
            h.abort();
            let _ = h.await;
        }
        fail_all_pending_rpcs(&self.pending_rpcs, "cm-helper client closed");
    }
}

fn fail_all_pending_rpcs(pending: &PendingRpcMap, reason: &str) {
    let drained: Vec<_> = {
        let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
        map.drain().collect()
    };
    for (_id, tx) in drained {
        let _ = tx.send(Err(ServiceError::Helper(reason.to_string())));
    }
}

async fn wait_watch_true(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_helper_writer(
    mut write_half: OwnedWriteHalf,
    mut rx: mpsc::Receiver<Vec<u8>>,
    connected: Arc<AtomicBool>,
    disconnect_notified: Arc<AtomicBool>,
    pending_rpcs: PendingRpcMap,
    on_disconnect: Arc<dyn Fn(String) + Send + Sync + 'static>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut failure_reason: Option<String> = None;
    loop {
        let frame = tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => break,
            item = rx.recv() => match item {
                Some(f) => f,
                None => break,
            },
        };
        if let Err(e) =
            write_helper_frame_async(&mut write_half, &frame, HELPER_FRAME_WRITE_TIMEOUT).await
        {
            failure_reason = Some(e.to_string());
            break;
        }
    }
    connected.store(false, Ordering::Release);
    let _ = shutdown_tx.send(true);
    let _ = write_half.shutdown().await;
    if let Some(reason) = failure_reason {
        fail_all_pending_rpcs(&pending_rpcs, &reason);
        if !disconnect_notified.swap(true, Ordering::AcqRel) {
            on_disconnect(reason);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_helper_reader(
    mut read_half: OwnedReadHalf,
    clock: Arc<dyn Clock>,
    connected: Arc<AtomicBool>,
    disconnect_notified: Arc<AtomicBool>,
    pending_rpcs: PendingRpcMap,
    on_heartbeat: Arc<dyn Fn(HelperHeartbeat) + Send + Sync + 'static>,
    on_disconnect: Arc<dyn Fn(String) + Send + Sync + 'static>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let disconnect_reason: Option<String>;
    let mut last_heartbeat_ns = clock.now_ns();

    loop {
        // Wait for the first byte of the next frame while enforcing the strict
        // 2.5s `AUDIT_LEASE_NS` heartbeat-silence deadline driven by `clock`.
        let mut first_byte = [0u8; 1];
        let first_res = loop {
            let now_ns = clock.now_ns();
            let silence_deadline_ns = last_heartbeat_ns.saturating_add(AUDIT_LEASE_NS);
            if now_ns >= silence_deadline_ns {
                break Err(ServiceError::Helper(
                    "cm-helper heartbeat silence exceeded 2.5s AUDIT_LEASE".into(),
                ));
            }
            let remaining_ns = silence_deadline_ns - now_ns;
            let poll_dur = Duration::from_nanos(remaining_ns.min(50 * NS_PER_MS));
            tokio::select! {
                biased;
                _ = wait_watch_true(&mut shutdown_rx) => {
                    break Ok(false);
                }
                res = read_half.read_exact(&mut first_byte) => {
                    match res {
                        Ok(_) => break Ok(true),
                        Err(e) => break Err(ServiceError::Helper(format!("helper frame header EOF/error: {e}"))),
                    }
                }
                _ = tokio::time::sleep(poll_dur) => {}
            }
        };

        let got_first = match first_res {
            Ok(v) => v,
            Err(e) => {
                disconnect_reason = Some(e.to_string());
                break;
            }
        };
        if !got_first {
            disconnect_reason = None;
            break;
        }

        // Once byte 0 arrives, enforce strict 2.0s mid-frame timeout (§3.3).
        let frame_res = tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => {
                disconnect_reason = None;
                break;
            }
            res = read_helper_frame_after_first_byte(
                &mut read_half,
                first_byte[0],
                HELPER_FRAME_READ_TIMEOUT,
            ) => res,
        };

        let (kind, mut payload) = match frame_res {
            Ok(f) => f,
            Err(e) => {
                disconnect_reason = Some(e.to_string());
                break;
            }
        };

        match kind {
            TAG_HEARTBEAT => {
                let parsed = parse_strict_json_bytes(&payload)
                    .and_then(|c| c.to_json_value())
                    .map_err(|e| format!("malformed Heartbeat JSON: {e}"))
                    .and_then(|v| {
                        serde_json::from_value::<HelperHeartbeat>(v)
                            .map_err(|e| format!("invalid Heartbeat schema: {e}"))
                    });
                crate::layer2::volatile_zeroize_vec(&mut payload);
                match parsed {
                    Ok(hb) => {
                        last_heartbeat_ns = clock.now_ns();
                        on_heartbeat(hb);
                    }
                    Err(msg) => {
                        disconnect_reason = Some(msg);
                        break;
                    }
                }
            }
            TAG_RESPONSE => {
                let parsed = parse_strict_json_bytes(&payload)
                    .and_then(|c| c.to_json_value())
                    .map_err(|e| format!("malformed Response JSON: {e}"))
                    .and_then(|v| {
                        serde_json::from_value::<HelperRpcResponse>(v)
                            .map_err(|e| format!("invalid Response schema: {e}"))
                    });
                crate::layer2::volatile_zeroize_vec(&mut payload);
                match parsed {
                    Ok(resp) => {
                        let waiter = {
                            let mut map =
                                pending_rpcs.lock().unwrap_or_else(|e| e.into_inner());
                            map.remove(&resp.req_id)
                        };
                        if let Some(tx) = waiter {
                            let _ = tx.send(Ok(resp));
                        }
                    }
                    Err(msg) => {
                        disconnect_reason = Some(msg);
                        break;
                    }
                }
            }
            other => {
                crate::layer2::volatile_zeroize_vec(&mut payload);
                disconnect_reason = Some(format!(
                    "unexpected helper-to-gateway frame kind 0x{other:02x}"
                ));
                break;
            }
        }
    }

    connected.store(false, Ordering::Release);
    // Wake `run_helper_writer` so its task and `OwnedWriteHalf` FD exit symmetrically.
    let _ = shutdown_tx.send(true);
    if let Some(reason) = disconnect_reason {
        fail_all_pending_rpcs(&pending_rpcs, &reason);
        if !disconnect_notified.swap(true, Ordering::AcqRel) {
            on_disconnect(reason);
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Optional `CMStatus.dylib` Dynamic Loader (`cm_outside_claude`, `cm_peers`, `cm_alive`)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct CmProcess {
    pid: u32,
    parent: u32,
    uid: u32,
    ruid: u32,
    gid: u32,
    rgid: u32,
    birth: u64,
}

const _: () = assert!(std::mem::size_of::<CmProcess>() == 32);

/// Snapshot of connected sockets for protected processes (`cm_peers`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeersSnapshot {
    pub processes: u32,
    pub gateway: u32,
    pub other: u32,
    pub partial: u32,
}

type CmProcessesFn = unsafe extern "C" fn(*mut CmProcess, c_int) -> c_int;
type CmOutsideClaudeFn =
    unsafe extern "C" fn(*const CmProcess, c_int, u32, u32, *mut u32) -> c_int;
type CmPeersFn = unsafe extern "C" fn(*const CmProcess, u16, *mut u32) -> c_int;
type CmAliveFn = unsafe extern "C" fn(c_int, u32, u32, *const c_char) -> c_int;
type CmInterfaceFn = unsafe extern "C" fn(*const c_char, *const *const c_char, c_int) -> c_int;
type CmProcessBirthFn =
    unsafe extern "C" fn(c_int, u32, u32, *const c_char, *mut u64) -> c_int;

/// Runtime `dlopen` wrapper around `Clash Monitor.app/Contents/Frameworks/CMStatus.dylib`.
///
/// Gracefully absent when running in non-bundle dev/test environments.
pub struct NativeDarwinStatus {
    handle: *mut c_void,
    cm_processes: CmProcessesFn,
    cm_outside_claude: CmOutsideClaudeFn,
    cm_peers: CmPeersFn,
    cm_alive: CmAliveFn,
    cm_interface: CmInterfaceFn,
    cm_process_birth: Option<CmProcessBirthFn>,
}

// SAFETY: `CMStatus.dylib` functions are pure read-only Darwin sysctl/libproc
// wrappers with no mutable global state; `handle` is immutable until `Drop`.
unsafe impl Send for NativeDarwinStatus {}
unsafe impl Sync for NativeDarwinStatus {}

impl Drop for NativeDarwinStatus {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was returned by `libc::dlopen`.
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }
}

impl NativeDarwinStatus {
    /// Attempt to load `CMStatus.dylib` safely (refusing symlinks).
    pub fn try_load(dylib_path: &Path) -> Option<Arc<Self>> {
        let meta = fs::symlink_metadata(dylib_path).ok()?;
        if !meta.file_type().is_file() {
            return None;
        }
        let c_path = CString::new(dylib_path.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c_path` is a valid NUL-terminated path to a verified regular file.
        let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            return None;
        }

        unsafe {
            let sym = |name: &[u8]| -> *mut c_void {
                libc::dlsym(handle, name.as_ptr() as *const c_char)
            };
            let p_procs = sym(b"cm_processes\0");
            let p_outside = sym(b"cm_outside_claude\0");
            let p_peers = sym(b"cm_peers\0");
            let p_alive = sym(b"cm_alive\0");
            let p_iface = sym(b"cm_interface\0");
            let p_birth = sym(b"cm_process_birth\0");
            if p_procs.is_null()
                || p_outside.is_null()
                || p_peers.is_null()
                || p_alive.is_null()
                || p_iface.is_null()
            {
                libc::dlclose(handle);
                return None;
            }
            Some(Arc::new(Self {
                handle,
                cm_processes: std::mem::transmute(p_procs),
                cm_outside_claude: std::mem::transmute(p_outside),
                cm_peers: std::mem::transmute(p_peers),
                cm_alive: std::mem::transmute(p_alive),
                cm_interface: std::mem::transmute(p_iface),
                cm_process_birth: if p_birth.is_null() {
                    None
                } else {
                    Some(std::mem::transmute(p_birth))
                },
            }))
        }
    }

    fn snapshot_processes(&self) -> Option<Vec<CmProcess>> {
        let mut cap: usize = 2048;
        while cap <= 131_072 {
            let mut rows = vec![CmProcess::default(); cap];
            // SAFETY: `rows` has writable capacity `cap`.
            let n = unsafe { (self.cm_processes)(rows.as_mut_ptr(), cap as c_int) };
            if n == -2 && cap < 131_072 {
                cap *= 2;
                continue;
            }
            if n > 0 && (n as usize) <= cap {
                rows.truncate(n as usize);
                return Some(rows);
            }
            return None;
        }
        None
    }

    /// Observe Claude processes running outside protected group `gid = 60000 + uid`.
    pub fn outside_claude(&self, uid: u32, protected_gid: u32) -> Option<Vec<u32>> {
        let rows = self.snapshot_processes()?;
        let mut out = vec![0u32; rows.len()];
        // SAFETY: `rows` and `out` have matching length `rows.len()`.
        let n = unsafe {
            (self.cm_outside_claude)(
                rows.as_ptr(),
                rows.len() as c_int,
                uid,
                protected_gid,
                out.as_mut_ptr(),
            )
        };
        if n < 0 || (n as usize) > rows.len() {
            return None;
        }
        out.truncate(n as usize);
        out.sort_unstable();
        Some(out)
    }

    /// Inspect connected network peers of all protected processes (`uid`, `60000 + uid`).
    pub fn peers(&self, uid: u32, protected_gid: u32, app_port: u16) -> Option<PeersSnapshot> {
        let rows = self.snapshot_processes()?;
        let mut totals = [0u32; 2];
        let mut processes = 0u32;
        let mut partial = 0u32;
        for row in &rows {
            if row.uid != uid
                || row.ruid != uid
                || row.gid != protected_gid
                || row.rgid != protected_gid
            {
                continue;
            }
            processes = processes.saturating_add(1);
            // SAFETY: `row` is valid and `totals` has 2 writable `u32` elements.
            let rc = unsafe { (self.cm_peers)(row as *const CmProcess, app_port, totals.as_mut_ptr()) };
            if rc != 0 {
                partial = partial.saturating_add(1);
            }
        }
        Some(PeersSnapshot {
            processes,
            gateway: totals[0],
            other: totals[1],
            partial,
        })
    }

    /// Check whether `pid` is alive under `(uid, gid)` with exact executable `path`.
    pub fn alive(&self, pid: u32, uid: u32, protected_gid: u32, expected_path: &Path) -> bool {
        let Ok(pid_i32) = i32::try_from(pid) else {
            return false;
        };
        if pid_i32 <= 0 {
            return false;
        }
        let Ok(c_path) = CString::new(expected_path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `c_path` is NUL-terminated.
        unsafe { (self.cm_alive)(pid_i32, uid, protected_gid, c_path.as_ptr()) == 1 }
    }

    /// Verify a TUN interface is `UP | RUNNING` and carries at least one expected IP.
    pub fn check_interface(&self, device: &str, expected_ips: &[String]) -> Result<(), String> {
        let c_dev = CString::new(device).map_err(|_| "TUN 设备名无效".to_string())?;
        let c_ips: Vec<CString> = expected_ips
            .iter()
            .filter_map(|cidr| cidr.split('/').next())
            .filter_map(|ip| CString::new(ip).ok())
            .collect();
        if c_ips.is_empty() {
            return Err("TUN 设备地址不匹配".to_string());
        }
        let ptrs: Vec<*const c_char> = c_ips.iter().map(|s| s.as_ptr()).collect();
        // SAFETY: all pointers remain valid for the duration of `cm_interface`.
        let status = unsafe { (self.cm_interface)(c_dev.as_ptr(), ptrs.as_ptr(), ptrs.len() as c_int) };
        match status {
            2 => Ok(()),
            0 => Err("TUN 设备未就绪".to_string()),
            s if s < 0 => Err("无法读取 TUN 设备状态".to_string()),
            _ => Err("TUN 设备地址不匹配".to_string()),
        }
    }

    /// Query verified microsecond process birth timestamp if `cm_process_birth` is exported.
    pub fn process_birth(
        &self,
        pid: u32,
        uid: u32,
        gid: u32,
        expected_path: Option<&Path>,
    ) -> Option<u64> {
        let func = self.cm_process_birth?;
        let pid_i32 = i32::try_from(pid).ok().filter(|&p| p > 0)?;
        let c_path = match expected_path {
            Some(p) => Some(CString::new(p.as_os_str().as_bytes()).ok()?),
            None => None,
        };
        let mut birth: u64 = 0;
        let ptr = c_path.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
        // SAFETY: `birth` is valid writable memory; `ptr` is null or valid NUL-terminated.
        let rc = unsafe { func(pid_i32, uid, gid, ptr, &mut birth) };
        if rc == 1 && birth > 0 {
            Some(birth)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Monotonic ExitBackoff, Observational DNS Monitor & External Failover View
// ---------------------------------------------------------------------------

const EXIT_BACKOFF_SOURCES: [&str; 3] = ["Mullvad", "Cloudflare (Claude)", "IPinfo"];

/// Sleep-safe (`CLOCK_MONOTONIC` integer ns) HTTP 429 exponential backoff tracker
/// for VPN exit providers (`Sources/vpn_check.py::ExitBackoff`, M-1 §8.2).
///
/// Schedule: `strikes = min(5, prev + 1)`, `delay_s = min(900, max(60 << (strikes - 1), retry_after))`.
#[derive(Debug, Default, Clone)]
pub struct ExitBackoff {
    /// `source -> (strikes, until_monotonic_ns)`.
    limited: BTreeMap<String, (u32, MonotonicNs)>,
}

impl ExitBackoff {
    pub fn new() -> Self {
        Self::default()
    }

    /// Return currently active cooldowns in whole remaining seconds (`until > now` strict `>`).
    ///
    /// Preserves prior `strikes` counts across expired cooldown windows (matching
    /// `Sources/vpn_check.py::ExitBackoff.schedule`) so consecutive HTTP 429s escalate
    /// `[60, 120, 240, 480, 900]` until a `verified_response` clears the source.
    pub fn schedule(&self, now_ns: MonotonicNs) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for (name, &(_, until)) in &self.limited {
            if until > now_ns {
                let rem_ns = until - now_ns;
                let secs = rem_ns.div_ceil(NS_PER_SEC).max(1);
                out.insert(name.clone(), secs);
            }
        }
        out
    }

    /// Observe `report.exit.diagnostics` from `cfc-checks vpn-serve`.
    pub fn observe(&mut self, now_ns: MonotonicNs, report: &Value) {
        let Some(diags) = report
            .get("exit")
            .and_then(|e| e.get("diagnostics"))
            .and_then(Value::as_array)
        else {
            return;
        };
        for item in diags {
            let Some(name) = item.get("source").and_then(Value::as_str) else {
                continue;
            };
            if !EXIT_BACKOFF_SOURCES.contains(&name) {
                continue;
            }
            let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
            let http = item.get("http").and_then(Value::as_u64);
            if kind == "http_status" && http == Some(429) {
                let prev_strikes = self.limited.get(name).map(|&(s, _)| s).unwrap_or(0);
                let strikes = (prev_strikes + 1).min(5);
                let exp_delay_s = 60u64.saturating_mul(1u64 << (strikes - 1));
                let retry_after_s = item
                    .get("retry_after")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let delay_s = exp_delay_s.max(retry_after_s).min(900);
                let until_ns = now_ns.saturating_add(delay_s.saturating_mul(NS_PER_SEC));
                self.limited.insert(name.to_string(), (strikes, until_ns));
            } else if kind == "verified_response" {
                self.limited.remove(name);
            }
        }
    }
}

/// Strictly validate a `cfc-checks vpn-serve` JSON report matching `Sources/vpn_check.py::validate_report`.
pub fn validate_vpn_report(report: &Value, expected_device: &str) -> Result<bool, String> {
    let obj = report
        .as_object()
        .ok_or_else(|| "检测协议无效".to_string())?;
    if obj.get("backend").and_then(Value::as_str) != Some("rust") {
        return Err("检测协议无效".into());
    }
    let ok = obj
        .get("ok")
        .and_then(Value::as_bool)
        .ok_or_else(|| "检测协议无效".to_string())?;
    let checks = obj
        .get("checks")
        .and_then(Value::as_array)
        .ok_or_else(|| "必检结果无效".to_string())?;
    if !checks.iter().all(Value::is_object) {
        return Err("必检结果无效".into());
    }
    let retryable_flag = obj.get("retryable").and_then(Value::as_bool);
    let expected_keys: BTreeSet<&str> = [
        if expected_device == APP_SCOPE {
            "scope"
        } else {
            "tun"
        },
        "dns",
        "api_route",
        "exit",
        "proxy",
    ]
    .into_iter()
    .collect();

    if ok || retryable_flag == Some(true) {
        if obj.get("device").and_then(Value::as_str) != Some(expected_device) {
            return Err("必检结果与当前网络设备不一致".into());
        }
        let actual_keys: BTreeSet<&str> = checks
            .iter()
            .filter_map(|c| c.get("key").and_then(Value::as_str))
            .collect();
        if checks.len() != 5 || actual_keys != expected_keys {
            return Err("五项必检结果不完整".into());
        }
        if ok {
            if retryable_flag != Some(false)
                || !checks
                    .iter()
                    .all(|c| c.get("ok").and_then(Value::as_bool) == Some(true))
            {
                return Err("五项必检未全部通过或重试标记冲突".into());
            }
            let exit = obj
                .get("exit")
                .and_then(Value::as_object)
                .ok_or_else(|| "出口明细缺失或与必检通过结果冲突".to_string())?;
            if exit.get("state").and_then(Value::as_str) != Some("safe")
                || exit.get("ok").and_then(Value::as_bool) != Some(true)
            {
                return Err("出口明细缺失或与必检通过结果冲突".into());
            }
            for key in ["ip", "country"] {
                let valid = exit
                    .get(key)
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if !valid {
                    return Err("出口明细缺失或与必检通过结果冲突".into());
                }
            }
            return Ok(false);
        }
        // `ok == false && retryable == true`: verify exact 4-pass + exit-unavailable predicate.
        let is_retryable = is_vpn_report_retryable(report);
        if !is_retryable {
            return Err("暂时失败分类无效".into());
        }
        return Ok(true);
    }

    Ok(false)
}

/// Exact Rust port of `Sources/vpn_check.py::retryable`.
pub fn is_vpn_report_retryable(report: &Value) -> bool {
    let Some(obj) = report.as_object() else {
        return false;
    };
    if obj.get("ok").and_then(Value::as_bool) != Some(false)
        || obj.get("retryable").and_then(Value::as_bool) != Some(true)
    {
        return false;
    }
    let Some(checks) = obj.get("checks").and_then(Value::as_array) else {
        return false;
    };
    if checks.len() != 5 {
        return false;
    }
    let keys: BTreeSet<&str> = checks
        .iter()
        .filter_map(|c| c.get("key").and_then(Value::as_str))
        .collect();
    let tun_set: BTreeSet<&str> = ["tun", "dns", "api_route", "exit", "proxy"]
        .into_iter()
        .collect();
    let scope_set: BTreeSet<&str> = ["scope", "dns", "api_route", "exit", "proxy"]
        .into_iter()
        .collect();
    if keys != tun_set && keys != scope_set {
        return false;
    }
    for c in checks {
        let Some(k) = c.get("key").and_then(Value::as_str) else {
            return false;
        };
        let Some(ok) = c.get("ok").and_then(Value::as_bool) else {
            return false;
        };
        if ok != (k != "exit") {
            return false;
        }
    }
    let Some(exit) = obj.get("exit").and_then(Value::as_object) else {
        return false;
    };
    exit.get("ok").and_then(Value::as_bool) == Some(false)
        && exit.get("state").and_then(Value::as_str) == Some("unavailable")
}

/// Exact Rust port of `Sources/failover.py::transport_failure` (§8.3 predicate #19).
pub fn is_vpn_transport_failure(report: &Value) -> bool {
    let Some(items) = report
        .get("exit")
        .and_then(|e| e.get("diagnostics"))
        .and_then(Value::as_array)
    else {
        return false;
    };
    let kinds: Vec<&str> = items
        .iter()
        .filter_map(|i| i.get("kind").and_then(Value::as_str))
        .collect();
    let transport_count = kinds
        .iter()
        .filter(|&&k| matches!(k, "timeout" | "connect_or_tls"))
        .count();
    transport_count >= 2
        && kinds
            .iter()
            .all(|&k| matches!(k, "timeout" | "connect_or_tls" | "rate_limited_skip"))
}

/// Pure-Rust port of `Sources/leak_monitor.py::dns_summary` (strictly rejects untrusted text).
pub fn summarize_resolver_sample(data: &Value) -> Result<(String, String, u8, u8, bool), String> {
    let obj = data.as_object().ok_or_else(|| "invalid resolver payload".to_string())?;
    let count = obj.get("count").and_then(Value::as_u64).ok_or("missing count")?;
    let sources = obj.get("sources").and_then(Value::as_u64).ok_or("missing sources")?;
    let unknown = obj.get("unknown").and_then(Value::as_bool).ok_or("missing unknown")?;
    let non_public = obj
        .get("non_public")
        .and_then(Value::as_bool)
        .ok_or("missing non_public")?;
    let countries_arr = obj
        .get("countries")
        .and_then(Value::as_array)
        .ok_or("missing countries")?;
    if count > 256 || sources > 4 || (sources > 0) != (count > 0) || countries_arr.len() > 256 {
        return Err("resolver counts out of bounds".into());
    }
    let mut countries = Vec::with_capacity(countries_arr.len());
    for item in countries_arr {
        let code = item.as_str().ok_or("non-string country")?;
        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err("invalid country code".into());
        }
        countries.push(code.to_string());
    }

    let has_cn = countries.iter().any(|c| c == "CN");
    let warning = non_public || has_cn;
    let (status, mut detail) = if count == 0 {
        ("unknown".to_string(), "未取得解析器样本".to_string())
    } else if warning {
        let mut parts = Vec::new();
        if has_cn {
            parts.push("观察到 CN 解析器");
        }
        if non_public {
            parts.push("返回非公网解析器地址");
        }
        ("warning".to_string(), parts.join(" · "))
    } else if countries.is_empty() || unknown {
        (
            "unknown".to_string(),
            format!("{count} 个解析器 · 归属未完全确认"),
        )
    } else {
        let shown: Vec<&str> = countries.iter().take(4).map(String::as_str).collect();
        let suffix = if countries.len() > 4 { " 等" } else { "" };
        let status = if sources == 4 { "sample" } else { "partial" };
        (
            status.to_string(),
            format!("{count} 个解析器 · {}{suffix}", shown.join("、")),
        )
    };
    detail.push_str(&format!(" · {sources}/4 项有样本"));
    Ok((status, detail, sources as u8, 4, warning))
}

/// Pure-Rust observational monitoring state (`Sources/leak_monitor.py::Monitor`).
#[derive(Debug, Default, Clone)]
struct LeakMonitorState {
    dns_generation: Option<u64>,
    dns_status: Option<String>,
    dns_detail: Option<String>,
    dns_checked_unix: Option<u64>,
    dns_retry: bool,
    busy: bool,
    requested: bool,
    next_due_ns: MonotonicNs,
    last_start_ns: Option<MonotonicNs>,
    peers: Option<(MonotonicNs, Option<PeersSnapshot>)>,
    exits_by_source: HashMap<String, String>,
    exit_change_unix: Option<u64>,
}

impl LeakMonitorState {
    fn note_exit(&mut self, report: &Value) {
        if report.get("ok").and_then(Value::as_bool) != Some(true) {
            return;
        }
        let Some(exit) = report.get("exit").and_then(Value::as_object) else {
            return;
        };
        let Some(source) = exit.get("source").and_then(Value::as_str) else {
            return;
        };
        let Some(ip) = exit.get("ip").and_then(Value::as_str) else {
            return;
        };
        if let Some(prev) = self.exits_by_source.get(source) {
            if prev != ip {
                self.exit_change_unix = Some(unix_now_secs());
            }
        }
        self.exits_by_source
            .insert(source.to_string(), ip.to_string());
    }

    fn snapshot(&self, now_ns: MonotonicNs, permitted: bool, generation: u64) -> Value {
        let peers_val = match self.peers {
            Some((ts, Some(snap)))
                if now_ns >= ts && now_ns - ts < 3 * PEER_MONITOR_INTERVAL_NS =>
            {
                serde_json::to_value(snap).unwrap_or(Value::Null)
            }
            _ => Value::Null,
        };
        if !permitted {
            return json!({
                "peers": peers_val,
                "exit_change": self.exit_change_unix,
                "busy": self.busy,
                "requested": self.requested,
                "state": "paused",
                "detail": "网关未放行 · 采样暂停",
            });
        }
        let fresh = self.dns_generation == Some(generation)
            && self.dns_status.is_some()
            && now_ns <= self.next_due_ns.saturating_add(15 * NS_PER_SEC);
        if !fresh {
            return json!({
                "peers": peers_val,
                "exit_change": self.exit_change_unix,
                "busy": self.busy,
                "requested": self.requested,
                "state": "pending",
                "detail": if self.busy { "正在采样" } else { "等待新样本" },
            });
        }
        json!({
            "peers": peers_val,
            "exit_change": self.exit_change_unix,
            "busy": self.busy,
            "requested": self.requested,
            "state": self.dns_status,
            "detail": self.dns_detail,
            "checked": self.dns_checked_unix,
            "retry": self.dns_retry,
        })
    }
}

/// Live external failover observation (pure Rust port of `Sources/failover.py::View`).
#[derive(Debug, Clone)]
struct ObservedFailoverView {
    group: String,
    fallback_group: String,
    members: Vec<String>,
    selected: String,
    active: String,
    test_url: String,
    digest_v2: String,
    isolated: bool,
    healthy_backups: usize,
    total_backups: usize,
}

impl ObservedFailoverView {
    fn automatic(&self) -> bool {
        self.selected == self.fallback_group
    }

    fn summary_map(&self) -> HashMap<String, String> {
        let mut map = HashMap::new();
        map.insert(
            "mode".to_string(),
            if self.automatic() {
                "自动切换".to_string()
            } else {
                "固定节点".to_string()
            },
        );
        if let Some(idx) = self.members.iter().position(|m| m == &self.active) {
            map.insert("active".to_string(), format!("节点 {}", idx + 1));
        }
        map
    }
}

mod external_route;
use external_route::poll_external_route_once;

/// Manual edits and enrollment require an entirely private group.
fn is_external_group_isolated(
    entry_group: &str,
    fallback_group: Option<&str>,
    proxies: &BTreeMap<String, ControllerProxyEntry>,
    listeners: &[Value],
    controller_mode: &str,
) -> bool {
    external_selector_is_private(entry_group, fallback_group, proxies, listeners, controller_mode, false)
}

fn external_selector_is_private(
    entry_group: &str,
    fallback_group: Option<&str>,
    proxies: &BTreeMap<String, ControllerProxyEntry>,
    listeners: &[Value],
    controller_mode: &str,
    restoring: bool,
) -> bool {
    if controller_mode != "global" || listeners.len() != 1 {
        return false;
    }
    if listeners[0].get("proxy").and_then(Value::as_str) != Some(entry_group) {
        return false;
    }
    let mut protected = HashSet::new();
    protected.insert(entry_group);
    if let Some(fb) = fallback_group {
        protected.insert(fb);
    }
    let Some(global_now) = proxies.get("GLOBAL").and_then(|g| g.now.as_deref()) else {
        return false;
    };
    if global_now == entry_group {
        return false;
    }
    let Some(glob_entry) = proxies.get(global_now) else {
        return false;
    };
    if Some(global_now) == fallback_group {
        if !restoring || !glob_entry.kind.eq_ignore_ascii_case("fallback") {
            return false;
        }
    } else if !glob_entry.all.is_empty() {
        return false;
    }
    for (name, p) in proxies {
        if let Some(ref dialer) = p.dialer_proxy {
            if protected.contains(dialer.as_str()) {
                return false;
            }
        }
        if name != "GLOBAL"
            && name != entry_group
            && p.all.iter().any(|m| protected.contains(m.as_str()))
        {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// 6. Service Configuration (`ServiceConfig`)
// ---------------------------------------------------------------------------

/// Configuration for starting [`GatewayService`].
#[derive(Clone)]
pub struct ServiceConfig {
    /// Support directory (`~/Library/Application Support/ClashForClaude` in production).
    pub support_dir: PathBuf,
    /// User home directory (for `SetupContext`, Verge config, and app lookup).
    pub home_dir: PathBuf,
    /// `Clash Monitor.app/Contents` path (for sibling binaries and `CMStatus.dylib`).
    pub app_contents_dir: PathBuf,
    /// Current user UID.
    pub uid: u32,
    /// Monotonic clock (`SystemMonotonicClock` in production, `VirtualClock` in tests).
    pub clock: Arc<dyn Clock>,
    /// `console-v2.sock` server configuration.
    pub console_config: ConsoleServerConfig,
    /// `proxy-panel.sock` server configuration.
    pub panel_config: ProxyPanelServerConfig,
    /// Bind restricted `proxy-panel.sock` (true in full macOS daemon & tests, false in portable `cm-core-serve`).
    pub enable_panel_server: bool,
    /// Accepted `helper.sock` peer authentication policy.
    pub helper_peer_policy: HelperPeerPolicy,
    /// Parent directory for one-shot `clash-monitor-<32hex>/helper.sock` rendezvous (`/private/tmp`).
    pub rendezvous_root: PathBuf,
    /// Optional explicit Listener 1A `<app_port>` override (`None` loads `gateway.json` or binds ephemeral `0`).
    pub override_app_port: Option<u16>,
    /// Optional explicit external Clash Verge Unix controller socket override.
    pub external_controller_socket: Option<PathBuf>,
    /// Optional explicit external `clash-verge.yaml` override.
    pub external_config_path: Option<PathBuf>,
    /// Optional override for `cfc-checks` binary path.
    pub checks_binary: Option<PathBuf>,
    /// Optional override for `cm-helper` binary path.
    pub helper_binary: Option<PathBuf>,
    /// Optional override for `CMStatus.dylib` path.
    pub cm_status_dylib: Option<PathBuf>,
    /// Optional override for Santa `/private/var` root (tests).
    pub santa_var_root: PathBuf,
    /// Optional override for `santactl` path (tests).
    pub santa_ctl_path: PathBuf,
    /// Optional Listener 1B allowlist override (defaults to bundled `targets.json`).
    pub internal_allowlist: Option<Arc<InternalAllowlist>>,
    /// Enable background probe supervisors (`cfc-checks`, external TUN/route watch, `CMStatus.dylib`).
    /// Enabled in production; disabled by default in [`ServiceConfig::for_tests`] so unit tests
    /// never touch live system processes, Clash Verge, or network.
    pub enable_background_supervisors: bool,
    /// Install POSIX `SIGTERM`/`SIGINT` handlers in [`GatewayService::run_until_shutdown`].
    pub install_signal_handlers: bool,
    /// Mirrors `--verify-isolation` flag from 0.6.2 `guard.py`.
    pub verify_isolation: bool,
    /// Whether M-1 Gate 1 DNS capture verification has been marked complete.
    pub dns_capture_verified: bool,
    /// Whether experimental built-in Mihomo mode opt-in is enabled.
    pub experimental_builtin_allowed: bool,
    /// Optional override for external upstream port (tests only; defaults to `7893`).
    pub external_upstream_port: u16,
    /// Optional override for managed upstream port (tests only; defaults to `17893`).
    pub managed_upstream_port: u16,
    /// Privileged helper launcher (`OsascriptPrivilegedLauncher` in production; mockable in tests).
    pub privileged_launcher: Arc<dyn PrivilegedLauncher>,
    /// macOS app/installer opener (`SystemAppOpener` in production; mockable in tests).
    pub app_opener: Arc<dyn AppOpener>,
    /// Claude Desktop bundle verifier (`MacosDesktopVerifier` in production; mockable in tests).
    pub desktop_verifier: Arc<dyn DesktopBundleVerifier>,
    /// Check host running unprotected target apps via `/bin/ps` before `launch` (true in prod, false in tests).
    pub check_host_running_targets: bool,
    /// Allow `kill(pid, 0)` non-zombie fallback in `is_target_alive` when `CMStatus.dylib` is absent (false in prod, true in tests).
    pub allow_unprivileged_pid_liveness: bool,
    /// Verify target app bundle presence on disk before invoking `cm-helper launch` (true in prod, false in tests).
    pub check_target_app_installed: bool,
    /// Milliseconds to wait after `cm-helper launch` before confirming child survival (700ms in prod, 50ms in tests).
    pub launch_settle_ms: u64,
    /// Milliseconds to wait before `confirm_desktop` promotes `pending -> current` (5000ms in prod, 50ms in tests).
    pub desktop_confirm_delay_ms: u64,
    /// Timeout waiting for replacement console's `console-ready` ack during `monitor-apply` (20000ms in prod, 1500ms in tests).
    pub handoff_confirm_timeout_ms: u64,
    /// Post-handshake heartbeat budget. The user prompt has its own shared deadline.
    pub helper_prepare_timeout_ms: u64,
    /// Optional override for installed Applications directory (defaults to `<home_dir>/Applications`).
    pub apps_dir_override: Option<PathBuf>,
    /// Optional override for release signers public key material (defaults to `BUNDLED_RELEASE_SIGNERS`).
    pub signers_override: Option<Vec<u8>>,
}

impl fmt::Debug for ServiceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceConfig")
            .field("support_dir", &self.support_dir)
            .field("uid", &self.uid)
            .field("rendezvous_root", &self.rendezvous_root)
            .field(
                "enable_background_supervisors",
                &self.enable_background_supervisors,
            )
            .field("verify_isolation", &self.verify_isolation)
            .finish()
    }
}

impl ServiceConfig {
    /// Construct production daemon configuration from the current environment and
    /// executable bundle location (`<bundle>/Contents/MacOS/cfc-gateway`).
    pub fn from_env(verify_isolation: bool) -> Result<Self, ServiceError> {
        let home_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| ServiceError::Io("HOME environment variable is missing".into()))?;
        let support_dir = home_dir.join("Library/Application Support/ClashForClaude");
        let self_exe = proc_pidpath_for_pid(std::process::id()).or_else(|_| {
            std::env::current_exe()
                .map_err(|e| ConsoleError::Io(format!("current_exe failed: {e}")))
        })?;
        let app_contents_dir = self_exe
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| home_dir.join("Applications/Clash Monitor.app/Contents"));
        let clock: Arc<dyn Clock> = Arc::new(SystemMonotonicClock::new());
        let mut console_config = ConsoleServerConfig::production()?;
        console_config.clock = Arc::clone(&clock);
        let panel_config = ProxyPanelServerConfig::production()?;
        let helper_peer_policy = HelperPeerPolicy::production()?;

        Ok(Self {
            support_dir,
            home_dir,
            app_contents_dir,
            uid: current_uid(),
            clock,
            console_config,
            panel_config,
            enable_panel_server: true,
            helper_peer_policy,
            rendezvous_root: PathBuf::from(DEFAULT_RENDEZVOUS_ROOT),
            override_app_port: None,
            external_controller_socket: None,
            external_config_path: None,
            checks_binary: None,
            helper_binary: None,
            cm_status_dylib: None,
            santa_var_root: PathBuf::from(SANTA_VAR_ROOT),
            santa_ctl_path: PathBuf::from(SANTA_CTL_PATH),
            internal_allowlist: None,
            enable_background_supervisors: true,
            install_signal_handlers: true,
            verify_isolation,
            dns_capture_verified: false,
            experimental_builtin_allowed: true,
            external_upstream_port: EXTERNAL_UPSTREAM_PORT,
            managed_upstream_port: MANAGED_UPSTREAM_PORT,
            privileged_launcher: Arc::new(OsascriptPrivilegedLauncher),
            app_opener: Arc::new(SystemAppOpener),
            desktop_verifier: Arc::new(MacosDesktopVerifier),
            check_host_running_targets: true,
            allow_unprivileged_pid_liveness: false,
            check_target_app_installed: true,
            launch_settle_ms: 700,
            desktop_confirm_delay_ms: 5_000,
            handoff_confirm_timeout_ms: 20_000,
            helper_prepare_timeout_ms: 4_000,
            apps_dir_override: None,
            signers_override: None,
        })
    }

    /// Construct an isolated, zero-side-effect configuration rooted in `temp_root`
    /// for in-memory unit & integration tests (never touches real user dirs,
    /// running apps, PF, or network).
    pub fn for_tests(temp_root: &Path) -> Result<Self, ServiceError> {
        let support_dir = temp_root.join("support");
        let home_dir = temp_root.join("home");
        let app_contents_dir = temp_root.join("app/Contents");
        let rendezvous_root = temp_root.join("tmp");
        let santa_var_root = temp_root.join("var");
        fs::create_dir_all(&home_dir)
            .map_err(|e| ServiceError::Io(format!("create test home dir: {e}")))?;
        fs::create_dir_all(&app_contents_dir)
            .map_err(|e| ServiceError::Io(format!("create test app dir: {e}")))?;
        fs::create_dir_all(&rendezvous_root)
            .map_err(|e| ServiceError::Io(format!("create test rendezvous root: {e}")))?;
        fs::create_dir_all(&santa_var_root)
            .map_err(|e| ServiceError::Io(format!("create test santa var root: {e}")))?;

        let clock: Arc<dyn Clock> = Arc::new(SystemMonotonicClock::new());
        let mut console_config = ConsoleServerConfig::for_tests()?;
        console_config.clock = Arc::clone(&clock);
        let panel_config = ProxyPanelServerConfig::for_tests()?;
        let helper_peer_policy = HelperPeerPolicy::allow_current_process_for_tests()?;

        Ok(Self {
            support_dir,
            home_dir,
            app_contents_dir,
            uid: current_uid(),
            clock,
            console_config,
            panel_config,
            enable_panel_server: true,
            helper_peer_policy,
            rendezvous_root,
            override_app_port: None,
            external_controller_socket: Some(temp_root.join("missing-verge-mihomo.sock")),
            external_config_path: None,
            checks_binary: None,
            helper_binary: None,
            cm_status_dylib: None,
            santa_var_root,
            santa_ctl_path: temp_root.join("missing-santactl"),
            internal_allowlist: None,
            enable_background_supervisors: false,
            install_signal_handlers: false,
            verify_isolation: false,
            dns_capture_verified: false,
            experimental_builtin_allowed: true,
            external_upstream_port: EXTERNAL_UPSTREAM_PORT,
            managed_upstream_port: MANAGED_UPSTREAM_PORT,
            privileged_launcher: Arc::new(OsascriptPrivilegedLauncher),
            app_opener: Arc::new(SystemAppOpener),
            desktop_verifier: Arc::new(MacosDesktopVerifier),
            check_host_running_targets: false,
            allow_unprivileged_pid_liveness: true,
            check_target_app_installed: false,
            launch_settle_ms: 50,
            desktop_confirm_delay_ms: 50,
            handoff_confirm_timeout_ms: 1_500,
            helper_prepare_timeout_ms: 4_000,
            apps_dir_override: None,
            signers_override: None,
        })
    }

    /// Construct a standalone portable `cm-core-serve` configuration rooted in
    /// `support_dir` with zero system PF/Santa/Mihomo mutations.
    pub fn for_portable_cm_core(support_dir: PathBuf) -> Result<Self, ServiceError> {
        fs::create_dir_all(&support_dir)
            .map_err(|e| ServiceError::Io(format!("create portable support dir: {e}")))?;
        let _ = fs::set_permissions(&support_dir, Permissions::from_mode(0o700));

        let home_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| support_dir.clone());
        let self_exe = proc_pidpath_for_pid(std::process::id()).or_else(|_| {
            std::env::current_exe()
                .map_err(|e| ConsoleError::Io(format!("current_exe failed: {e}")))
        })?;
        let app_contents_dir = self_exe
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| support_dir.clone());

        let mut allowed_execs = vec![self_exe.clone()];
        if let Ok(cli) = sibling_executable_path(SIBLING_CLI_BINARY) {
            if cli.exists() {
                allowed_execs.push(cli);
            }
        }
        if let Ok(ui) = sibling_executable_path(SIBLING_CONSOLE_BINARY) {
            if ui.exists() {
                allowed_execs.push(ui);
            }
        }

        let clock: Arc<dyn Clock> = Arc::new(SystemMonotonicClock::new());
        let mut console_config = ConsoleServerConfig::for_portable(allowed_execs);
        console_config.clock = Arc::clone(&clock);
        let panel_config = ProxyPanelServerConfig::for_tests()?;
        let helper_peer_policy = HelperPeerPolicy::allow_current_process_for_tests()?;

        let rendezvous_root = support_dir.join("rendezvous");
        let santa_var_root = support_dir.join("santa-disabled");
        fs::create_dir_all(&rendezvous_root)
            .map_err(|e| ServiceError::Io(format!("create portable rendezvous dir: {e}")))?;

        Ok(Self {
            support_dir: support_dir.clone(),
            home_dir,
            app_contents_dir,
            uid: current_uid(),
            clock,
            console_config,
            panel_config,
            enable_panel_server: false,
            helper_peer_policy,
            rendezvous_root,
            override_app_port: None,
            external_controller_socket: Some(support_dir.join("disabled-external.sock")),
            external_config_path: None,
            checks_binary: None,
            helper_binary: None,
            cm_status_dylib: None,
            santa_var_root,
            santa_ctl_path: support_dir.join("disabled-santactl"),
            internal_allowlist: None,
            enable_background_supervisors: false,
            install_signal_handlers: true,
            verify_isolation: false,
            dns_capture_verified: false,
            experimental_builtin_allowed: true,
            external_upstream_port: EXTERNAL_UPSTREAM_PORT,
            managed_upstream_port: MANAGED_UPSTREAM_PORT,
            privileged_launcher: Arc::new(OsascriptPrivilegedLauncher),
            app_opener: Arc::new(SystemAppOpener),
            desktop_verifier: Arc::new(MacosDesktopVerifier),
            check_host_running_targets: false,
            allow_unprivileged_pid_liveness: true,
            check_target_app_installed: false,
            launch_settle_ms: 50,
            desktop_confirm_delay_ms: 50,
            handoff_confirm_timeout_ms: 1_500,
            helper_prepare_timeout_ms: 4_000,
            apps_dir_override: None,
            signers_override: None,
        })
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.console_config.clock = Arc::clone(&clock);
        self.clock = clock;
        self
    }

    fn resolved_apps_dir(&self) -> PathBuf {
        self.apps_dir_override
            .clone()
            .unwrap_or_else(|| self.home_dir.join("Applications"))
    }

    fn resolved_signers(&self) -> &[u8] {
        self.signers_override
            .as_deref()
            .unwrap_or(BUNDLED_RELEASE_SIGNERS)
    }

    fn resolved_checks_binary(&self) -> PathBuf {
        self.checks_binary
            .clone()
            .unwrap_or_else(|| self.app_contents_dir.join("MacOS/cfc-checks"))
    }

    fn resolved_helper_binary(&self) -> PathBuf {
        self.helper_binary
            .clone()
            .unwrap_or_else(|| self.app_contents_dir.join("MacOS/cm-helper"))
    }

    fn resolved_cm_status_dylib(&self) -> PathBuf {
        self.cm_status_dylib
            .clone()
            .unwrap_or_else(|| self.app_contents_dir.join("Frameworks/CMStatus.dylib"))
    }

    fn resolved_external_config_path(&self) -> PathBuf {
        self.external_config_path.clone().unwrap_or_else(|| {
            self.home_dir.join(
                "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
            )
        })
    }

    fn find_external_controller_socket(&self) -> Option<PathBuf> {
        if let Some(ref custom) = self.external_controller_socket {
            return if custom.exists() {
                Some(custom.clone())
            } else {
                None
            };
        }
        let candidates = [
            PathBuf::from(format!(
                "/var/run/clash-verge-service/users/{}/verge-mihomo.sock",
                self.uid
            )),
            std::env::temp_dir().join("verge-mihomo.sock"),
        ];
        candidates.into_iter().find(|p| p.exists())
    }
}

// ---------------------------------------------------------------------------
// 7. Shared Gateway State & `PolicyEngine` <-> `Gate` Synchronization
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CachedDelayEntry {
    delay_ms: Option<u64>,
    state: String,
    probed_at_unix_secs: Option<u64>,
}

struct LastValidAudit {
    checked_ns: MonotonicNs,
    count: i64,
    santa_ok: Option<bool>,
}

struct CachedManagedFailoverInfo {
    digest_v2: String,
    group: Option<String>,
    fallback_group: Option<String>,
    members: Vec<String>,
    test_url: Option<String>,
}

struct ServiceState {
    mode: ProxyMode,
    policy: PolicyEngine,
    /// Monotonic generation floor so explicit mode switches / mutations NEVER
    /// reuse or regress a prior generation counter.
    generation_base: u64,
    groups_revision: u64,
    selection_mode: ProxySelectionMode,
    selected_group: Option<String>,
    selected_leaf: Option<String>,
    selected_protocol: Option<String>,

    // Preview & persistence caches (disk I/O runs outside `state` RwLock!)
    preview_store: PreviewStore,
    cached_config_status: SnapshotStatus,
    cached_external_pin: Option<String>,
    cached_managed_pin: Option<String>,
    cached_managed_failover: Option<CachedManagedFailoverInfo>,
    restart_backoff: RestartBackoff,
    release_schedule: ReleaseCheckSchedule,

    // Live helper / audit / mihomo observations
    last_valid_audit: Option<LastValidAudit>,
    santa_required: bool,
    santa_json: Value,
    claude_updates: Option<Value>,
    mihomo_hb: Option<HelperMihomoHeartbeat>,
    managed_credentials: Option<Arc<ProxyCredentials>>,
    active_route_key: Option<String>,
    route_view: Option<ObservedFailoverView>,
    route_note: String,
    rechecking_pool: bool,
    last_recheck_unix: Option<u64>,
    next_recheck_ns: MonotonicNs,

    // Probe telemetry & observational monitoring
    latency_ms: u64,
    vpn_result: Value,
    exit_backoff: ExitBackoff,
    leak_monitor: LeakMonitorState,
    outside_claude: Option<Vec<u32>>,
    delay_cache: HashMap<String, CachedDelayEntry>,

    // Protected child apps & `claude-guard` channels
    children_pids: HashMap<String, u32>,
    pinned_code_pid: Option<u32>,
    code_pid: Option<u32>,
    code_launchers: HashSet<u32>,
    code_sessions: usize,
    code_entry: String,

    // Update & handoff tracking
    auto_upgrade: bool,
    desktop_update: Value,
    monitor_update: Value,
    monitor_latest: Option<String>,
    santa_latest: Option<String>,
    pending_desktop_latest: Option<(String, String)>,
    runtime_handoff: Value,
    handoff_confirm_active: bool,
    setup_configured: bool,
    verify_isolation: bool,
}

impl ServiceState {
    // Background probes and helper preflight failures must refer to the same route.
    fn probe_route_key(&self) -> String {
        self.active_route_key.clone()
            .or_else(|| self.policy.managed_epoch().map(ToOwned::to_owned))
            .unwrap_or_else(|| "default".to_string())
    }

    fn effective_generation(&self) -> u64 {
        self.generation_base.saturating_add(self.policy.generation())
    }

    fn current_upstream_port(&self, cfg: &ServiceConfig) -> u16 {
        match self.mode {
            ProxyMode::ExternalTun => cfg.external_upstream_port,
            ProxyMode::BuiltinAppOnly => cfg.managed_upstream_port,
        }
    }

    fn managed_live_status(&self) -> Option<ManagedProxyLiveStatus> {
        self.mihomo_hb.as_ref().map(|m| ManagedProxyLiveStatus {
            controller_ok: m.active && m.listener_owned,
            route_ok: m.active
                && m.listener_owned
                && m.tun_disabled
                && m.mode_global
                && m.route_epoch.is_some(),
        })
    }

    /// Force a fail-closed path revocation across `PolicyEngine`, guaranteeing
    /// `effective_generation()` strictly advances by at least 1 even if the
    /// policy was already in `Blocked` state.
    fn revoke_and_bump_generation(&mut self, now_ns: MonotonicNs, reason: &str) -> u64 {
        let before = self.effective_generation();
        let _ = self.policy.step_ns(
            now_ns,
            Event::RouteChange {
                route_key: None,
                digest_changed: true,
                automatic: false,
                reason: Some(reason.to_string()),
            },
        );
        self.active_route_key = None;
        if self.effective_generation() <= before {
            self.generation_base = self.generation_base.saturating_add(1);
        }
        self.effective_generation()
    }

    /// Rebuild `PolicyEngine` (e.g. on mode switch or `route_pin` enrollment/revocation)
    /// while preserving `manual`, advancing `effective_generation` strictly monotonically,
    /// and optionally preserving a still-valid audit lease when only `route_pin` changed.
    fn rebuild_policy_fail_closed(
        &mut self,
        now_ns: MonotonicNs,
        new_mode: ProxyMode,
        new_route_pin: Option<String>,
        preserve_audit_if_fresh: bool,
        cfg: &ServiceConfig,
    ) -> u64 {
        let next_floor = self.effective_generation().saturating_add(1);
        let manual = self.policy.manual();

        let mut pcfg = PolicyConfig::for_mode(new_mode.to_policy_mode());
        pcfg.upstream_port = Some(match new_mode {
            ProxyMode::ExternalTun => cfg.external_upstream_port,
            ProxyMode::BuiltinAppOnly => cfg.managed_upstream_port,
        });
        pcfg.manual_at_startup = manual;
        pcfg.santa_required = self.santa_required;
        pcfg.route_pin = new_route_pin;
        pcfg.strict_vpn_fencing = true;

        let mut new_engine = PolicyEngine::new(pcfg);
        if preserve_audit_if_fresh {
            if let Some(ref last) = self.last_valid_audit {
                if now_ns >= last.checked_ns && now_ns - last.checked_ns < AUDIT_LEASE_NS {
                    // Re-seed ONLY the unexpired audit timestamp; `ready`, `tun_ok`,
                    // `vpn_ok`, and `good` remain strictly false/0 (fail-closed!).
                    let _ = new_engine.step_ns(
                        now_ns,
                        Event::AuditSample {
                            ok: true,
                            checked: ns_to_secs_f64(last.checked_ns),
                            count: last.count,
                            recheck_ps: false,
                            reason: None,
                            channel_closed: false,
                            santa_ok: last.santa_ok,
                        },
                    );
                }
            }
        } else {
            self.last_valid_audit = None;
            self.mihomo_hb = None;
        }

        self.mode = new_mode;
        self.policy = new_engine;
        self.generation_base = next_floor;
        self.active_route_key = None;
        self.effective_generation()
    }
}

/// Synchronize [`Gate`]'s linearizable revocation fence with [`PolicyEngine`]'s
/// current decision at `now_ns`.
///
/// Lock discipline: acquires ONLY synchronous `Gate` methods (never awaits).
fn sync_gate_from_policy(policy: &PolicyEngine, gate: &Gate, now_ns: MonotonicNs) {
    let snap = policy.snapshot_ns(now_ns);
    if policy.closed() {
        gate.close(snap.reason);
        return;
    }
    if snap.permitted {
        let valid_until_ns = policy
            .next_deadline_ns()
            .unwrap_or_else(|| now_ns.saturating_add(TUN_LEASE_NS));
        if gate.phase() == FencePhase::AuditPaused {
            if !gate.resume_audit_pause(Some(valid_until_ns)) {
                gate.block(snap.reason);
            }
        } else if !gate.permit(valid_until_ns, snap.reason.clone()) {
            gate.block(snap.reason);
        }
    } else if snap.audit_paused {
        if let Some(dl) = policy.audit_pause_deadline_ns() {
            if gate.phase() == FencePhase::Permitted {
                if gate.enter_audit_pause(dl, snap.reason.clone()).is_none() {
                    gate.block(snap.reason);
                }
            }
        } else {
            gate.block(snap.reason);
        }
    } else if gate.phase() != FencePhase::Blocked {
        gate.block(snap.reason);
    }
}

// ---------------------------------------------------------------------------
// 8. `GatewayBackend`: Full `ConsoleBackend` Implementation
// ---------------------------------------------------------------------------

/// Shared service backend implementing [`ConsoleBackend`] for both
/// `console-v2.sock` and restricted `proxy-panel.sock`.
pub struct GatewayBackend {
    config: ServiceConfig,
    app_port: u16,
    internal_port: u16,
    blocked_port: u16,
    clock: Arc<dyn Clock>,
    gate: Arc<Gate>,
    traffic_monitor: Arc<TrafficMonitor>,
    cm_core: Arc<CmCoreManager>,
    slot_manager: Arc<SlotManager>,
    ip_hygiene: Arc<Mutex<IpHygieneLedger>>,
    ip_hygiene_path: PathBuf,
    anti_location_shield: Arc<AntiLocationShield>,
    egress_pin_path: PathBuf,
    global_egress_pin: RwLock<Option<EgressPinPolicy>>,
    internal_tokens: Arc<InternalScopeTokens>,
    delay_limiter: DelayLimiter,
    native_status: Option<Arc<NativeDarwinStatus>>,
    state: RwLock<ServiceState>,
    /// Serializes disk config/mode/pin mutations OUTSIDE `state` RwLock so APFS
    /// `fsync` latency never stalls `0x03 Heartbeat` or fail-closed revocations.
    config_io_lock: AsyncMutex<()>,
    /// Serializes `<support_dir>/manual-block` disk marker updates with in-memory
    /// `PolicyEngine` state across concurrent `console-v2.sock` and `proxy-panel.sock` callers.
    manual_block_lock: Mutex<()>,
    helper: AsyncMutex<Option<Arc<HelperClient>>>,
    authorize_lock: AsyncMutex<()>,
    active_helper_session_id: AtomicU64,
    next_helper_session_id: AtomicU64,
    vpn_wake: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    console_events_tx: mpsc::Sender<ConsoleEvent>,
    self_weak: OnceLock<Weak<GatewayBackend>>,
    updater_cancel: Arc<AtomicBool>,
    updater_busy: Arc<AtomicBool>,
    handoff_confirm_tx: Mutex<Option<(String, oneshot::Sender<String>)>>,
}

fn empty_snapshot_status() -> SnapshotStatus {
    SnapshotStatus {
        active: None,
        rollback_available: false,
        previous: None,
    }
}

/// Live route admission probe wired into [`Gate`]'s zero-cache [`RouteAdmissionCoalescer`]
/// (§9.4), replacing any static stub with live policy/controller/managed-core checks.
struct LiveServiceRouteProbe {
    backend: Arc<OnceLock<Weak<GatewayBackend>>>,
}

impl RouteProbe for LiveServiceRouteProbe {
    fn check_route(&self) -> BoxRouteProbeFuture {
        let backend_weak = self.backend.get().cloned();
        Box::pin(async move {
            let Some(backend) = backend_weak.and_then(|w| w.upgrade()) else {
                return AdmissionVerdict::Rejected {
                    reason: "gateway service shutting down".to_string(),
                    detail: "backend dropped".to_string(),
                };
            };
            let now_ns = backend.clock.now_ns();
            let (mode, permitted, tun_current, reason, active_route_key, mihomo_ready, has_creds) = {
                let st = backend.state.read().unwrap_or_else(|e| e.into_inner());
                let snap = st.policy.snapshot_ns(now_ns);
                let mihomo_ready = st.mihomo_hb.as_ref().is_some_and(|m| {
                    m.active
                        && m.listener_owned
                        && m.tun_disabled
                        && m.mode_global
                        && m.route_epoch.is_some()
                });
                let rk = match st.mode {
                    ProxyMode::ExternalTun => st.active_route_key.clone(),
                    ProxyMode::BuiltinAppOnly => {
                        st.mihomo_hb.as_ref().and_then(|m| m.route_epoch.clone())
                    }
                };
                (
                    st.mode,
                    snap.permitted,
                    snap.tun_current,
                    snap.reason,
                    rk,
                    mihomo_ready,
                    st.managed_credentials.is_some(),
                )
            };

            if !permitted {
                return AdmissionVerdict::Rejected {
                    detail: reason.clone(),
                    reason,
                };
            }

            match mode {
                ProxyMode::BuiltinAppOnly => {
                    if backend.cm_core.is_configured() {
                        if !tun_current {
                            let msg = "自研 Rust 安全内核状态未确认".to_string();
                            return AdmissionVerdict::Rejected {
                                detail: msg.clone(),
                                reason: msg,
                            };
                        }
                        let node_label = backend
                            .cm_core
                            .active_node_name()
                            .unwrap_or_else(|| "cm-core".to_string());
                        return AdmissionVerdict::Admitted {
                            route_key: format!("cm-core:{node_label}"),
                        };
                    }
                    if !tun_current || !mihomo_ready || !has_creds {
                        let msg = "内置 Mihomo 未处于已认证 GLOBAL 监听态".to_string();
                        return AdmissionVerdict::Rejected {
                            detail: msg.clone(),
                            reason: msg,
                        };
                    }
                    let Some(route_key) = active_route_key else {
                        let msg = "内置 Mihomo 缺少有效 route_epoch".to_string();
                        return AdmissionVerdict::Rejected {
                            detail: msg.clone(),
                            reason: msg,
                        };
                    };
                    AdmissionVerdict::Admitted { route_key }
                }
                ProxyMode::ExternalTun => {
                    if !tun_current {
                        let msg = "外部 Clash TUN 状态未确认".to_string();
                        return AdmissionVerdict::Rejected {
                            detail: msg.clone(),
                            reason: msg,
                        };
                    }
                    if backend.config.enable_background_supervisors
                        || backend.config.find_external_controller_socket().is_some()
                        || active_route_key.is_some()
                    {
                        external_route::admission(&backend, active_route_key).await
                    } else {
                        // Explicitly offline test harness without a live controller.
                        AdmissionVerdict::Admitted { route_key: "external-tun".to_string() }
                    }
                }
            }
        })
    }
}

fn slot_config_from_summary(s: &crate::slots::SlotSummary) -> SlotConfig {
    SlotConfig {
        slot_id: s.slot_id.clone(),
        name: s.name.clone(),
        tier: s.tier,
        listen_port: s.configured_port,
        node_or_chain_id: s.node_or_chain_id.clone(),
        policy_pack_id: s.policy_pack_id.clone(),
        egress_pin: s.egress_pin.clone(),
        anti_location_level: s.anti_location_level,
        require_proxy_auth: s.require_proxy_auth,
        allow_browser_profile_hint: s.allow_browser_profile_hint.clone(),
        protected_gid: s.protected_gid,
    }
}

struct ZeroizingSlotAuth {
    username: String,
    password: String,
}

impl Drop for ZeroizingSlotAuth {
    fn drop(&mut self) {
        crate::layer2::volatile_zeroize_string(&mut self.username);
        crate::layer2::volatile_zeroize_string(&mut self.password);
    }
}

/// Load a single slot's persisted proxy auth credentials from `<support_dir>/managed/slots.json`
/// (`O_NOFOLLOW`, regular-file & size cap, volatile-zeroized buffer) exclusively for passing
/// `proxy_auth` over stdin to local `cfc-checks geo-drift`.
fn load_slot_proxy_auth_for_probe(
    support_dir: &Path,
    slot_id: &str,
) -> Result<Option<ZeroizingSlotAuth>, String> {
    let path = support_dir.join("managed").join(crate::slots::SLOTS_FILE);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err("refusing symlink at managed/slots.json".to_string());
        }
    }
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("open managed/slots.json failed: {e}")),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("stat managed/slots.json failed: {e}"))?;
    if !meta.file_type().is_file() || meta.size() > crate::slots::MAX_SLOTS_FILE_BYTES as u64 {
        return Err("managed/slots.json invalid or oversized".to_string());
    }
    let mut raw = ZeroizingBuf::with_capacity(meta.size() as usize);
    file.take((crate::slots::MAX_SLOTS_FILE_BYTES as u64) + 1)
        .read_to_end(raw.as_mut_vec_for_drain())
        .map_err(|e| format!("read managed/slots.json failed: {e}"))?;
    if raw.as_slice().len() > crate::slots::MAX_SLOTS_FILE_BYTES {
        return Err("managed/slots.json exceeds size cap".to_string());
    }
    #[derive(Deserialize)]
    struct CredWire {
        username: String,
        password: String,
    }
    impl Drop for CredWire {
        fn drop(&mut self) {
            crate::layer2::volatile_zeroize_string(&mut self.username);
            crate::layer2::volatile_zeroize_string(&mut self.password);
        }
    }
    #[derive(Deserialize)]
    struct CfgWire {
        slot_id: String,
    }
    #[derive(Deserialize)]
    struct EntryWire {
        config: CfgWire,
        credential: Option<CredWire>,
    }
    #[derive(Deserialize)]
    struct FileWire {
        slots: Vec<EntryWire>,
    }
    let mut parsed: FileWire = serde_json::from_slice(raw.as_slice())
        .map_err(|e| format!("parse managed/slots.json failed: {e}"))?;
    for entry in &mut parsed.slots {
        if entry.config.slot_id == slot_id {
            if let Some(mut cred) = entry.credential.take() {
                let username = std::mem::take(&mut cred.username);
                let password = std::mem::take(&mut cred.password);
                return Ok(Some(ZeroizingSlotAuth { username, password }));
            }
            return Ok(None);
        }
    }
    Ok(None)
}

fn validate_probe_gateway_port(port: u16) -> Result<(), String> {
    if port < 1024 || port == EXTERNAL_UPSTREAM_PORT || port == MANAGED_UPSTREAM_PORT {
        return Err(format!(
            "invalid proxy_port {port}: must be >= 1024 and not collide with upstream ports ({EXTERNAL_UPSTREAM_PORT}/{MANAGED_UPSTREAM_PORT})"
        ));
    }
    Ok(())
}

async fn run_checks_geo_drift(
    checks_bin: &Path,
    proxy_port: u16,
    expected_country: Option<&str>,
    slot_auth: Option<ZeroizingSlotAuth>,
) -> Result<Value, String> {
    validate_probe_gateway_port(proxy_port)?;
    let mut cmd = Command::new(checks_bin);
    cmd.arg("geo-drift")
        .arg("--port")
        .arg(proxy_port.to_string());
    if let Some(cc) = expected_country.map(str::trim).filter(|s| !s.is_empty()) {
        if cc.len() > 16 || !cc.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("invalid expected_country parameter".to_string());
        }
        cmd.arg("--expected-country").arg(cc);
    }
    let has_stdin_auth = slot_auth.is_some();
    cmd.stdin(if has_stdin_auth {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn cfc-checks geo-drift: {e}"))?;

    if let Some(auth) = slot_auth {
        if let Some(mut stdin) = child.stdin.take() {
            let mut vec = serde_json::to_vec(&json!({
                "proxy_auth": {
                    "user": auth.username,
                    "pass": auth.password,
                }
            }))
            .map_err(|e| format!("serialize geo-drift stdin auth failed: {e}"))?;
            vec.push(b'\n');
            let stdin_json = ZeroizingBuf::from_vec_min_capacity(vec, 0);
            let _ = stdin.write_all(stdin_json.as_slice()).await;
            let _ = stdin.shutdown().await;
            drop(stdin_json);
        }
        drop(auth);
    }

    let output = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .map_err(|_| "cfc-checks geo-drift timed out after 15s".to_string())?
        .map_err(|e| format!("cfc-checks geo-drift failed: {e}"))?;

    if output.stdout.len() > 64 * 1024 {
        return Err("cfc-checks geo-drift output exceeded 64 KiB cap".to_string());
    }
    let trimmed = std::str::from_utf8(&output.stdout)
        .map_err(|_| "cfc-checks geo-drift returned non-UTF-8 output".to_string())?
        .trim();
    if trimmed.is_empty() {
        let code = output.status.code().unwrap_or(-1);
        return Err(format!(
            "cfc-checks geo-drift exited with status {code} and empty output"
        ));
    }
    serde_json::from_str::<Value>(trimmed)
        .map_err(|e| format!("invalid JSON from cfc-checks geo-drift: {e}"))
}

fn hygiene_observation_from_geo_drift_report(report: &Value, now_ms: u64) -> HygieneObservation {
    let mut obs = HygieneObservation {
        ip: report
            .get("egress_ip")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        country: report
            .get("consensus_country")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        google_observed_country: report
            .get("google_observed_country")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        google_domain_redirect: report
            .get("google_domain_redirect")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        observed_at_unix_ms: now_ms,
        source: "cfc-checks:geo-drift".to_string(),
        ..HygieneObservation::default()
    };

    let mut ingest_source = |name: &str, src: &Value| {
        let lower = name.to_ascii_lowercase();
        let cc = src
            .get("country")
            .or_else(|| src.get("cc"))
            .and_then(Value::as_str)
            .map(ToString::to_string);
        if lower.contains("cloudflare") && obs.cloudflare_country.is_none() {
            obs.cloudflare_country = cc;
        } else if lower.contains("ipinfo") && obs.ipinfo_country.is_none() {
            obs.ipinfo_country = cc;
        } else if lower.contains("mullvad") && obs.mullvad_country.is_none() {
            obs.mullvad_country = cc;
        }
    };

    // Primary schema emitted by `checks-rs/src/geo_drift.rs`: `"sources": { "Cloudflare": {...}, ... }`.
    if let Some(obj) = report.get("sources").and_then(Value::as_object) {
        for (name, src) in obj {
            ingest_source(name, src);
        }
    } else if let Some(sources) = report.get("sources").and_then(Value::as_array) {
        // Fallback for array-shaped reports.
        for src in sources {
            let name = src
                .get("source")
                .or_else(|| src.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            ingest_source(name, src);
        }
    }
    obs
}

impl GatewayBackend {
    fn extract_node_exit_ip(&self, node_or_chain_id: Option<&str>) -> Option<String> {
        let profile = self.cm_core.profile()?;
        let node = match node_or_chain_id {
            Some(name) => profile.nodes.iter().find(|n| n.name() == name)?,
            None => profile.selected_node()?,
        };
        let server = match node {
            CoreNodeConfig::CmTunnel(n) => n.server.as_str(),
            CoreNodeConfig::VlessTls(n) => n.server.as_str(),
            CoreNodeConfig::Hysteria2(n) => n.server.as_str(),
            CoreNodeConfig::Tuic(n) => n.server.as_str(),
            CoreNodeConfig::Vmess(n) => n.server.as_str(),
            CoreNodeConfig::Shadowsocks(n) => n.server.as_str(),
            CoreNodeConfig::TrojanTls(n) => n.server.as_str(),
            CoreNodeConfig::Socks5Tls(n) => n.server.as_str(),
            CoreNodeConfig::Socks5(n) => n.server.as_str(),
            CoreNodeConfig::HttpProxy(n) => n.server.as_str(),
            CoreNodeConfig::Chain(c) => c.hops.last()?.server(),
        };
        if server.parse::<std::net::IpAddr>().is_ok() {
            Some(server.to_string())
        } else {
            None
        }
    }

    fn collect_slot_candidate_ips(
        &self,
        cfg: &SlotConfig,
        explicit_ip: Option<&str>,
    ) -> Vec<String> {
        let mut out = Vec::new();
        let mut push_unique = |raw: &str| {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        };
        if let Some(ip) = explicit_ip {
            push_unique(ip);
        }
        if let Some(ref pin) = cfg.egress_pin {
            for ip in &pin.exact_ips {
                push_unique(ip);
            }
        }
        if let Some(exit_ip) = self.extract_node_exit_ip(cfg.node_or_chain_id.as_deref()) {
            push_unique(&exit_ip);
        }
        out
    }

    fn validate_slot_ip_hygiene(
        &self,
        tier: SlotTier,
        candidate_ips: &[String],
        require_verified_for_high_risk: bool,
    ) -> Result<IpHealthState, ConsoleRpcError> {
        let ledger = self.ip_hygiene.lock().unwrap_or_else(|e| e.into_inner());
        if candidate_ips.is_empty() {
            if require_verified_for_high_risk {
                enforce_tier_health_check(tier, IpHealthState::Unverified)
                    .map_err(ConsoleRpcError::invalid_node)?;
            }
            return Ok(IpHealthState::Unverified);
        }
        let mut resolved_state = IpHealthState::Healthy;
        for ip in candidate_ips {
            ledger
                .can_bind_to_slot_tier(ip, tier)
                .map_err(ConsoleRpcError::invalid_node)?;
            let state = ledger
                .state_of(ip)
                .map_err(ConsoleRpcError::invalid_node)?;
            enforce_tier_health_check(tier, state).map_err(ConsoleRpcError::invalid_node)?;
            if state != IpHealthState::Healthy {
                resolved_state = state;
            }
        }
        Ok(resolved_state)
    }

    fn sync_slot_traffic_policy(
        &self,
        slot_id: &str,
        policy_pack_id: &str,
        anti_location_level: crate::slots::AntiLocationLevel,
    ) -> Result<(), ConsoleRpcError> {
        let pack = get_policy_pack(policy_pack_id).ok_or_else(|| {
            ConsoleRpcError::invalid_node(format!(
                "unknown policy_pack_id '{policy_pack_id}': refusing fail-open fallback"
            ))
        })?;
        if let Some(mon) = self.slot_manager.slot_traffic_monitor(slot_id) {
            let intercept_level: crate::intercept::AntiLocationLevel = anti_location_level.into();
            // Never overwrite a custom policy applied via `policy_packs.apply` with
            // the empty `custom` Observe placeholder!
            if pack.builtin {
                mon.apply_policy_pack_json(&pack.to_traffic_policy_json())
                    .map_err(ConsoleRpcError::invalid_node)?;
            }
            mon.set_anti_location_level(intercept_level)
                .map_err(ConsoleRpcError::invalid_node)?;
        }
        Ok(())
    }

    fn resolve_traffic_monitor(
        &self,
        slot_id: Option<&str>,
    ) -> Result<Arc<TrafficMonitor>, ConsoleRpcError> {
        match slot_id {
            Some(id) => self.slot_manager.slot_traffic_monitor(id).ok_or_else(|| {
                ConsoleRpcError::invalid_node(format!("slot '{id}' not found"))
            }),
            None => Ok(Arc::clone(&self.traffic_monitor)),
        }
    }

    fn mutate_ip_hygiene_and_save<F, T>(&self, mutate: F) -> Result<T, ConsoleRpcError>
    where
        F: FnOnce(&mut IpHygieneLedger) -> Result<T, String>,
    {
        let mut ledger = self.ip_hygiene.lock().unwrap_or_else(|e| e.into_inner());
        let backup = ledger.clone();
        let val = mutate(&mut ledger).map_err(ConsoleRpcError::invalid_node)?;
        if let Err(e) = ledger.save_atomic(&self.ip_hygiene_path) {
            *ledger = backup;
            return Err(ConsoleRpcError::helper_rejected(e));
        }
        Ok(val)
    }

    /// Current canonical generation counter (`generation_base + policy.generation()`).
    pub fn current_generation(&self) -> u64 {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .effective_generation()
    }

    /// Active explicit proxy mode (`ExternalTun` or `BuiltinAppOnly`).
    pub fn current_mode(&self) -> ProxyMode {
        self.state.read().unwrap_or_else(|e| e.into_inner()).mode
    }

    /// Borrow Listener 1A's shared linearizable [`Gate`].
    pub fn gate(&self) -> &Arc<Gate> {
        &self.gate
    }

    /// Borrow the monotonic clock.
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Listener 1A persisted loopback port.
    pub const fn app_port(&self) -> u16 {
        self.app_port
    }

    /// Listener 1B ephemeral memory-only loopback port.
    pub const fn internal_port(&self) -> u16 {
        self.internal_port
    }

    /// Blocked sink port passed to `cm-helper prepare --blocked-port`.
    pub const fn blocked_port(&self) -> u16 {
        self.blocked_port
    }

    /// Pin the expected protected `claude-guard` launcher PID spawned by `cm-helper _code`.
    pub fn set_pinned_code_pid(&self, pid: Option<u32>) {
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.pinned_code_pid = pid;
        if let Some(expected) = pid {
            if st.code_pid.is_some_and(|cur| cur != expected) {
                st.code_pid = None;
            }
        }
    }

    fn allocate_helper_session_id(&self) -> u64 {
        self.next_helper_session_id.fetch_add(1, Ordering::AcqRel)
    }

    fn ingest_helper_heartbeat_for_session(&self, session_id: u64, hb: HelperHeartbeat) {
        if self.active_helper_session_id.load(Ordering::Acquire) != session_id {
            return;
        }
        self.ingest_helper_heartbeat(hb);
    }

    fn on_helper_disconnected_for_session(&self, session_id: u64, reason: String) {
        if self.active_helper_session_id.load(Ordering::Acquire) != session_id {
            return;
        }
        self.on_helper_disconnected(reason);
    }

    /// Apply a priority `0x03 Heartbeat` frame from `cm-helper` directly into
    /// [`PolicyEngine`] + [`Gate`] (zero queuing behind RPCs!).
    pub fn ingest_helper_heartbeat(&self, hb: HelperHeartbeat) {
        let now_ns = self.clock.now_ns();
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());

        if let Some(ref santa) = hb.santa {
            st.santa_json = santa.clone();
            st.santa_required = true;
        }
        if hb.updates != st.claude_updates {
            st.claude_updates = hb.updates.clone();
        }
        let santa_ok = hb
            .santa
            .as_ref()
            .and_then(|v| v.get("ok"))
            .and_then(Value::as_bool);

        // Enforce strict integer-nanosecond freshness BEFORE converting for PolicyEngine.
        let timestamp_fresh = hb.checked_monotonic_ns > 0
            && now_ns >= hb.checked_monotonic_ns
            && (now_ns - hb.checked_monotonic_ns) < AUDIT_LEASE_NS;
        let audit_ok = hb.ok && hb.pf_ok && timestamp_fresh;
        let in_recheck_ps = hb.recheck_ps && timestamp_fresh && hb.pf_ok;
        let checked_f64 = if timestamp_fresh {
            ns_to_secs_f64(hb.checked_monotonic_ns)
        } else {
            0.0
        };
        let reason = if !timestamp_fresh {
            Some("cm-helper 心跳时间戳过期或异常".to_string())
        } else if !hb.pf_ok {
            hb.reason
                .clone()
                .or_else(|| Some("系统 PF 防火墙规则核验失败".to_string()))
        } else {
            hb.reason.clone()
        };

        let _audit_snap = st.policy.step_ns(
            now_ns,
            Event::AuditSample {
                ok: audit_ok,
                checked: checked_f64,
                count: i64::from(hb.process_count),
                recheck_ps: in_recheck_ps,
                reason,
                channel_closed: false,
                santa_ok,
            },
        );
        if audit_ok && !hb.recheck_ps {
            st.last_valid_audit = Some(LastValidAudit {
                checked_ns: hb.checked_monotonic_ns,
                count: i64::from(hb.process_count),
                santa_ok,
            });
        }

        // In built-in mode, cleanly separate `cm-core` vs legacy Mihomo (no split-brain!).
        // CRITICAL (§8.3 #11): NEVER emit `TunUpdate { ok: true }` or `ManagedEpochChange`
        // during a transient `recheck_ps` audit_pause — audit_pause MUST NOT extend any lease!
        if st.mode == ProxyMode::BuiltinAppOnly && !in_recheck_ps {
            if self.cm_core.is_configured() {
                st.mihomo_hb = None;
                if hb.mihomo.is_some() {
                    // Fail closed if a Managed Mihomo helper is still connected while cm-core is active!
                    let _ = st.policy.step_ns(
                        now_ns,
                        Event::ManagedEpochChange {
                            epoch: None,
                            filter_error: false,
                            reason: Some(
                                "cm-core 模式下检测到冲突的内置 Mihomo 会话，请重新授权".to_string(),
                            ),
                        },
                    );
                    let _ = st.policy.step_ns(
                        now_ns,
                        Event::TunUpdate {
                            ok: false,
                            device: String::new(),
                            reason: "检测到冲突的内置 Mihomo 会话 · 已保持阻断".to_string(),
                            managed_epoch: None,
                        },
                    );
                } else {
                    let node_name = self
                        .cm_core
                        .active_node_name()
                        .unwrap_or_else(|| "cm-core".to_string());
                    let cm_epoch = format!(
                        "cm-core:{}:{}",
                        node_name,
                        self.cm_core.digest_v2().unwrap_or_default()
                    );
                    if audit_ok {
                        let _ = st.policy.step_ns(
                            now_ns,
                            Event::ManagedEpochChange {
                                epoch: Some(cm_epoch.clone()),
                                filter_error: false,
                                reason: None,
                            },
                        );
                        let _ = st.policy.step_ns(
                            now_ns,
                            Event::TunUpdate {
                                ok: true,
                                device: APP_SCOPE.to_string(),
                                reason: "自研 Rust 安全内核 (cm-core) 应用隔离已就绪".to_string(),
                                managed_epoch: Some(cm_epoch),
                            },
                        );
                    } else {
                        let _ = st.policy.step_ns(
                            now_ns,
                            Event::ManagedEpochChange {
                                epoch: None,
                                filter_error: !hb.pf_ok,
                                reason: hb.reason.clone(),
                            },
                        );
                        let _ = st.policy.step_ns(
                            now_ns,
                            Event::TunUpdate {
                                ok: false,
                                device: String::new(),
                                reason: hb
                                    .reason
                                    .clone()
                                    .unwrap_or_else(|| "自研内核防护核验未通过".to_string()),
                                managed_epoch: None,
                            },
                        );
                    }
                }
            } else {
                let was_active = st.mihomo_hb.as_ref().is_some_and(|m| m.active);
                st.mihomo_hb = hb.mihomo.clone();
                match hb.mihomo {
                    Some(ref m) => {
                        if let Some(ref eg) = m.entry_group {
                            st.selected_group = Some(eg.clone());
                        }
                        if let Some(leaf) = m.active_chain.last() {
                            st.selected_leaf = Some(leaf.clone());
                        }
                        let healthy_core = audit_ok
                            && !hb.recheck_ps
                            && m.active
                            && m.listener_owned
                            && m.tun_disabled
                            && m.mode_global
                            && m.route_epoch.is_some();
                        if !m.active && was_active {
                            let decision = st
                                .restart_backoff
                                .record_crash(now_ns, format!("mihomo state={}", m.state));
                            if let RestartDecision::LatchedHardError { reason, .. } = decision {
                                st.route_note = reason;
                            }
                        }
                        let _ = st.policy.step_ns(
                            now_ns,
                            Event::ManagedEpochChange {
                                epoch: if healthy_core {
                                    m.route_epoch.clone()
                                } else {
                                    None
                                },
                                filter_error: !hb.pf_ok,
                                reason: if !hb.pf_ok {
                                    Some("PF 锚点异常 · 已终止内置 Mihomo".to_string())
                                } else if !healthy_core {
                                    Some("内置 Mihomo 未处于安全 GLOBAL 监听态".to_string())
                                } else {
                                    None
                                },
                            },
                        );
                        let _ = st.policy.step_ns(
                            now_ns,
                            Event::TunUpdate {
                                ok: healthy_core,
                                device: if healthy_core {
                                    APP_SCOPE.to_string()
                                } else {
                                    String::new()
                                },
                                reason: if healthy_core {
                                    "应用级防火墙与 GLOBAL 代理已启用".to_string()
                                } else {
                                    "内置 Mihomo 尚未就绪 · 受保护应用已断网".to_string()
                                },
                                managed_epoch: if healthy_core {
                                    m.route_epoch.clone()
                                } else {
                                    None
                                },
                            },
                        );
                    }
                    None => {
                        let _ = st.policy.step_ns(
                            now_ns,
                            Event::ManagedEpochChange {
                                epoch: None,
                                filter_error: !hb.pf_ok,
                                reason: Some("内置 Mihomo 状态缺失".to_string()),
                            },
                        );
                        let _ = st.policy.step_ns(
                            now_ns,
                            Event::TunUpdate {
                                ok: false,
                                device: String::new(),
                                reason: "内置 Mihomo 尚未就绪 · 受保护应用已断网".to_string(),
                                managed_epoch: None,
                            },
                        );
                    }
                }
            }
        }

        sync_gate_from_policy(&st.policy, &self.gate, now_ns);
        if st.policy.audit_current_ns(now_ns) {
            self.vpn_wake.notify_one();
        }
    }

    /// Handle unexpected `cm-helper` socket EOF or protocol violation (immediate fail-closed!).
    pub fn on_helper_disconnected(&self, reason: String) {
        let now_ns = self.clock.now_ns();
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.last_valid_audit = None;
        st.mihomo_hb = None;
        let _ = st.policy.step_ns(
            now_ns,
            Event::AuditSample {
                ok: false,
                checked: 0.0,
                count: 0,
                recheck_ps: false,
                reason: Some(reason),
                channel_closed: true,
                santa_ok: None,
            },
        );
        sync_gate_from_policy(&st.policy, &self.gate, now_ns);
    }

    /// Advance the policy watchdog tick at `clock.now_ns()` and synchronize [`Gate`].
    pub fn tick_policy(&self) {
        let now_ns = self.clock.now_ns();
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        // If Gate self-revoked on a data-plane event (e.g. upstream connect error)
        // while PolicyEngine still thinks `ready == true`, propagate fail-closed.
        if st.policy.ready() && self.gate.phase() == FencePhase::Blocked {
            let reason = self.gate.snapshot_fence().last_reason;
            let _ = st.policy.step_ns(
                now_ns,
                Event::RouteChange {
                    route_key: None,
                    digest_changed: false,
                    automatic: false,
                    reason: Some(reason),
                },
            );
        }
        let _ = st.policy.step_ns(now_ns, Event::Tick);
        sync_gate_from_policy(&st.policy, &self.gate, now_ns);
    }

    /// Feed an explicit policy event (e.g. from probe supervisors or unit tests)
    /// and immediately synchronize [`Gate`].
    pub fn step_policy_event(&self, event: Event) -> crate::types::DecisionSnapshot {
        let now_ns = self.clock.now_ns();
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        let snap = st.policy.step_ns(now_ns, event);
        sync_gate_from_policy(&st.policy, &self.gate, now_ns);
        snap
    }

    /// Toggle manual block with serialized disk persistence (`manual-block`, `0o600`, `O_NOFOLLOW`).
    pub fn set_manual_blocked(&self, blocked: bool) -> Result<(), ConsoleRpcError> {
        let _mb_guard = self
            .manual_block_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now_ns = self.clock.now_ns();
        if !blocked {
            remove_manual_block_marker(&self.config.support_dir)
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?;
        }
        {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            let _ = st.policy.step_ns(now_ns, Event::ManualSet { blocked });
            sync_gate_from_policy(&st.policy, &self.gate, now_ns);
            if self.gate.phase() != FencePhase::Blocked {
                self.gate.block(if blocked {
                    "手动断网 · 受保护应用已阻断"
                } else {
                    "正在重新检测，连续两次成功后恢复"
                });
            }
        }
        if blocked {
            // ALWAYS notify the active `cm-core` driver so `0x05 RevokeSession` is sent
            // to `cm-server` even when `Gate` was already in `FencePhase::Blocked`!
            if let Some(drv) = self.cm_core.active_driver() {
                drv.on_gate_revoked("手动断网");
            }
            write_manual_block_marker(&self.config.support_dir)
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?;
        }
        self.vpn_wake.notify_one();
        Ok(())
    }

    /// Attach a connected, handshaken [`HelperClient`] to this service backend.
    pub async fn set_helper_client(&self, client: Arc<HelperClient>) {
        let prev = {
            let mut guard = self.helper.lock().await;
            guard.replace(client)
        };
        if let Some(old) = prev {
            old.close().await;
        }
    }

    /// Borrow the active connected [`HelperClient`] if present.
    pub async fn get_helper_client(&self) -> Option<Arc<HelperClient>> {
        let guard = self.helper.lock().await;
        guard.as_ref().filter(|c| c.is_connected()).cloned()
    }

    /// Build a zero-secret [`ProxyListView`] directly from a committed built-in
    /// [`ManagedConfigSnapshot`] (used when helper is offline or merged with live helper graph).
    fn build_builtin_proxy_list_from_snapshot(
        &self,
        snap: &ManagedConfigSnapshot,
        live_proxies: Option<&Value>,
        generation: u64,
        groups_revision: u64,
        selected_leaf_override: Option<&str>,
        delay_cache: &HashMap<String, CachedDelayEntry>,
    ) -> ProxyListView {
        let cfg = snap.config();
        let mut node_hints: HashMap<String, (String, String, String, bool)> = HashMap::new();
        if let Some(proxies) = cfg.get("proxies").and_then(Value::as_array) {
            for node in proxies {
                let Some(obj) = node.as_object() else {
                    continue;
                };
                let Some(name) = obj.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let proto = obj
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let server = obj.get("server").and_then(Value::as_str).unwrap_or("");
                let port = obj.get("port").and_then(Value::as_u64).unwrap_or(0);
                let host_kind = if server.parse::<IpAddr>().is_ok() {
                    "ip".to_string()
                } else {
                    "domain".to_string()
                };
                let server_hint = format_redacted_server_hint(server, port as u16);
                let tls = obj.get("tls").and_then(Value::as_bool).unwrap_or(true);
                node_hints.insert(name.to_string(), (proto, server_hint, host_kind, tls));
            }
        }

        let live_map = live_proxies
            .and_then(|v| v.get("proxies").or(Some(v)))
            .and_then(Value::as_object);

        let mut groups = Vec::new();
        if let Some(raw_groups) = cfg.get("proxy-groups").and_then(Value::as_array) {
            for g in raw_groups {
                let Some(gobj) = g.as_object() else {
                    continue;
                };
                let Some(gname) = gobj.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if gname.eq_ignore_ascii_case("GLOBAL") {
                    continue;
                }
                let gtype = gobj
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("select")
                    .to_string();
                let member_names: Vec<String> = gobj
                    .get("proxies")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();

                let live_now = live_map
                    .and_then(|m| m.get(gname))
                    .and_then(|v| v.get("now"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let current = live_now
                    .or_else(|| {
                        selected_leaf_override
                            .filter(|sel| member_names.iter().any(|m| m == sel))
                            .map(ToOwned::to_owned)
                    })
                    .or_else(|| member_names.first().cloned());

                let mut members = Vec::with_capacity(member_names.len());
                for mname in &member_names {
                    let cooldown_remaining_ms = self.delay_limiter.cooldown_remaining_ms(mname);
                    let probe = match delay_cache.get(mname) {
                        Some(cached) => ProxyNodeProbeView {
                            state: cached.state.clone(),
                            delay_ms: cached.delay_ms,
                            cooldown_remaining_ms,
                            probed_at_unix_secs: cached.probed_at_unix_secs,
                        },
                        None => ProxyNodeProbeView {
                            state: "待测".to_string(),
                            delay_ms: None,
                            cooldown_remaining_ms,
                            probed_at_unix_secs: None,
                        },
                    };
                    if let Some((proto, hint, host_kind, tls)) = node_hints.get(mname) {
                        members.push(ProxyListMember {
                            name: mname.clone(),
                            kind: ProxyMemberKind::Leaf,
                            proxy_type: proto.clone(),
                            server_hint: Some(hint.clone()),
                            host_kind: Some(host_kind.clone()),
                            tls: Some(*tls),
                            probe,
                        });
                    } else {
                        members.push(ProxyListMember {
                            name: mname.clone(),
                            kind: ProxyMemberKind::Group,
                            proxy_type: "fallback".to_string(),
                            server_hint: None,
                            host_kind: None,
                            tls: None,
                            probe: ProxyNodeProbeView::default(),
                        });
                    }
                }

                groups.push(ProxyListGroup {
                    name: gname.to_string(),
                    group_type: gtype.clone(),
                    current,
                    selectable: gtype.eq_ignore_ascii_case("select"),
                    members,
                });
            }
        }

        ProxyListView {
            mode: ProxyMode::BuiltinAppOnly,
            generation,
            groups_revision,
            editable: !groups.is_empty(),
            readonly_reason: None,
            entry_group: Some(snap.metadata().entry_group.clone()),
            groups,
        }
    }

    /// Build [`ProxyFailoverSummary`] purely from in-memory cached state (ZERO disk I/O!).
    fn build_failover_summary(&self, st: &ServiceState, now_ns: MonotonicNs) -> ProxyFailoverSummary {
        let enrolled_digest_v2 = match st.mode {
            ProxyMode::ExternalTun => st.cached_external_pin.clone(),
            ProxyMode::BuiltinAppOnly => st.cached_managed_pin.clone(),
        };
        let next_recheck_in_ms = if st.next_recheck_ns > now_ns {
            (st.next_recheck_ns - now_ns).div_ceil(NS_PER_MS)
        } else {
            0
        };

        if st.mode == ProxyMode::BuiltinAppOnly {
            if let Some(cm_prof) = self.cm_core.profile() {
                let members: Vec<String> = cm_prof
                    .nodes
                    .iter()
                    .map(|n| n.name().to_string())
                    .collect();
                let digest = self.cm_core.digest_v2();
                let multi_failover = cm_prof.failover_enabled && members.len() > 1;
                let state = if multi_failover {
                    FailoverTrustState::Trusted
                } else {
                    FailoverTrustState::Unavailable
                };
                return ProxyFailoverSummary {
                    state,
                    group: Some("cm-core".to_string()),
                    fallback_group: if multi_failover {
                        Some("cm-core".to_string())
                    } else {
                        None
                    },
                    members,
                    digest_v2: digest.clone(),
                    enrolled_digest_v2: if multi_failover { digest } else { None },
                    test_url: None,
                    rechecking: false,
                    last_recheck_ts: None,
                    next_recheck_in_ms: 0,
                    note: st.route_note.clone(),
                };
            }
            let current_digest = st
                .cached_managed_failover
                .as_ref()
                .map(|i| i.digest_v2.clone());
            let (group, fallback_group, members, test_url) = match &st.cached_managed_failover {
                Some(info) => (
                    info.group.clone(),
                    info.fallback_group.clone(),
                    info.members.clone(),
                    info.test_url.clone(),
                ),
                None => (None, None, Vec::new(), None),
            };
            let state = match (&current_digest, &enrolled_digest_v2) {
                (None, _) => FailoverTrustState::Unavailable,
                (Some(cur), Some(pin)) if ct_eq_slices(cur.as_bytes(), pin.as_bytes()) => {
                    FailoverTrustState::Trusted
                }
                (Some(_), Some(_)) => FailoverTrustState::ChangedPendingReview,
                (Some(_), None) => FailoverTrustState::Unenrolled,
            };
            return ProxyFailoverSummary {
                state,
                group,
                fallback_group,
                members,
                digest_v2: current_digest,
                enrolled_digest_v2,
                test_url,
                rechecking: false,
                last_recheck_ts: None,
                next_recheck_in_ms: 0,
                note: st.route_note.clone(),
            };
        }

        // External Clash Verge TUN mode.
        match &st.route_view {
            Some(view) => {
                let state = if !view.isolated {
                    FailoverTrustState::SharedReadOnly
                } else {
                    match &enrolled_digest_v2 {
                        Some(pin)
                            if ct_eq_slices(view.digest_v2.as_bytes(), pin.as_bytes()) =>
                        {
                            FailoverTrustState::Trusted
                        }
                        Some(_) => FailoverTrustState::ChangedPendingReview,
                        None => FailoverTrustState::Unenrolled,
                    }
                };
                ProxyFailoverSummary {
                    state,
                    group: Some(view.group.clone()),
                    fallback_group: Some(view.fallback_group.clone()),
                    members: view.members.clone(),
                    digest_v2: Some(view.digest_v2.clone()),
                    enrolled_digest_v2,
                    test_url: if view.test_url.is_empty() {
                        None
                    } else {
                        Some(view.test_url.clone())
                    },
                    rechecking: st.rechecking_pool,
                    last_recheck_ts: st.last_recheck_unix,
                    next_recheck_in_ms,
                    note: st.route_note.clone(),
                }
            }
            None => {
                let state = if enrolled_digest_v2.is_some() {
                    FailoverTrustState::ChangedPendingReview
                } else {
                    FailoverTrustState::Unavailable
                };
                ProxyFailoverSummary {
                    state,
                    group: st.selected_group.clone(),
                    fallback_group: None,
                    members: Vec::new(),
                    digest_v2: None,
                    enrolled_digest_v2,
                    test_url: None,
                    rechecking: st.rechecking_pool,
                    last_recheck_ts: st.last_recheck_unix,
                    next_recheck_in_ms,
                    note: st.route_note.clone(),
                }
            }
        }
    }

    fn compute_leases_summary(&self, st: &ServiceState, now_ns: MonotonicNs) -> ProxyLeasesSummary {
        let rem_ms = |ok: bool, deadline: Option<MonotonicNs>| -> u64 {
            if !ok {
                return 0;
            }
            match deadline {
                Some(dl) if dl > now_ns => (dl - now_ns) / NS_PER_MS,
                _ => 0,
            }
        };
        let p = &st.policy;
        let tun_ok = p.tun_current_ns(now_ns);
        let vpn_ok = p.vpn_current_ns(now_ns);
        let proxy_ok = p.proxy_current_ns(now_ns);
        let audit_ok = p.audit_current_ns(now_ns);

        let proxy_dl = match (
            p.last_success_ns()
                .map(|ts| ts.saturating_add(PROXY_LEASE_NS)),
            p.probe_deadline_ns(),
        ) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let audit_dl = st
            .last_valid_audit
            .as_ref()
            .map(|a| a.checked_ns.saturating_add(AUDIT_LEASE_NS));

        ProxyLeasesSummary {
            tun_remaining_ms: if tun_ok {
                rem_ms(true, Some(now_ns.saturating_add(TUN_LEASE_NS)))
            } else {
                0
            },
            vpn_remaining_ms: if vpn_ok {
                rem_ms(true, Some(now_ns.saturating_add(VPN_LEASE_NS)))
            } else {
                0
            },
            proxy_remaining_ms: rem_ms(proxy_ok, proxy_dl),
            audit_remaining_ms: rem_ms(audit_ok, audit_dl),
        }
    }

    fn compute_pending_checks(&self, st: &ServiceState, now_ns: MonotonicNs) -> Vec<String> {
        let mut pending = Vec::new();
        if st.policy.manual() {
            pending.push("手动恢复网关放行".to_string());
        }
        if !st.policy.audit_current_ns(now_ns) {
            pending.push("系统防火墙与进程身份核验".to_string());
        }
        if !st.policy.tun_current_ns(now_ns) {
            if st.mode == ProxyMode::BuiltinAppOnly {
                if self.cm_core.is_configured() {
                    pending.push("自研 Rust 安全内核 (cm-core) 应用隔离确认".to_string());
                } else {
                    pending.push("内置 Mihomo GLOBAL 监听确认".to_string());
                }
            } else {
                pending.push("Clash TUN 设备与路由确认".to_string());
            }
        }
        if !st.policy.vpn_current_ns(now_ns) {
            pending.push("境外公网出口 5 项必检".to_string());
        }
        if !st.policy.permitted_ns(now_ns) && st.policy.good() < 2 {
            let need = 2u32.saturating_sub(st.policy.good());
            pending.push(format!("连续 {need} 次 HTTPS 代理健康探测"));
        }
        pending
    }

    /// Inspect the live external Clash Verge controller & `clash-verge.yaml`
    /// without invoking Ruby or Python.
    async fn inspect_external_controller(
        &self,
    ) -> Result<(String, Vec<Value>, BTreeMap<String, ControllerProxyEntry>), ConsoleRpcError> {
        let Some(sock) = self.config.find_external_controller_socket() else {
            return Err(ConsoleRpcError::helper_rejected(
                "无法连接外部 Clash Verge 控制器",
            ));
        };
        let client = UnixHttpClient::new(sock);
        let configs = client.get_configs().await.map_err(ConsoleRpcError::from)?;
        let proxies = client.get_proxies().await.map_err(ConsoleRpcError::from)?;

        let cfg_path = self.config.resolved_external_config_path();
        let yaml_bytes = read_regular_file_bounded(&cfg_path, 2 * 1024 * 1024)
            .map_err(|e| ConsoleRpcError::helper_rejected(format!("无法读取 clash-verge.yaml: {e}")))?;
        let listeners = extract_external_listeners_from_yaml(&yaml_bytes)
            .map_err(|e| ConsoleRpcError::invalid_node(e.to_string()))?;

        Ok((configs.mode, listeners, proxies))
    }

    fn build_setup_context(&self, configure_shortcut: bool) -> SetupContext {
        let managed_live_status = self
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .managed_live_status();
        SetupContext {
            home: self.config.home_dir.clone(),
            support: self.config.support_dir.clone(),
            app_contents: self.config.app_contents_dir.clone(),
            uid: self.config.uid,
            configure_shortcut,
            santa_var_root: self.config.santa_var_root.clone(),
            santa_ctl_path: self.config.santa_ctl_path.clone(),
            santa_override: None,
            external_controller_socket: self.config.external_controller_socket.clone(),
            external_config_path: self.config.external_config_path.clone(),
            external_port: self.config.external_upstream_port,
            managed_port: self.config.managed_upstream_port,
            managed_live_status,
        }
    }

    fn is_target_alive(&self, target: &str) -> (bool, u32) {
        let pid = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            st.children_pids.get(target).copied().unwrap_or(0)
        };
        if pid == 0 {
            return (false, 0);
        }
        if let Some(ref native) = self.native_status {
            let Some(protected_gid) = protected_gid_for_uid(self.config.uid) else {
                return (false, 0);
            };
            let paths = target_executable_paths(
                &self.config.home_dir,
                &self.config.santa_var_root,
                self.config.uid,
                target,
            );
            let alive = paths
                .iter()
                .any(|p| native.alive(pid, self.config.uid, protected_gid, p));
            return if alive { (true, pid) } else { (false, 0) };
        }
        if self.config.allow_unprivileged_pid_liveness && is_pid_alive_non_zombie(pid) {
            return (true, pid);
        }
        (false, 0)
    }

    async fn accept_helper_rendezvous_internal(
        backend: Arc<GatewayBackend>,
        rendezvous: HelperRendezvous,
        accept_timeout: Duration,
        startup: Option<watch::Sender<Option<HelperHeartbeat>>>,
    ) -> Result<Arc<HelperClient>, ServiceError> {
        let session_id = backend.allocate_helper_session_id();
        let backend_attach = Arc::clone(&backend);
        let backend_hb = Arc::clone(&backend);
        let backend_disc = Arc::clone(&backend);
        let mode = backend.current_mode();
        let expected_helper_mode = backend.effective_helper_mode(mode);
        let client = rendezvous
            .accept_and_handshake_with_clock_and_hook(
                &backend.config.helper_peer_policy,
                backend.app_port,
                expected_helper_mode,
                accept_timeout,
                Arc::clone(&backend.clock),
                move || {
                    backend_attach
                        .active_helper_session_id
                        .store(session_id, Ordering::Release);
                },
                move |hb| {
                    // Observe only this authenticated connection. A lease from a previous
                    // helper must never satisfy first-heartbeat or post-apply validation.
                    let observer = startup.as_ref().filter(|tx| !tx.is_closed());
                    let sample = observer.map(|_| hb.clone());
                    backend_hb.ingest_helper_heartbeat_for_session(session_id, hb);
                    if let Some(tx) = observer {
                        let _ = tx.send(sample);
                    }
                },
                move |reason| backend_disc.on_helper_disconnected_for_session(session_id, reason),
            )
            .await?;
        let arc = Arc::new(client);
        backend.set_helper_client(Arc::clone(&arc)).await;
        Ok(arc)
    }

    async fn apply_active_managed_config_to_helper(
        &self,
        helper: &HelperClient,
    ) -> Result<HelperApplyResult, ConsoleRpcError> {
        let support_dir = self.config.support_dir.clone();
        let active_snap = tokio::task::spawn_blocking(move || {
            ManagedConfigStore::new(&support_dir).load_active()
        })
        .await
        .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
        .map_err(ConsoleRpcError::from)?
        .ok_or_else(|| {
            ConsoleRpcError::no_builtin_config("内置模式需先导入本地代理配置后再授权启动")
        })?;
        let raw_bytes = ZeroizingBuf::from_vec_min_capacity(
            active_snap
                .canonical_config_bytes()
                .map_err(ConsoleRpcError::from)?,
            0,
        );
        helper
            .apply_managed_config_bytes(raw_bytes.as_slice(), &active_snap.metadata().digest_v2)
            .await
            .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))
    }

    fn ingest_privileged_vpn_failure(&self, vpn: Value) {
        let reason = vpn
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("VPN 必检未通过")
            .to_string();
        // Select the route and revoke the same generation under one lock. A concurrent
        // probe must not discard a definitive rejection as an obsolete generation.
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        let now = self.clock.now_ns();
        let retryable = matches!(validate_vpn_report(&vpn, st.policy.tun_device()), Ok(true));
        let event = Event::VpnReport {
            ok: false,
            retryable,
            exit_unavailable: retryable,
            transport_failure: is_vpn_transport_failure(&vpn),
            device: Some(st.policy.tun_device().to_string()).filter(|s| !s.is_empty()),
            route_key: Some(st.probe_route_key()),
            managed_epoch: st.policy.managed_epoch().map(ToOwned::to_owned),
            generation: Some(st.policy.generation()),
            exit_ip: None,
            exit_country: None,
            reason,
        };
        st.exit_backoff.observe(now, &vpn);
        st.leak_monitor.note_exit(&vpn);
        st.vpn_result = vpn;
        st.policy.step_ns(now, event);
        sync_gate_from_policy(&st.policy, &self.gate, now);
        drop(st);
        self.vpn_wake.notify_one();
    }

    fn check_helper_result(&self, result: Value, fallback: &str) -> Result<Value, ConsoleRpcError> {
        if result["ok"] == true {
            return Ok(result);
        }
        let msg = result.get("error").and_then(Value::as_str).unwrap_or(fallback);
        if let Some(vpn) = result.get("vpn") {
            self.ingest_privileged_vpn_failure(vpn.clone());
        } else if result["code"] == "E_VPN_PREFLIGHT" {
            self.ingest_privileged_vpn_failure(json!({"ok": false, "reason": msg}));
        }
        Err(ConsoleRpcError::helper_rejected(msg))
    }

    fn effective_helper_mode(&self, mode: ProxyMode) -> HelperModeWire {
        if mode == ProxyMode::BuiltinAppOnly && self.cm_core.is_configured() {
            // Self-developed pure-Rust `cm-core` runs in-process inside `cfc-gateway`,
            // so `cm-helper` only installs the exact 3-rule PF anchor locking `protected_gid`
            // to `127.0.0.1:<app_port>` (no external Mihomo child process required!).
            HelperModeWire::External
        } else {
            HelperModeWire::from_proxy_mode(mode)
        }
    }

    async fn wait_for_startup_audit(
        &self,
        helper: &HelperClient,
        startup: &mut watch::Receiver<Option<HelperHeartbeat>>,
        mode: ProxyMode,
        applied: Option<&HelperApplyResult>,
    ) -> Result<(), ConsoleRpcError> {
        let using_cm_core = mode == ProxyMode::BuiltinAppOnly && self.cm_core.is_configured();
        let bootstrap = mode == ProxyMode::BuiltinAppOnly && !using_cm_core && applied.is_none();
        let budget = Duration::from_millis(self.config.helper_prepare_timeout_ms.min(4_000));
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            if !helper.is_connected() {
                return Err(ConsoleRpcError::helper_rejected("授权过程中管理员助手已断开"));
            }
            {
                let sample = startup.borrow_and_update();
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                let now = self.clock.now_ns();
                if st.mode != mode || st.policy.closed() {
                    return Err(ConsoleRpcError::helper_rejected("代理模式已改变，已取消本次授权"));
                }
                if let Some(hb) = sample.as_ref() {
                    if !hb.pf_ok || hb.santa.as_ref().is_some_and(|s| s["ok"] == false) {
                        return Err(ConsoleRpcError::helper_rejected(
                            hb.reason.as_deref().unwrap_or("防火墙或 Santa 核验未通过")));
                    }
                    let fresh = hb.checked_monotonic_ns > 0
                        && now.checked_sub(hb.checked_monotonic_ns).is_some_and(|age| age < AUDIT_LEASE_NS);
                    if fresh && !hb.recheck_ps {
                        if bootstrap {
                            // This is permission to send 0x10 only. A stopped core's
                            // negative heartbeat remains a denial in the policy engine.
                            if self.gate.phase() == FencePhase::Blocked
                                && hb.mihomo.as_ref().is_some_and(|m| {
                                    !m.active && m.state == "stopped" && !m.listener_owned
                                        && m.pid.is_none() && m.birth_us.is_none()
                                        && m.tun_disabled && m.mode_global
                                })
                            {
                                return Ok(());
                            }
                        } else if hb.ok && st.policy.audit_current_ns(now) {
                            if let Some(expected) = applied {
                                if !hb.mihomo.as_ref().is_some_and(|m| {
                                    m.active && m.listener_owned && m.tun_disabled && m.mode_global
                                        && m.config_digest.as_ref() == Some(&expected.config_digest)
                                        && m.route_epoch.as_ref() == Some(&expected.route_epoch)
                                        && m.pid.is_some() && m.pid == expected.mihomo_pid
                                        && m.birth_us.is_some() && m.birth_us == expected.mihomo_birth_us
                                }) {
                                    return Err(ConsoleRpcError::helper_rejected("内置 Mihomo 身份、配置或代理路径核验失败"));
                                }
                            }
                            return Ok(());
                        }
                    }
                }
            }
            match tokio::time::timeout_at(deadline, startup.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(ConsoleRpcError::helper_rejected("授权过程中管理员助手已断开")),
                Err(_) => return Err(ConsoleRpcError::helper_rejected(if bootstrap {
                    "等待内置 Mihomo 启动前的隔离核验超时"
                } else {
                    "cm-helper 已连接，但未在超时内收到有效防火墙心跳"
                })),
            }
        }
    }

    /// Execute full privileged `cm-helper prepare` authorization + concurrent
    /// one-shot `HelperRendezvous` handshake + first-heartbeat verification
    /// (0.6.2 `guard.py::authorize` / `privileged('prepare')` parity).
    async fn run_authorize(
        &self,
        enable_santa: bool,
        target: Option<String>,
    ) -> Result<StandardActionResult, ConsoleRpcError> {
        let _auth_guard = self.authorize_lock.lock().await;

        let helper_bin = self.config.resolved_helper_binary();
        if !helper_bin.is_file() {
            return Err(ConsoleRpcError::binary_untrusted(
                "未找到原生保护助手 cm-helper",
            ));
        }

        let mode = self.current_mode();
        let using_cm_core = mode == ProxyMode::BuiltinAppOnly && self.cm_core.is_configured();
        if mode == ProxyMode::BuiltinAppOnly && !using_cm_core {
            let support_dir = self.config.support_dir.clone();
            let has_cfg = tokio::task::spawn_blocking(move || {
                ManagedConfigStore::new(&support_dir)
                    .load_active()
                    .map(|opt| opt.is_some())
            })
            .await
            .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
            .map_err(ConsoleRpcError::from)?;
            if !has_cfg {
                return Err(ConsoleRpcError::no_builtin_config(
                    "内置模式需先导入本地代理配置后再授权启动",
                ));
            }
        }

        let backend = self
            .self_weak
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| ConsoleRpcError::helper_rejected("gateway service shutting down"))?;

        let rendezvous = HelperRendezvous::create(&self.config.rendezvous_root)
            .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?;
        let session_token = rendezvous.session_token().to_string();
        let gateway_pid = std::process::id();
        let gateway_birth = current_process_birth_us().map_err(ConsoleRpcError::helper_rejected)?;
        let verify_iso = self
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .verify_isolation;

        let mut args = vec![
            "prepare".to_string(),
            "--uid".to_string(),
            self.config.uid.to_string(),
            "--port".to_string(),
            self.app_port.to_string(),
            "--blocked-port".to_string(),
            self.blocked_port.to_string(),
            "--gateway-pid".to_string(),
            gateway_pid.to_string(),
            "--gateway-birth".to_string(),
            gateway_birth.to_string(),
            "--mode".to_string(),
            self.effective_helper_mode(mode)
                .as_cli_arg()
                .to_string(),
            "--session-token".to_string(),
            session_token,
        ];
        if enable_santa {
            args.push("--enable-santa".to_string());
        }
        if verify_iso {
            args.push("--verify-isolation".to_string());
        }
        if let Some(ref t) = target {
            if matches!(t.as_str(), "claude" | "chrome") {
                args.push("--target".to_string());
                args.push(t.clone());
            }
        }

        // The helper connects before prepare exits. Poll both futures concurrently
        // under one prompt budget; dropping either on cancellation cleans up the
        // one-shot socket. Frame, heartbeat and network lease deadlines stay short.
        let (startup_tx, mut startup_rx) = watch::channel(None);
        let accept = async {
            Self::accept_helper_rendezvous_internal(
                backend, rendezvous, HELPER_ACCEPT_TIMEOUT, Some(startup_tx),
            ).await.map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))
        };
        let launch = async {
            let val = self.config.privileged_launcher.run_helper(&helper_bin, args)
                .await.map_err(ConsoleRpcError::helper_rejected)?;
            self.check_helper_result(val, "系统防火墙自检失败")
        };
        let (helper, prepare_json) = tokio::time::timeout(HELPER_ACCEPT_TIMEOUT, async {
            tokio::try_join!(accept, launch)
        }).await.map_err(|_| ConsoleRpcError::helper_rejected("管理员授权或助手接入超时，请重试"))??;

        // Pin `code_pid` spawned by `cm-helper _code` and ingest Santa status.
        if let Some(code_pid) = prepare_json
            .get("code_pid")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&p| p > 0)
        {
            self.set_pinned_code_pid(Some(code_pid));
        }
        {
            let enrolled = santa_enrolled_at(&self.config.santa_var_root, self.config.uid);
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            if let Some(santa_val) = prepare_json.get("santa") {
                st.santa_json = santa_val.clone();
                st.santa_required = true;
            } else if enable_santa || enrolled {
                st.santa_required = true;
            }
        }

        let startup_result = async {
            self.wait_for_startup_audit(&helper, &mut startup_rx, mode, None).await?;
            if using_cm_core {
                let Some(driver) = self.cm_core.active_driver() else {
                    return Err(ConsoleRpcError::no_builtin_config(
                        "自研 Rust 安全内核节点未就绪",
                    ));
                };
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                if st.mode != mode || st.policy.closed() || !helper.is_connected() {
                    return Err(ConsoleRpcError::helper_rejected("代理模式已改变，已取消本次授权"));
                }
                st.selected_group = Some("cm-core".to_string());
                st.selected_leaf = Some(driver.active_node_name());
                st.selected_protocol = Some(driver.kind().to_string());
                self.gate.set_upstream(
                    UpstreamMode::DirectOutbound(driver),
                    "自研 Rust 安全内核 (cm-core) 已就绪 · 等待出口与健康必检",
                );
            } else if mode == ProxyMode::BuiltinAppOnly {
                // Do not give the probe loops credentials until the new core identity,
                // configuration and route have all been confirmed by this helper.
                {
                    let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                    if st.mode != mode || st.policy.closed() {
                        return Err(ConsoleRpcError::helper_rejected("代理模式已改变，已取消本次授权"));
                    }
                    st.managed_credentials = None;
                    self.gate.set_upstream(UpstreamMode::ManagedUnconfigured,
                        "等待内置 Mihomo 核验");
                }
                let applied = self.apply_active_managed_config_to_helper(&helper).await?;
                self.wait_for_startup_audit(&helper, &mut startup_rx, mode, Some(&applied)).await?;
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                if st.mode != mode || st.policy.closed() || !helper.is_connected()
                    || !st.policy.backend_current_ns(self.clock.now_ns())
                    || st.policy.managed_epoch() != Some(applied.route_epoch.as_str())
                {
                    return Err(ConsoleRpcError::helper_rejected("内置代理状态已改变，保持阻断"));
                }
                st.managed_credentials = Some(Arc::clone(&applied.proxy_credentials));
                self.gate.set_upstream(
                    UpstreamMode::ManagedAuth {
                        port: self.config.managed_upstream_port,
                        creds: applied.proxy_credentials,
                    },
                    "内置 Mihomo 配置已加载 · 等待重新验证",
                );
            }
            Ok(())
        }.await;
        if let Err(error) = startup_result {
            if mode == ProxyMode::BuiltinAppOnly {
                self.on_helper_disconnected("内置代理启动核验失败，保持阻断".into());
                helper.close().await;
            }
            return Err(error);
        }

        if verify_iso {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.verify_isolation = false;
        }

        let msg = if enable_santa {
            "Santa 启动规则与系统防火墙自检已通过".to_string()
        } else {
            "系统防火墙自检通过，TUN 与代理检测通过后才能启动受保护应用".to_string()
        };
        let snap = self.status_snapshot().await;
        let _ = self.console_events_tx.try_send(ConsoleEvent::status(snap));
        let _ = self
            .console_events_tx
            .try_send(ConsoleEvent::info(msg.clone(), Some(true)));
        self.vpn_wake.notify_one();

        Ok(StandardActionResult {
            message: Some(msg),
            authorized: Some(true),
            data: Some(prepare_json),
        })
    }

    async fn trigger_monitor_apply(&self) -> Result<StandardActionResult, ConsoleRpcError> {
        let apps_dir = self.config.resolved_apps_dir();
        if !apps_dir.join(MAIN_APP).is_dir() {
            return Err(ConsoleRpcError::helper_rejected(
                "未定位已安装的应用目录，已保持当前版本",
            ));
        }

        let old_ver = read_info_plist_strings(&apps_dir.join(MAIN_APP).join("Contents/Info.plist"))
            .ok()
            .and_then(|m| m.get("CFBundleShortVersionString").cloned())
            .unwrap_or_else(|| GATEWAY_VERSION.to_string());

        let staged_zip_path = self.config.support_dir.join("Updates/staged-release.zip");
        let staged_ver_path = self.config.support_dir.join("Updates/staged-version.txt");
        let staged_unpacked_dir = self.config.support_dir.join("Updates/staged");

        // Case 1: Pre-staged release ZIP or remote download of `monitor_latest` -> full
        // `PreparedMonitorHandoff` (prepare -> activate -> open -> await ConsoleReady -> commit/rollback + prune).
        let maybe_archive: Option<(String, Vec<u8>)> = if staged_zip_path.is_file() {
            let new_ver = fs::read_to_string(&staged_ver_path)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    self.state
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .monitor_latest
                        .clone()
                })
                .ok_or_else(|| {
                    ConsoleRpcError::helper_rejected("缺少待应用更新的目标版本号")
                })?;
            let bytes = read_regular_file_bounded(&staged_zip_path, crate::updates::MAX_ARCHIVE)
                .map_err(ConsoleRpcError::helper_rejected)?;
            Some((new_ver, bytes))
        } else {
            let latest = self
                .state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .monitor_latest
                .clone();
            if let Some(target_ver) = latest.filter(|v| v != &old_ver) {
                if !self.gate.is_permitted_now() {
                    return Err(ConsoleRpcError::unauthorized(
                        "网关未放行，无法经由受保护通道下载更新包",
                    ));
                }
                let client = UpdaterHttpClient::new(
                    self.internal_port,
                    self.internal_tokens.token_for(InternalScope::Updater),
                    Arc::clone(&self.gate),
                )
                .map_err(|e| ConsoleRpcError::helper_rejected(e.user_message()))?;
                self.updater_cancel.store(false, Ordering::Release);
                let bytes = client
                    .download_monitor_release(
                        &target_ver,
                        self.config.resolved_signers(),
                        Some(&self.updater_cancel),
                    )
                    .await
                    .map_err(|e| ConsoleRpcError::helper_rejected(e.user_message()))?;
                Some((target_ver, bytes))
            } else {
                None
            }
        };

        if let Some((new_ver, archive_bytes)) = maybe_archive {
            let support_dir = self.config.support_dir.clone();
            let apps_dir_c = apps_dir.clone();
            let old_ver_c = old_ver.clone();
            let new_ver_c = new_ver.clone();

            let handoff = match tokio::task::spawn_blocking(move || {
                PreparedMonitorHandoff::prepare(
                    &apps_dir_c,
                    &support_dir,
                    &old_ver_c,
                    &new_ver_c,
                    &archive_bytes,
                )
            })
            .await
            .map_err(|e| ConsoleRpcError::helper_rejected(format!("handoff prepare task: {e}")))?
            {
                Ok(h) => h,
                Err(UpdateError::ManualUpgradeRequired(msg)) => {
                    let snapshot = {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        st.monitor_update = json!({
                            "phase": "manual_required",
                            "current": old_ver,
                            "latest": new_ver,
                            "detail": msg,
                        });
                        st.monitor_update.clone()
                    };
                    return Ok(StandardActionResult {
                        message: Some(msg),
                        authorized: None,
                        data: Some(snapshot),
                    });
                }
                Err(err) => {
                    let msg = err.user_message();
                    let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                    st.monitor_update = json!({
                        "phase": "failed",
                        "current": old_ver,
                        "detail": msg,
                    });
                    return Err(ConsoleRpcError::helper_rejected(msg));
                }
            };

            // Atomically swap all 3 bundles into `apps_dir`.
            let handoff_arc = Arc::new(Mutex::new(Some(handoff)));
            {
                let h_ref = Arc::clone(&handoff_arc);
                tokio::task::spawn_blocking(move || {
                    let mut guard = h_ref.lock().unwrap_or_else(|e| e.into_inner());
                    guard
                        .as_mut()
                        .expect("handoff present")
                        .activate()
                })
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(format!("handoff activate: {e}")))?
                .map_err(|e| ConsoleRpcError::helper_rejected(e.user_message()))?;
            }

            let (tx, rx) = oneshot::channel::<String>();
            let activating_snapshot = {
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                st.handoff_confirm_active = true;
                st.monitor_update = json!({
                    "phase": "activating",
                    "current": old_ver,
                    "latest": new_ver,
                    "detail": "正在启动新版控制台并等待握手确认",
                });
                st.monitor_update.clone()
            };
            {
                let mut slot = self
                    .handoff_confirm_tx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *slot = Some((new_ver.clone(), tx));
            }

            let open_res = self
                .config
                .app_opener
                .open_app_background(&apps_dir.join(MAIN_APP));
            if let Err(err) = open_res {
                let _ = self
                    .handoff_confirm_tx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                let h_ref = Arc::clone(&handoff_arc);
                let _ = tokio::task::spawn_blocking(move || {
                    if let Some(mut h) = h_ref.lock().unwrap_or_else(|e| e.into_inner()).take() {
                        let _ = h.rollback();
                    }
                })
                .await;
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                st.handoff_confirm_active = false;
                st.monitor_update = json!({
                    "phase": "failed",
                    "current": old_ver,
                    "detail": format!("启动新版控制台失败，已回滚：{err}"),
                });
                return Err(ConsoleRpcError::helper_rejected(format!(
                    "启动新版控制台失败，已回滚：{err}"
                )));
            }

            // Await replacement console's `console-ready` asynchronously in a background
            // task so `run_console_dispatcher` stays unblocked to handle Console 2's
            // `auto-authorize` and `console-ready` frames!
            let confirm_timeout =
                Duration::from_millis(self.config.handoff_confirm_timeout_ms.max(100));
            if let Some(backend) = self.self_weak.get().and_then(Weak::upgrade) {
                let new_ver_task = new_ver.clone();
                let old_ver_task = old_ver.clone();
                tokio::spawn(async move {
                    let confirmed = match tokio::time::timeout(confirm_timeout, rx).await {
                        Ok(Ok(ver)) if ver == new_ver_task => Some(ver),
                        _ => None,
                    };
                    let _ = backend
                        .handoff_confirm_tx
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();

                    if let Some(confirmed_ver) = confirmed {
                        let h_ref = Arc::clone(&handoff_arc);
                        let commit_res = tokio::task::spawn_blocking(move || {
                            let mut h = h_ref
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .take()
                                .expect("handoff present");
                            let backup = h.commit()?;
                            let pruned = h.prune_old_backups().unwrap_or(0);
                            Ok::<(PathBuf, usize), UpdateError>((backup, pruned))
                        })
                        .await;
                        match commit_res {
                            Ok(Ok((backup_dir, pruned))) => {
                                {
                                    let mut st = backend
                                        .state
                                        .write()
                                        .unwrap_or_else(|e| e.into_inner());
                                    st.handoff_confirm_active = false;
                                    st.monitor_update = json!({
                                        "phase": "applied",
                                        "current": confirmed_ver,
                                        "backup": backup_dir.to_string_lossy(),
                                        "pruned": pruned,
                                        "detail": "已完成兼容界面热替换，现有连接保持不变",
                                    });
                                }
                                let _ =
                                    backend.console_events_tx.try_send(ConsoleEvent::Replace {
                                        v: crate::console::CONSOLE_PROTOCOL_VERSION,
                                        version: confirmed_ver,
                                    });
                                let snap = backend.status_snapshot().await;
                                let _ = backend
                                    .console_events_tx
                                    .try_send(ConsoleEvent::status(snap));
                                return;
                            }
                            Ok(Err(err)) => {
                                let msg = err.user_message();
                                let mut st = backend
                                    .state
                                    .write()
                                    .unwrap_or_else(|e| e.into_inner());
                                st.handoff_confirm_active = false;
                                st.monitor_update = json!({
                                    "phase": "failed",
                                    "current": old_ver_task,
                                    "detail": msg,
                                });
                                let _ = backend
                                    .console_events_tx
                                    .try_send(ConsoleEvent::error(None, msg));
                                return;
                            }
                            Err(_) => {}
                        }
                    }

                    // Timeout or cancelled without `console-ready` -> roll back atomically!
                    let h_ref = Arc::clone(&handoff_arc);
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Some(mut h) =
                            h_ref.lock().unwrap_or_else(|e| e.into_inner()).take()
                        {
                            let _ = h.rollback();
                        }
                    })
                    .await;
                    let msg = "新版控制台未在超时内完成握手，已自动回滚至原版本";
                    {
                        let mut st = backend.state.write().unwrap_or_else(|e| e.into_inner());
                        st.handoff_confirm_active = false;
                        st.monitor_update = json!({
                            "phase": "failed",
                            "current": old_ver_task,
                            "detail": msg,
                        });
                    }
                    let _ = backend
                        .console_events_tx
                        .try_send(ConsoleEvent::error(None, msg));
                    let snap = backend.status_snapshot().await;
                    let _ = backend
                        .console_events_tx
                        .try_send(ConsoleEvent::status(snap));
                });
            }

            return Ok(StandardActionResult {
                message: Some("正在启动新版控制台并等待握手确认".to_string()),
                authorized: None,
                data: Some(activating_snapshot),
            });
        }

        // Case 2: Backward-compatible pre-unpacked `<support_dir>/Updates/staged/<MAIN_APP>` path.
        if staged_unpacked_dir.join(MAIN_APP).is_dir() {
            let cur_fp = resident_fingerprint(&apps_dir.join(MAIN_APP).join("Contents"))
                .map_err(|e| ConsoleRpcError::helper_rejected(e.user_message()))?;
            let new_fp = resident_fingerprint(&staged_unpacked_dir.join(MAIN_APP).join("Contents"))
                .map_err(|e| ConsoleRpcError::helper_rejected(e.user_message()))?;
            if cur_fp != new_fp {
                let msg = "新版涉及常驻保护组件，请在方便中断时手动升级。现有连接未变";
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                st.monitor_update = json!({
                    "phase": "manual_required",
                    "current": old_ver,
                    "detail": msg,
                });
                return Ok(StandardActionResult {
                    message: Some(msg.to_string()),
                    authorized: None,
                    data: Some(st.monitor_update.clone()),
                });
            }
            atomic_swap_apps(&apps_dir, &staged_unpacked_dir)
                .map_err(|e| ConsoleRpcError::helper_rejected(e.user_message()))?;
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.monitor_update = json!({
                "phase": "applied",
                "current": old_ver,
                "detail": "已完成兼容界面热替换，现有连接保持不变",
            });
            return Ok(StandardActionResult {
                message: Some("已完成兼容界面热替换".to_string()),
                authorized: None,
                data: Some(st.monitor_update.clone()),
            });
        }

        Err(ConsoleRpcError::helper_rejected(
            "无待应用的 Clash Monitor 更新版本",
        ))
    }

    fn read_recent_log_lines(&self) -> Vec<String> {
        let path = self.config.support_dir.join(GATEWAY_LOG_FILE);
        let Ok(mut file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        else {
            return Vec::new();
        };
        let Ok(meta) = file.metadata() else {
            return Vec::new();
        };
        if !meta.file_type().is_file() || meta.uid() != self.config.uid {
            return Vec::new();
        }
        let end = meta.size();
        let start = end.saturating_sub(MAX_PANEL_LOG_READ_BYTES as u64);
        if file.seek(SeekFrom::Start(start)).is_err() {
            return Vec::new();
        }
        let mut buf = Vec::with_capacity(MAX_PANEL_LOG_READ_BYTES);
        if file
            .take(MAX_PANEL_LOG_READ_BYTES as u64)
            .read_to_end(&mut buf)
            .is_err()
        {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&buf);
        let all: Vec<String> = text.lines().map(ToOwned::to_owned).collect();
        let skip = all.len().saturating_sub(MAX_PANEL_LOG_LINES);
        all.into_iter().skip(skip).collect()
    }

    /// Evaluate failover `recheck_pool` eligibility under the strict 30-second
    /// monotonic cooldown (`PolicyEngine::can_recheck_pool_ns`), returning `true`
    /// iff a recheck cycle was admitted and started.
    pub fn try_begin_recheck_pool(&self, route_view_present: bool) -> bool {
        let now_ns = self.clock.now_ns();
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        if st.rechecking_pool || now_ns < st.next_recheck_ns {
            return false;
        }
        if !st.policy.trigger_recheck_pool_ns(now_ns, route_view_present) {
            return false;
        }
        st.rechecking_pool = true;
        st.next_recheck_ns = now_ns.saturating_add(RECHECK_POOL_COOLDOWN_NS);
        st.last_recheck_unix = Some(unix_now_secs());
        sync_gate_from_policy(&st.policy, &self.gate, now_ns);
        true
    }

    /// Mark an active `recheck_pool` run finished and record its diagnostic note.
    pub fn finish_recheck_pool(&self, note: String) {
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.rechecking_pool = false;
        st.route_note = note;
        self.vpn_wake.notify_one();
    }
}

fn format_redacted_server_hint(server: &str, port: u16) -> String {
    if server.is_empty() {
        return String::new();
    }
    if server.contains(':') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    }
}

fn extract_managed_failover_info(
    snap: &ManagedConfigSnapshot,
) -> (Option<String>, Option<String>, Vec<String>, Option<String>) {
    let entry_group = Some(snap.metadata().entry_group.clone());
    let mut fallback_group = None;
    let mut members = Vec::new();
    let mut test_url = None;
    if let Some(groups) = snap.config().get("proxy-groups").and_then(Value::as_array) {
        for g in groups {
            let Some(obj) = g.as_object() else { continue };
            if obj.get("type").and_then(Value::as_str) == Some("fallback") {
                fallback_group = obj.get("name").and_then(Value::as_str).map(ToOwned::to_owned);
                members = obj
                    .get("proxies")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                test_url = obj.get("url").and_then(Value::as_str).map(ToOwned::to_owned);
                break;
            }
        }
    }
    (entry_group, fallback_group, members, test_url)
}

fn is_pid_alive_non_zombie(pid: u32) -> bool {
    let Ok(pid_i32) = i32::try_from(pid) else {
        return false;
    };
    if pid_i32 <= 1 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` probes process existence without delivering a signal.
    let rc = unsafe { libc::kill(pid_i32, 0) };
    if rc != 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let expected = std::mem::size_of::<libc::proc_bsdinfo>();
        // SAFETY: `info` is a valid stack buffer of `expected` bytes.
        let written = unsafe {
            libc::proc_pidinfo(
                pid_i32,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast::<c_void>(),
                expected as c_int,
            )
        };
        if written <= 0 || (written as usize) < expected {
            return false;
        }
        // SAFETY: kernel filled `proc_bsdinfo`.
        let info = unsafe { info.assume_init() };
        // `SZOMB == 5` in Darwin `<sys/proc.h>`.
        return info.pbi_status != 5;
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

fn find_installed_claude_app(home: &Path) -> Option<PathBuf> {
    let candidates = [
        PathBuf::from("/Applications/Claude.app"),
        home.join("Applications/Claude.app"),
        home.join("Downloads/Claude.app"),
    ];
    candidates
        .into_iter()
        .find(|app| app.join("Contents/MacOS/Claude").is_file())
}

fn target_executable_paths(
    home: &Path,
    santa_var_root: &Path,
    uid: u32,
    target: &str,
) -> Vec<PathBuf> {
    match target {
        "claude" => vec![
            PathBuf::from("/Applications/Claude.app/Contents/MacOS/Claude"),
            home.join("Applications/Claude.app/Contents/MacOS/Claude"),
            home.join("Downloads/Claude.app/Contents/MacOS/Claude"),
            santa_var_root.join(format!(
                "ClashMonitor-{uid}/Claude.app/Contents/MacOS/Claude"
            )),
        ],
        "chrome" => vec![PathBuf::from(
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        )],
        "chromium" => vec![home.join(
            "Applications/Clash Chromium.app/Contents/Helpers/Chromium.app/Contents/MacOS/Chromium",
        )],
        _ => Vec::new(),
    }
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("open failed: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("fstat failed: {e}"))?;
    if !meta.file_type().is_file() || meta.size() == 0 || meta.size() > max_bytes as u64 {
        return Err("file is not a valid bounded regular file".into());
    }
    let mut buf = Vec::with_capacity(meta.size() as usize);
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    if buf.len() > max_bytes {
        return Err("file exceeded size cap during read".into());
    }
    Ok(buf)
}

impl ConsoleBackend for GatewayBackend {
    fn handshake_info(&self) -> HandshakeInfo {
        HandshakeInfo {
            gateway_version: GATEWAY_VERSION.to_string(),
            gateway_pid: std::process::id(),
            experimental_builtin_allowed: self.config.experimental_builtin_allowed,
            dns_capture_verified: self.config.dns_capture_verified,
        }
    }

    fn status_snapshot(&self) -> BoxFuture<'_, GatewayStatusEvent> {
        Box::pin(async move {
            let now_ns = self.clock.now_ns();
            let gate_metrics = self.gate.metrics();
            let (claude, claude_pid) = self.is_target_alive("claude");
            let (chrome, chrome_pid) = self.is_target_alive("chrome");
            let (chromium, chromium_pid) = self.is_target_alive("chromium");

            let builtin_available = true;

            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            let decision = st.policy.snapshot_ns(now_ns);
            let generation = st.effective_generation();
            let upstream = st.current_upstream_port(&self.config);
            let mut config_summary = ProxyConfigSummary::from(&st.cached_config_status);
            let cm_core_profile = self.cm_core.profile();
            let cm_core_ready = self.cm_core.is_configured();
            if let Some(ref cm_prof) = cm_core_profile {
                if cm_core_ready
                    && (st.mode == ProxyMode::BuiltinAppOnly
                        || config_summary.active_snapshot_id.is_none())
                {
                    let all_ip_literals = cm_prof.nodes.iter().all(|n| n.host_kind() == "ip");
                    config_summary.active_snapshot_id = Some("cm-core".to_string());
                    config_summary.active_digest_v2 = self.cm_core.digest_v2();
                    config_summary.active_node_count = cm_prof.nodes.len();
                    config_summary.active_entry_group = Some("cm-core".to_string());
                    config_summary.active_bootstrap_policy = Some(if all_ip_literals {
                        crate::mihomo::BootstrapPolicy::IpOnlyZeroBootstrapDns
                    } else {
                        crate::mihomo::BootstrapPolicy::ExplicitBootstrapDns
                    });
                }
            }
            let builtin_configured = config_summary.active_snapshot_id.is_some() || cm_core_ready;

            let (primary_available, backup_healthy, backup_total) = match st.mode {
                ProxyMode::ExternalTun => match &st.route_view {
                    Some(v) => (decision.permitted || st.policy.tun_current_ns(now_ns), v.healthy_backups, v.total_backups),
                    None => (decision.permitted, 0, 0),
                },
                ProxyMode::BuiltinAppOnly => {
                    let primary = cm_core_ready
                        || st
                            .mihomo_hb
                            .as_ref()
                            .is_some_and(|m| m.active && m.listener_owned)
                        || decision.permitted;
                    let cm_backups = cm_core_profile
                        .as_ref()
                        .filter(|_| cm_core_ready)
                        .map(|p| p.nodes.len().saturating_sub(1))
                        .unwrap_or(0);
                    (primary, 0, cm_backups)
                }
            };
            let backup_summary = format_backup_summary(primary_available, backup_healthy, backup_total);

            let failover = self.build_failover_summary(&st, now_ns);
            let leases = self.compute_leases_summary(&st, now_ns);
            let pending_checks = if decision.permitted {
                Vec::new()
            } else {
                self.compute_pending_checks(&st, now_ns)
            };

            let controller_ok = match st.mode {
                ProxyMode::ExternalTun => st.policy.tun_current_ns(now_ns),
                ProxyMode::BuiltinAppOnly => {
                    cm_core_ready
                        || st
                            .mihomo_hb
                            .as_ref()
                            .is_some_and(|m| m.active && m.listener_owned)
                }
            };
            let entry_group = if st.mode == ProxyMode::BuiltinAppOnly && cm_core_ready {
                Some("cm-core".to_string())
            } else {
                st.selected_group
                    .clone()
                    .or_else(|| config_summary.active_entry_group.clone())
            };
            let active_leaf = if st.mode == ProxyMode::BuiltinAppOnly && cm_core_ready {
                self.cm_core.active_node_name().or_else(|| st.selected_leaf.clone())
            } else {
                st.selected_leaf.clone()
            };
            let active_protocol = if st.mode == ProxyMode::BuiltinAppOnly && cm_core_ready {
                self.cm_core
                    .active_protocol()
                    .or_else(|| st.selected_protocol.clone())
            } else {
                st.selected_protocol.clone()
            };
            let dns_bootstrap_policy = if st.mode == ProxyMode::BuiltinAppOnly {
                config_summary.active_bootstrap_policy
            } else {
                None
            };
            let dns_boundary_note = match st.mode {
                ProxyMode::ExternalTun => EXTERNAL_DNS_BOUNDARY_NOTE.to_string(),
                ProxyMode::BuiltinAppOnly => BUILTIN_DNS_BOUNDARY_NOTE.to_string(),
            };

            let proxy = ProxyStatusSummary {
                mode: st.mode,
                mode_experimental: st.mode.is_builtin(),
                builtin_available,
                builtin_configured,
                dns_capture_verified: self.config.dns_capture_verified,
                dns_boundary_note,
                dns_bootstrap_policy,
                generation,
                groups_revision: st.groups_revision,
                controller_ok,
                upstream_port: upstream,
                entry_group,
                active_leaf,
                active_protocol,
                selection_mode: st.selection_mode,
                backup_summary,
                backup_healthy_count: backup_healthy,
                backup_total_count: backup_total,
                leases,
                block_reason: if decision.permitted {
                    None
                } else {
                    Some(decision.reason.clone())
                },
                pending_checks,
                failover,
                config: config_summary,
            };

            let tun_current = decision.tun_current;
            let tun_reason = if !tun_current && st.policy.tun_device() != "" {
                "TUN 状态已过期 · 受保护应用已断网".to_string()
            } else {
                st.policy.tun_reason().to_string()
            };

            let code_available = st
                .code_pid
                .is_some_and(|pid| st.code_launchers.contains(&pid));
            let outside_claude = match &st.outside_claude {
                None => -1,
                Some(pids) => pids.len() as i64,
            };
            let santa = if !st.santa_required {
                json!({"ok": false, "enabled": false, "detail": "尚未接入 Santa"})
            } else if !decision.audit_current {
                json!({"ok": false, "enabled": true, "detail": "等待核验 Santa 启动规则"})
            } else {
                st.santa_json.clone()
            };

            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            let channel_times = |ch: CheckChannel| -> Value {
                let checked = st.release_schedule.last_checked_ns(ch).map(|ts| {
                    let ago_secs = now_ns.saturating_sub(ts) as f64 / (NS_PER_SEC as f64);
                    (now_unix - ago_secs).max(0.0)
                });
                let due = st
                    .release_schedule
                    .remaining_ms(ch)
                    .map(|rem_ms| now_unix + (rem_ms as f64 / 1000.0));
                json!({
                    "checked": checked,
                    "due": due,
                })
            };
            let check_schedule = json!({
                "desktop": channel_times(CheckChannel::Desktop),
                "monitor": channel_times(CheckChannel::Monitor),
                "interval_hours": st.release_schedule.interval_ns() / (3600 * NS_PER_SEC),
                "desktop_failures": st.release_schedule.failure_count(CheckChannel::Desktop),
                "monitor_failures": st.release_schedule.failure_count(CheckChannel::Monitor),
                "desktop_remaining_ms": st.release_schedule.remaining_ms(CheckChannel::Desktop),
                "monitor_remaining_ms": st.release_schedule.remaining_ms(CheckChannel::Monitor),
            });

            let mut runtime_map = serde_json::Map::new();
            runtime_map.insert("service".to_string(), json!(GATEWAY_VERSION));
            runtime_map.insert("transfer".to_string(), json!(GATEWAY_VERSION));
            runtime_map.insert("pid".to_string(), json!(std::process::id()));
            runtime_map.insert("busy".to_string(), json!(st.handoff_confirm_active));
            if let Some(existing) = st.runtime_handoff.as_object() {
                for (k, v) in existing {
                    if !matches!(k.as_str(), "service" | "transfer" | "pid" | "busy") {
                        runtime_map.insert(k.clone(), v.clone());
                    }
                }
            }
            let runtime = Value::Object(runtime_map);

            GatewayStatusEvent {
                ready: decision.permitted,
                manual: decision.manual,
                firewall: decision.audit_current,
                audited_processes: st.policy.audit_count().max(0) as u64,
                outside_claude,
                santa,
                claude_updates: if decision.audit_current {
                    st.claude_updates.clone()
                } else {
                    None
                },
                desktop_update: st.desktop_update.clone(),
                monitor_update: st.monitor_update.clone(),
                runtime,
                check_schedule,
                monitoring: st
                    .leak_monitor
                    .snapshot(now_ns, decision.permitted, generation),
                tun: tun_current,
                tun_device: if tun_current {
                    st.policy.tun_device().to_string()
                } else {
                    String::new()
                },
                tun_reason,
                managed: st.mode.is_builtin(),
                reason: decision.reason,
                claude,
                claude_pid,
                chrome,
                chrome_pid,
                chromium,
                chromium_pid,
                code_available,
                code_sessions: st.code_sessions,
                code_entry: st.code_entry.clone(),
                upstream,
                route: st
                    .route_view
                    .as_ref()
                    .map(ObservedFailoverView::summary_map)
                    .unwrap_or_default(),
                route_note: st.route_note.clone(),
                latency: st.latency_ms,
                connections: gate_metrics.active_connections,
                pending: gate_metrics.pending_connections,
                port: self.app_port,
                vpn: decision.vpn_current,
                vpn_result: st.vpn_result.clone(),
                upload: gate_metrics.upload_bytes,
                download: gate_metrics.download_bytes,
                proxy,
            }
        })
    }

    fn proxy_list(&self) -> BoxFuture<'_, Result<ProxyListView, ConsoleRpcError>> {
        Box::pin(async move {
            let (mode, generation, groups_revision, selected_leaf, delay_cache) = {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                (
                    st.mode,
                    st.effective_generation(),
                    st.groups_revision,
                    st.selected_leaf.clone(),
                    st.delay_cache.clone(),
                )
            };

            if mode == ProxyMode::BuiltinAppOnly {
                // First check self-developed pure-Rust `cm-core` profile (zero Mihomo binary required!).
                if let Some(cm_prof) = self.cm_core.profile() {
                    let current = self.cm_core.active_node_name();
                    let members: Vec<ProxyListMember> = cm_prof
                        .nodes
                        .iter()
                        .map(|n| {
                            let name = n.name().to_string();
                            let cooldown_remaining_ms =
                                self.delay_limiter.cooldown_remaining_ms(&name);
                            let probe = match delay_cache.get(&name) {
                                Some(cached) => ProxyNodeProbeView {
                                    state: cached.state.clone(),
                                    delay_ms: cached.delay_ms,
                                    cooldown_remaining_ms,
                                    probed_at_unix_secs: cached.probed_at_unix_secs,
                                },
                                None => ProxyNodeProbeView {
                                    state: "待测".to_string(),
                                    delay_ms: None,
                                    cooldown_remaining_ms,
                                    probed_at_unix_secs: None,
                                },
                            };
                            ProxyListMember {
                                name,
                                kind: ProxyMemberKind::Leaf,
                                proxy_type: n.protocol_label().to_string(),
                                server_hint: Some(n.server_hint()),
                                host_kind: Some(n.host_kind().to_string()),
                                tls: Some(true),
                                probe,
                            }
                        })
                        .collect();
                    return Ok(ProxyListView {
                        mode,
                        generation,
                        groups_revision,
                        editable: true,
                        readonly_reason: None,
                        entry_group: Some("cm-core".to_string()),
                        groups: vec![ProxyListGroup {
                            name: "cm-core".to_string(),
                            group_type: "select".to_string(),
                            current,
                            selectable: true,
                            members,
                        }],
                    });
                }

                let support_dir = self.config.support_dir.clone();
                let active_snap = tokio::task::spawn_blocking(move || {
                    ManagedConfigStore::new(&support_dir).load_active()
                })
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                .map_err(ConsoleRpcError::from)?;

                let Some(snap) = active_snap else {
                    return Ok(ProxyListView {
                        mode,
                        generation,
                        groups_revision,
                        editable: false,
                        readonly_reason: Some("尚未导入内置本地代理配置".to_string()),
                        entry_group: None,
                        groups: Vec::new(),
                    });
                };
                let live_proxies = match self.get_helper_client().await {
                    Some(helper) => helper.get_proxies().await.ok(),
                    None => None,
                };
                return Ok(self.build_builtin_proxy_list_from_snapshot(
                    &snap,
                    live_proxies.as_ref(),
                    generation,
                    groups_revision,
                    selected_leaf.as_deref(),
                    &delay_cache,
                ));
            }

            // External Clash Verge TUN mode.
            let (ctrl_mode, listeners, proxies) = match self.inspect_external_controller().await {
                Ok(v) => v,
                Err(_) => {
                    return Ok(ProxyListView {
                        mode,
                        generation,
                        groups_revision,
                        editable: false,
                        readonly_reason: Some("外部 Clash Verge 控制器未就绪".to_string()),
                        entry_group: None,
                        groups: Vec::new(),
                    });
                }
            };

            let raw_proxies_map: serde_json::Map<String, Value> = proxies
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        json!({
                            "type": v.kind,
                            "now": v.now,
                            "all": v.all,
                            "dialer-proxy": v.dialer_proxy,
                        }),
                    )
                })
                .collect();
            let entry_group = validate_external_entry(
                &listeners,
                &raw_proxies_map,
                self.config.external_upstream_port,
            )
            .ok();

            let fallback_group = entry_group.as_deref().and_then(|eg| {
                proxies.get(eg).and_then(|g| {
                    g.all.iter().find(|m| {
                        proxies
                            .get(*m)
                            .is_some_and(|p| p.kind.eq_ignore_ascii_case("fallback"))
                    })
                })
            });

            let isolated = entry_group.as_deref().is_some_and(|eg| {
                is_external_group_isolated(
                    eg,
                    fallback_group.map(String::as_str),
                    &proxies,
                    &listeners,
                    &ctrl_mode,
                )
            });

            let mut groups = Vec::new();
            if let Some(ref eg) = entry_group {
                let mut visit_groups = vec![eg.clone()];
                if let Some(fb) = fallback_group {
                    visit_groups.push(fb.clone());
                }
                for gname in visit_groups {
                    let Some(gentry) = proxies.get(&gname) else {
                        continue;
                    };
                    let selectable =
                        isolated && gentry.kind.eq_ignore_ascii_case("selector");
                    let mut members = Vec::with_capacity(gentry.all.len());
                    for mname in &gentry.all {
                        let mentry = proxies.get(mname);
                        let is_leaf = mentry.is_some_and(ControllerProxyEntry::is_leaf);
                        let cooldown_remaining_ms =
                            self.delay_limiter.cooldown_remaining_ms(mname);
                        let probe = match delay_cache.get(mname) {
                            Some(cached) => ProxyNodeProbeView {
                                state: cached.state.clone(),
                                delay_ms: cached.delay_ms,
                                cooldown_remaining_ms,
                                probed_at_unix_secs: cached.probed_at_unix_secs,
                            },
                            None => ProxyNodeProbeView {
                                state: "待测".to_string(),
                                delay_ms: None,
                                cooldown_remaining_ms,
                                probed_at_unix_secs: None,
                            },
                        };
                        members.push(ProxyListMember {
                            name: mname.clone(),
                            kind: if is_leaf {
                                ProxyMemberKind::Leaf
                            } else {
                                ProxyMemberKind::Group
                            },
                            proxy_type: mentry
                                .map(|m| m.kind.to_ascii_lowercase())
                                .unwrap_or_else(|| "unknown".to_string()),
                            server_hint: None,
                            host_kind: None,
                            tls: None,
                            probe,
                        });
                    }
                    groups.push(ProxyListGroup {
                        name: gname,
                        group_type: gentry.kind.to_ascii_lowercase(),
                        current: gentry.now.clone(),
                        selectable,
                        members,
                    });
                }
            }

            Ok(ProxyListView {
                mode,
                generation,
                groups_revision,
                editable: isolated,
                readonly_reason: if isolated {
                    None
                } else {
                    Some(FAILOVER_UNSHARED_NOTE.to_string())
                },
                entry_group,
                groups,
            })
        })
    }

    fn proxy_set_mode(
        &self,
        req: ProxySetModeRequest,
    ) -> BoxFuture<'_, Result<ProxySetModeResult, ConsoleRpcError>> {
        Box::pin(async move {
            let now_ns = self.clock.now_ns();
            if req.mode == ProxyMode::BuiltinAppOnly && !req.acknowledge_experimental {
                return Err(ConsoleRpcError::unauthorized(
                    "switching to builtin_app_only requires acknowledge_experimental=true",
                ));
            }

            let _io_guard = self.config_io_lock.lock().await;

            // Phase 1a: Optimistic generation check without touching disk.
            {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                validate_expected_generation(req.expected_generation, st.effective_generation())?;
            }

            // Phase 1b: Blocking disk reads/writes (`fsync`) run strictly OUTSIDE `state` RwLock.
            let support_dir = self.config.support_dir.clone();
            let app_port = self.app_port;
            let req_mode = req.mode;
            let req_ack = req.acknowledge_experimental;
            let cm_core_driver = self.cm_core.active_driver();
            let cm_core_ready = cm_core_driver.is_some();
            let (active_snap, new_pin, refreshed_status, refreshed_failover) =
                tokio::task::spawn_blocking(move || -> Result<_, ConsoleRpcError> {
                    let config_store = ManagedConfigStore::new(&support_dir);
                    let active_snap = if req_mode == ProxyMode::BuiltinAppOnly {
                        match config_store.load_active().map_err(ConsoleRpcError::from)? {
                            Some(snap) => Some(snap),
                            None if cm_core_ready => None,
                            None => {
                                return Err(ConsoleRpcError::no_builtin_config(
                                    "尚未导入已验证的内置代理配置，请先在「代理」页导入 cm-core 节点或本地配置",
                                ));
                            }
                        }
                    } else {
                        None
                    };
                    let mode_store = ProxyModeStore::new(&support_dir);
                    mode_store
                        .save_mode(req_mode, req_ack)
                        .map_err(ConsoleRpcError::from)?;
                    let _ = save_gateway_port_record(
                        &support_dir,
                        app_port,
                        req_mode.is_builtin(),
                    );
                    let pin_store = PinStore::new(&support_dir);
                    let new_pin = pin_store.read_v2_pin(req_mode).ok().flatten();
                    let status = config_store.status().unwrap_or_else(|_| empty_snapshot_status());
                    let failover_info = active_snap.as_ref().map(|s| {
                        let (group, fallback_group, members, test_url) =
                            extract_managed_failover_info(s);
                        CachedManagedFailoverInfo {
                            digest_v2: s.metadata().digest_v2.clone(),
                            group,
                            fallback_group,
                            members,
                            test_url,
                        }
                    });
                    Ok((active_snap, new_pin, status, failover_info))
                })
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))??;

            // Phase 1c: Pure in-memory state transition & fail-closed Gate revocation.
            let (new_gen, groups_rev) = {
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                st.cached_config_status = refreshed_status;
                if let Some(info) = refreshed_failover {
                    st.cached_managed_failover = Some(info);
                }
                match req.mode {
                    ProxyMode::ExternalTun => st.cached_external_pin = new_pin.clone(),
                    ProxyMode::BuiltinAppOnly => st.cached_managed_pin = new_pin.clone(),
                }
                let new_gen =
                    st.rebuild_policy_fail_closed(now_ns, req.mode, new_pin, false, &self.config);
                st.groups_revision = st.groups_revision.saturating_add(1);
                st.selection_mode = ProxySelectionMode::Unknown;
                st.selected_group = active_snap
                    .as_ref()
                    .map(|s| s.metadata().entry_group.clone());
                st.selected_leaf = None;
                st.selected_protocol = None;
                st.restart_backoff.acknowledge_user_reset();
                st.route_note = format!("已切换至 {}，正在重新验证保护", req.mode);
                st.managed_credentials = None;

                // Immediately revoke Gate and switch upstream (NEVER leave ExternalPlain
                // armed when switching to BuiltinAppOnly!).
                if req.mode == ProxyMode::ExternalTun {
                    self.gate.set_upstream(
                        UpstreamMode::ExternalPlain {
                            port: self.config.external_upstream_port,
                        },
                        "切换到外部 Clash Verge TUN 模式 · 等待重新验证",
                    );
                } else if let Some(ref drv) = cm_core_driver {
                    st.selected_group = Some("cm-core".to_string());
                    st.selected_leaf = Some(drv.active_node_name());
                    st.selected_protocol = Some(drv.kind().to_string());
                    self.gate.set_upstream(
                        UpstreamMode::DirectOutbound(Arc::clone(drv)),
                        "切换到自研 Rust 安全内核 (cm-core) · 等待重新验证",
                    );
                } else {
                    self.gate.set_upstream(
                        UpstreamMode::ManagedUnconfigured,
                        "切换到内置应用专用模式 · 等待重新验证",
                    );
                }
                sync_gate_from_policy(&st.policy, &self.gate, now_ns);

                (new_gen, st.groups_revision)
            };

            // Phase 2: Coordinate `cm-helper` if currently connected (eliminates cm-core/Mihomo split-brain!).
            let mut restart_required = true;
            if let Some(helper) = self.get_helper_client().await {
                match req.mode {
                    ProxyMode::ExternalTun => {
                        let _ = helper.stop_managed_core("switched to external_tun").await;
                        restart_required = helper.hello().mode != HelperModeWire::External;
                    }
                    ProxyMode::BuiltinAppOnly => {
                        if cm_core_ready {
                            if helper.hello().mode == HelperModeWire::External {
                                restart_required = false;
                            } else {
                                let _ = helper.stop_managed_core("switched to cm-core").await;
                                restart_required = true;
                            }
                        } else if let Some(ref snap) = active_snap {
                            if helper.hello().mode == HelperModeWire::Managed {
                                let raw_bytes = ZeroizingBuf::from_vec_min_capacity(
                                    snap.canonical_config_bytes()
                                        .map_err(ConsoleRpcError::from)?,
                                    0,
                                );
                                match helper
                                    .apply_managed_config_bytes(
                                        raw_bytes.as_slice(),
                                        &snap.metadata().digest_v2,
                                    )
                                    .await
                                {
                                    Ok(applied) => {
                                        let mut st =
                                            self.state.write().unwrap_or_else(|e| e.into_inner());
                                        if !st.policy.closed()
                                            && st.mode == ProxyMode::BuiltinAppOnly
                                        {
                                            st.managed_credentials =
                                                Some(Arc::clone(&applied.proxy_credentials));
                                            self.gate.set_upstream(
                                                UpstreamMode::ManagedAuth {
                                                    port: self.config.managed_upstream_port,
                                                    creds: applied.proxy_credentials,
                                                },
                                                "内置 Mihomo 配置已加载 · 等待重新验证",
                                            );
                                            restart_required = false;
                                        }
                                    }
                                    Err(e) => {
                                        return Err(ConsoleRpcError::helper_rejected(
                                            e.to_string(),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            self.vpn_wake.notify_one();
            Ok(ProxySetModeResult {
                mode: req.mode,
                generation: new_gen,
                groups_revision: groups_rev,
                restart_required,
                message: format!("已切换至 {} 模式，需完成保护核验后恢复放行", req.mode),
            })
        })
    }

    fn proxy_select(
        &self,
        req: ProxySelectRequest,
    ) -> BoxFuture<'_, Result<ProxySelectResult, ConsoleRpcError>> {
        Box::pin(async move {
            let now_ns = self.clock.now_ns();
            if req.group.eq_ignore_ascii_case("GLOBAL")
                || crate::digest::is_reserved_proxy_name(&req.group)
                || crate::digest::is_reserved_proxy_name(&req.node)
            {
                return Err(ConsoleRpcError::invalid_node(
                    "GLOBAL 或保留目标不可手动切换",
                ));
            }

            let mode = {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                validate_expected_generation(req.expected_generation, st.effective_generation())?;
                st.mode
            };

            if mode == ProxyMode::BuiltinAppOnly {
                if self.cm_core.is_configured() {
                    // Validate group == "cm-core" and node existence BEFORE revoking Gate!
                    if req.group != "cm-core" {
                        return Err(ConsoleRpcError::invalid_node(
                            "自研内核模式下仅支持切换 cm-core 组节点",
                        ));
                    }
                    if !self.cm_core.has_node(&req.node) {
                        return Err(ConsoleRpcError::invalid_node(format!(
                            "节点不存在：{}",
                            req.node
                        )));
                    }

                    // Revoke old traffic BEFORE switching driver!
                    let new_gen = {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        validate_expected_generation(
                            req.expected_generation,
                            st.effective_generation(),
                        )?;
                        let g = st.revoke_and_bump_generation(
                            now_ns,
                            "切换自研内核节点 · 已撤销旧放行并等待重新验证",
                        );
                        self.gate
                            .block("切换自研内核节点 · 已撤销旧放行并等待重新验证");
                        g
                    };

                    let cm_core = Arc::clone(&self.cm_core);
                    let node_for_select = req.node.clone();
                    let new_driver = tokio::task::spawn_blocking(move || {
                        cm_core.select_node(&node_for_select)
                    })
                    .await
                    .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                    .map_err(ConsoleRpcError::invalid_node)?;
                    let proto_kind = new_driver.kind().to_string();
                    let digest = self.cm_core.digest_v2().unwrap_or_default();
                    let next_epoch = format!("cm-core:{}:{digest}", req.node);
                    self.gate.set_upstream(
                        UpstreamMode::DirectOutbound(new_driver),
                        "已切换自研内核节点 · 等待重新验证",
                    );
                    let groups_rev = {
                        let now_after = self.clock.now_ns();
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        st.selected_group = Some("cm-core".to_string());
                        st.selected_leaf = Some(req.node.clone());
                        st.selected_protocol = Some(proto_kind);
                        st.selection_mode = ProxySelectionMode::Manual;
                        st.groups_revision = st.groups_revision.saturating_add(1);
                        if st.policy.audit_current_ns(now_after) {
                            let _ = st.policy.step_ns(
                                now_after,
                                Event::ManagedEpochChange {
                                    epoch: Some(next_epoch.clone()),
                                    filter_error: false,
                                    reason: Some(format!("已切换自研内核节点「{}」", req.node)),
                                },
                            );
                            let _ = st.policy.step_ns(
                                now_after,
                                Event::TunUpdate {
                                    ok: true,
                                    device: APP_SCOPE.to_string(),
                                    reason: format!(
                                        "自研内核已切换至「{}」· 等待重新核验",
                                        req.node
                                    ),
                                    managed_epoch: Some(next_epoch),
                                },
                            );
                            sync_gate_from_policy(&st.policy, &self.gate, now_after);
                        }
                        st.groups_revision
                    };
                    self.vpn_wake.notify_one();
                    return Ok(ProxySelectResult {
                        group: "cm-core".to_string(),
                        node: req.node,
                        generation: new_gen,
                        groups_revision: groups_rev,
                        selection_mode: ProxySelectionMode::Manual,
                    });
                }

                // Dry-run validate against active committed snapshot outside `state` lock.
                let support_dir = self.config.support_dir.clone();
                let snap = tokio::task::spawn_blocking(move || {
                    ManagedConfigStore::new(&support_dir).load_active()
                })
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                .map_err(ConsoleRpcError::from)?
                .ok_or_else(|| {
                    ConsoleRpcError::no_builtin_config("尚未导入内置本地代理配置")
                })?;
                let valid_member = snap
                    .config()
                    .get("proxy-groups")
                    .and_then(Value::as_array)
                    .is_some_and(|groups| {
                        groups.iter().any(|g| {
                            g.get("name").and_then(Value::as_str) == Some(req.group.as_str())
                                && g.get("type").and_then(Value::as_str) == Some("select")
                                && g.get("proxies")
                                    .and_then(Value::as_array)
                                    .is_some_and(|arr| {
                                        arr.iter()
                                            .any(|m| m.as_str() == Some(req.node.as_str()))
                                    })
                        })
                    });
                if !valid_member {
                    return Err(ConsoleRpcError::invalid_node(
                        "目标代理组不存在、非 select 类型或不含该成员",
                    ));
                }

                // Revoke Gate & PolicyEngine BEFORE mutating Mihomo controller!
                let new_gen = {
                    let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                    validate_expected_generation(
                        req.expected_generation,
                        st.effective_generation(),
                    )?;
                    let g = st.revoke_and_bump_generation(
                        now_ns,
                        "切换内置代理节点 · 已撤销旧放行并等待重新验证",
                    );
                    self.gate.block("切换内置代理节点 · 已撤销旧放行并等待重新验证");
                    g
                };

                if let Some(helper) = self.get_helper_client().await {
                    helper
                        .proxy_select(&req.group, &req.node)
                        .await
                        .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?;
                }

                let groups_rev = {
                    let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                    st.selected_group = Some(req.group.clone());
                    st.selected_leaf = Some(req.node.clone());
                    st.selection_mode = ProxySelectionMode::Manual;
                    st.groups_revision = st.groups_revision.saturating_add(1);
                    st.groups_revision
                };
                self.vpn_wake.notify_one();
                return Ok(ProxySelectResult {
                    group: req.group,
                    node: req.node,
                    generation: new_gen,
                    groups_revision: groups_rev,
                    selection_mode: ProxySelectionMode::Manual,
                });
            }

            // External Clash Verge TUN mode: enforce selector isolation + dry-run validation.
            let _io_guard = self.config_io_lock.lock().await;
            if self.current_mode() != ProxyMode::ExternalTun {
                return Err(ConsoleRpcError::invalid_node("代理模式已变化，重新核验"));
            }
            let (ctrl_mode, listeners, proxies) = self.inspect_external_controller().await?;
            let raw_proxies_map: serde_json::Map<String, Value> = proxies
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        json!({
                            "type": v.kind,
                            "now": v.now,
                            "all": v.all,
                            "dialer-proxy": v.dialer_proxy,
                        }),
                    )
                })
                .collect();
            let entry_group = validate_external_entry(
                &listeners,
                &raw_proxies_map,
                self.config.external_upstream_port,
            )
            .map_err(|e| ConsoleRpcError::invalid_node(e.to_string()))?;
            let fallback_group = proxies.get(&entry_group).and_then(|g| {
                g.all.iter().find(|m| {
                    proxies
                        .get(*m)
                        .is_some_and(|p| p.kind.eq_ignore_ascii_case("fallback"))
                })
            });
            if !is_external_group_isolated(
                &entry_group,
                fallback_group.map(String::as_str),
                &proxies,
                &listeners,
                &ctrl_mode,
            ) {
                return Err(ConsoleRpcError::group_unshared(FAILOVER_UNSHARED_NOTE));
            }

            let target_group = proxies.get(&req.group).ok_or_else(|| {
                ConsoleRpcError::invalid_node("目标代理组不存在")
            })?;
            if req.group != entry_group
                || !target_group.kind.eq_ignore_ascii_case("selector")
                || !target_group.all.iter().any(|m| m == &req.node)
            {
                return Err(ConsoleRpcError::invalid_node(
                    "仅允许切换专用入口选择器组内已验证成员",
                ));
            }

            // Dry-run validate route with the proposed selection before revoking/writing.
            let mut dry_map = raw_proxies_map;
            if let Some(entry_obj) = dry_map.get_mut(&req.group).and_then(Value::as_object_mut) {
                entry_obj.insert("now".to_string(), Value::String(req.node.clone()));
            }
            validate_external_entry(&listeners, &dry_map, self.config.external_upstream_port)
                .map_err(|e| ConsoleRpcError::invalid_node(e.to_string()))?;

            // Revoke Gate & PolicyEngine BEFORE mutating external controller!
            let new_gen = {
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                validate_expected_generation(req.expected_generation, st.effective_generation())?;
                let g = st.revoke_and_bump_generation(
                    now_ns,
                    "切换代理节点 · 已撤销旧放行并等待重新验证",
                );
                self.gate.block("切换代理节点 · 已撤销旧放行并等待重新验证");
                g
            };

            let sock = self
                .config
                .find_external_controller_socket()
                .ok_or_else(|| ConsoleRpcError::helper_rejected("外部 Clash 控制器未就绪"))?;
            let client = UnixHttpClient::new(sock);
            client
                .put_select(&req.group, &req.node)
                .await
                .map_err(ConsoleRpcError::from)?;

            let sel_mode = if fallback_group.is_some_and(|fb| fb == &req.node) {
                ProxySelectionMode::Automatic
            } else {
                ProxySelectionMode::Manual
            };
            let groups_rev = {
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                st.selected_group = Some(req.group.clone());
                st.selected_leaf = Some(req.node.clone());
                st.selection_mode = sel_mode;
                st.groups_revision = st.groups_revision.saturating_add(1);
                st.groups_revision
            };
            self.vpn_wake.notify_one();

            Ok(ProxySelectResult {
                group: req.group,
                node: req.node,
                generation: new_gen,
                groups_revision: groups_rev,
                selection_mode: sel_mode,
            })
        })
    }

    fn proxy_probe_delay(
        &self,
        req: ProxyProbeDelayRequest,
    ) -> BoxFuture<'_, Result<ProxyProbeDelayResult, ConsoleRpcError>> {
        Box::pin(async move {
            let test_url = req
                .test_url
                .unwrap_or_else(|| DEFAULT_DELAY_TEST_URL.to_string());
            if !TEST_URLS.contains(&test_url.as_str()) {
                return Err(ConsoleRpcError::invalid_node(
                    "delay probe URL must be in server TEST_URLS allowlist",
                ));
            }
            let mode = self.current_mode();

            // Active single-shot leaf delay probe: NEVER alters Gate or PolicyEngine!
            let delay_ms = if mode == ProxyMode::BuiltinAppOnly {
                if self.cm_core.is_configured() {
                    let drv = self
                        .cm_core
                        .driver_for_node(&req.node)
                        .map_err(ConsoleRpcError::invalid_node)?;
                    let _permit = self
                        .delay_limiter
                        .try_acquire(&req.node, &test_url)
                        .map_err(ConsoleRpcError::from)?;
                    let probe = drv
                        .probe_rtt(Duration::from_millis(DELAY_PROBE_TIMEOUT_MS))
                        .await
                        .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?;
                    probe.rtt_ms
                } else {
                // Verify `req.node` is a leaf node in the active built-in snapshot outside `state` lock.
                let support_dir = self.config.support_dir.clone();
                let node_name = req.node.clone();
                let is_leaf = tokio::task::spawn_blocking(move || {
                    ManagedConfigStore::new(&support_dir)
                        .load_active()
                        .map(|opt| {
                            opt.is_some_and(|snap| {
                                snap.config()
                                    .get("proxies")
                                    .and_then(Value::as_array)
                                    .is_some_and(|arr| {
                                        arr.iter().any(|n| {
                                            n.get("name").and_then(Value::as_str)
                                                == Some(node_name.as_str())
                                        })
                                    })
                            })
                        })
                })
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                .map_err(ConsoleRpcError::from)?;
                if !is_leaf {
                    return Err(ConsoleRpcError::invalid_node(
                        "目标不是已配置的内建叶子节点",
                    ));
                }
                let _permit = self
                    .delay_limiter
                    .try_acquire(&req.node, &test_url)
                    .map_err(ConsoleRpcError::from)?;
                let helper = self.get_helper_client().await.ok_or_else(|| {
                    ConsoleRpcError::helper_rejected("内置 cm-helper 未连接，无法测速")
                })?;
                helper
                    .delay_probe(&req.node, &test_url, DELAY_PROBE_TIMEOUT_MS as u32)
                    .await
                    .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                }
            } else {
                let sock = self
                    .config
                    .find_external_controller_socket()
                    .ok_or_else(|| ConsoleRpcError::helper_rejected("外部 Clash 控制器未就绪"))?;
                let client = UnixHttpClient::new(sock);
                let proxies = client.get_proxies().await.map_err(ConsoleRpcError::from)?;
                let res = self
                    .delay_limiter
                    .probe_leaf_delay_checked(&client, &proxies, &req.node, &test_url)
                    .await
                    .map_err(ConsoleRpcError::from)?;
                res.delay_ms
            };

            let probed_at_ns = self.clock.now_ns();
            {
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                st.delay_cache.insert(
                    req.node.clone(),
                    CachedDelayEntry {
                        delay_ms: Some(delay_ms),
                        state: "ok".to_string(),
                        probed_at_unix_secs: Some(unix_now_secs()),
                    },
                );
            }

            Ok(ProxyProbeDelayResult {
                node: req.node,
                test_url,
                delay_ms,
                probed_at_ns,
                cooldown_ms: 3_000,
            })
        })
    }

    fn proxy_trust_failover(
        &self,
        req: ProxyTrustFailoverRequest,
    ) -> BoxFuture<'_, Result<ProxyFailoverMutationResult, ConsoleRpcError>> {
        Box::pin(async move {
            let now_ns = self.clock.now_ns();
            let _io_guard = self.config_io_lock.lock().await;

            let (mode, actual_digest) = {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                validate_expected_generation(req.expected_generation, st.effective_generation())?;

                let actual_digest = match st.mode {
                    ProxyMode::BuiltinAppOnly => st
                        .cached_managed_failover
                        .as_ref()
                        .map(|i| i.digest_v2.clone())
                        .ok_or_else(|| {
                            ConsoleRpcError::no_builtin_config("尚未导入内置本地代理配置")
                        })?,
                    ProxyMode::ExternalTun => {
                        let view = st.route_view.as_ref().ok_or_else(|| {
                            ConsoleRpcError::invalid_node("当前未观察到可信任的外部自动切换组")
                        })?;
                        if !view.isolated {
                            return Err(ConsoleRpcError::group_unshared(FAILOVER_UNSHARED_NOTE));
                        }
                        view.digest_v2.clone()
                    }
                };
                validate_expected_digest(&req.expected_digest, &actual_digest)?;
                (st.mode, actual_digest)
            };

            // Atomically write mode-isolated V2 pin outside `state` RwLock.
            let support_dir = self.config.support_dir.clone();
            let digest_for_disk = actual_digest.clone();
            tokio::task::spawn_blocking(move || {
                PinStore::new(&support_dir).write_v2_pin(mode, &digest_for_disk)
            })
            .await
            .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
            .map_err(ConsoleRpcError::from)?;

            let (new_gen, failover) = {
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                match mode {
                    ProxyMode::ExternalTun => st.cached_external_pin = Some(actual_digest.clone()),
                    ProxyMode::BuiltinAppOnly => st.cached_managed_pin = Some(actual_digest.clone()),
                }
                let new_gen = st.rebuild_policy_fail_closed(
                    now_ns,
                    mode,
                    Some(actual_digest),
                    true,
                    &self.config,
                );
                self.gate.block("已登记可信自动切换组 · 等待重新验证出口");
                sync_gate_from_policy(&st.policy, &self.gate, now_ns);
                let failover = self.build_failover_summary(&st, now_ns);
                (new_gen, failover)
            };
            self.vpn_wake.notify_one();

            Ok(ProxyFailoverMutationResult {
                generation: new_gen,
                failover,
            })
        })
    }

    fn proxy_revoke_failover_trust(
        &self,
        req: ProxyRevokeFailoverRequest,
    ) -> BoxFuture<'_, Result<ProxyFailoverMutationResult, ConsoleRpcError>> {
        Box::pin(async move {
            let now_ns = self.clock.now_ns();
            let _io_guard = self.config_io_lock.lock().await;

            let mode = {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                validate_expected_generation(req.expected_generation, st.effective_generation())?;
                st.mode
            };

            let support_dir = self.config.support_dir.clone();
            tokio::task::spawn_blocking(move || PinStore::new(&support_dir).revoke_pin(mode))
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                .map_err(ConsoleRpcError::from)?;

            let (new_gen, failover) = {
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                match mode {
                    ProxyMode::ExternalTun => st.cached_external_pin = None,
                    ProxyMode::BuiltinAppOnly => st.cached_managed_pin = None,
                }
                let new_gen =
                    st.rebuild_policy_fail_closed(now_ns, mode, None, true, &self.config);
                self.gate.block("已撤销自动切换组信任 · 等待重新验证");
                sync_gate_from_policy(&st.policy, &self.gate, now_ns);
                let failover = self.build_failover_summary(&st, now_ns);
                (new_gen, failover)
            };
            self.vpn_wake.notify_one();

            Ok(ProxyFailoverMutationResult {
                generation: new_gen,
                failover,
            })
        })
    }

    fn proxy_import_preview(
        &self,
        req: ProxyImportPreviewRequest,
    ) -> BoxFuture<'_, Result<RedactedPreviewSummary, ConsoleRpcError>> {
        Box::pin(async move {
            let verge_path = self.config.resolved_external_config_path();
            let import_result = tokio::task::spawn_blocking(move || {
                let choice = req
                    .bootstrap_dns
                    .clone()
                    .unwrap_or(BootstrapDnsChoice::IpOnlyZeroBootstrap);

                match req.source_kind {
                    ImportSourceKind::LocalYaml => {
                        let raw = req.raw_bytes().ok_or_else(|| {
                            ConsoleRpcError::invalid_node("missing local_yaml content bytes")
                        })?;
                        if is_remote_subscription_input(raw, true) {
                            return Err(ConsoleRpcError::subscription_unsupported());
                        }
                        parse_local_yaml_import(raw, &choice).map_err(ConsoleRpcError::from)
                    }
                    ImportSourceKind::NodeUris => {
                        let raw = req.raw_bytes().ok_or_else(|| {
                            ConsoleRpcError::invalid_node("missing node_uris content bytes")
                        })?;
                        let text = std::str::from_utf8(raw).map_err(|_| {
                            ConsoleRpcError::invalid_node("node_uris input must be valid UTF-8")
                        })?;
                        parse_node_uris(text, &choice).map_err(ConsoleRpcError::from)
                    }
                    ImportSourceKind::VergeOneShot => {
                        let owned_bytes;
                        let raw = match req.raw_bytes() {
                            Some(b) => b,
                            None => {
                                owned_bytes = read_regular_file_bounded(&verge_path, 2 * 1024 * 1024)
                                    .map_err(|e| {
                                        ConsoleRpcError::invalid_node(format!(
                                            "无法读取本机 Clash Verge 配置: {e}"
                                        ))
                                    })?;
                                &owned_bytes
                            }
                        };
                        if is_remote_subscription_input(raw, true) {
                            return Err(ConsoleRpcError::subscription_unsupported());
                        }
                        parse_verge_one_shot_import(raw, &choice).map_err(ConsoleRpcError::from)
                    }
                }
            })
            .await
            .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))??;

            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            let summary = st
                .preview_store
                .insert(import_result)
                .map_err(ConsoleRpcError::from)?;
            Ok(summary)
        })
    }

    fn proxy_import_commit(
        &self,
        req: ProxyImportCommitRequest,
    ) -> BoxFuture<'_, Result<ProxyImportCommitResult, ConsoleRpcError>> {
        Box::pin(async move {
            let now_ns = self.clock.now_ns();
            let _io_guard = self.config_io_lock.lock().await;

            // Phase 1a: In-memory generation check + one-time preview consumption (zero disk I/O).
            let consumed = {
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                validate_expected_generation(req.expected_generation, st.effective_generation())?;
                st.preview_store
                    .consume(&req.preview_token, &req.expected_digest)
                    .map_err(ConsoleRpcError::from)?
            };

            let canonical_bytes = ZeroizingBuf::from_vec_min_capacity(
                consumed.config_json_bytes().to_vec(),
                0,
            );
            // Re-verify closed-world Stage-1 invariant before touching disk.
            validate_helper_config_payload(canonical_bytes.as_slice())
                .map_err(|e| ConsoleRpcError::invalid_node(e.to_string()))?;

            // Phase 1b: Commit sanitized config atomically (`fsync`) strictly OUTSIDE `state` lock.
            let support_dir = self.config.support_dir.clone();
            let (snapshot_meta, refreshed_status, failover_info) =
                tokio::task::spawn_blocking(move || -> Result<_, ConsoleRpcError> {
                    let parsed_cfg = consumed
                        .parse_config_value()
                        .map_err(ConsoleRpcError::from)?;
                    let config_store = ManagedConfigStore::new(&support_dir);
                    let snapshot_meta = config_store
                        .commit_sanitized_config(&parsed_cfg, Some(unix_now_secs()))
                        .map_err(ConsoleRpcError::from)?;
                    let status = config_store.status().unwrap_or_else(|_| empty_snapshot_status());
                    let active_snap = config_store.load_active().ok().flatten();
                    let failover_info = active_snap.as_ref().map(|s| {
                        let (group, fallback_group, members, test_url) =
                            extract_managed_failover_info(s);
                        CachedManagedFailoverInfo {
                            digest_v2: s.metadata().digest_v2.clone(),
                            group,
                            fallback_group,
                            members,
                            test_url,
                        }
                    });
                    Ok((snapshot_meta, status, failover_info))
                })
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))??;

            // Phase 1c: Pure in-memory state update + Gate revocation.
            let (mode_is_builtin, new_gen, groups_rev, failover_review_required) = {
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                st.cached_config_status = refreshed_status;
                st.cached_managed_failover = failover_info;
                let failover_review_required = st.cached_managed_pin.as_deref().is_some_and(|pin| {
                    !ct_eq_slices(pin.as_bytes(), snapshot_meta.digest_v2.as_bytes())
                });

                st.groups_revision = st.groups_revision.saturating_add(1);
                let mode_is_builtin = st.mode == ProxyMode::BuiltinAppOnly;
                let new_gen = if mode_is_builtin {
                    st.restart_backoff.acknowledge_user_reset();
                    st.selected_group = Some(snapshot_meta.entry_group.clone());
                    st.selected_leaf = None;
                    let g = st.revoke_and_bump_generation(
                        now_ns,
                        "已提交新内置配置 · 正在重新加载并验证",
                    );
                    self.gate.block("已提交新内置配置 · 正在重新加载并验证");
                    g
                } else {
                    st.generation_base = st.generation_base.saturating_add(1);
                    st.effective_generation()
                };
                (
                    mode_is_builtin,
                    new_gen,
                    st.groups_revision,
                    failover_review_required,
                )
            };

            // Phase 2: If built-in mode is active AND cm-helper is connected in managed mode,
            // stream canonical JSON bytes via `0x10 ApplyManagedConfigBytes`.
            let mut reloaded_core = false;
            if mode_is_builtin {
                if let Some(helper) = self.get_helper_client().await {
                    if helper.hello().mode == HelperModeWire::Managed {
                        let applied = helper
                            .apply_managed_config_bytes(
                                canonical_bytes.as_slice(),
                                &snapshot_meta.digest_v2,
                            )
                            .await
                            .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?;
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        if !st.policy.closed() && st.mode == ProxyMode::BuiltinAppOnly {
                            st.managed_credentials = Some(Arc::clone(&applied.proxy_credentials));
                            self.gate.set_upstream(
                                UpstreamMode::ManagedAuth {
                                    port: self.config.managed_upstream_port,
                                    creds: applied.proxy_credentials,
                                },
                                "内置 Mihomo 已重载新配置 · 等待重新验证",
                            );
                            reloaded_core = true;
                        }
                    }
                }
                self.vpn_wake.notify_one();
            }

            // `canonical_bytes` is a `ZeroizingBuf` and scrubs full capacity on drop.
            drop(canonical_bytes);

            Ok(ProxyImportCommitResult {
                generation: new_gen,
                groups_revision: groups_rev,
                snapshot: snapshot_meta,
                reloaded_core,
                failover_review_required,
            })
        })
    }

    fn proxy_rollback_info(&self) -> BoxFuture<'_, Result<ProxyRollbackInfoResult, ConsoleRpcError>> {
        Box::pin(async move {
            let status = {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                st.cached_config_status.clone()
            };
            Ok(ProxyRollbackInfoResult::from(status))
        })
    }

    fn proxy_rollback(
        &self,
        req: ProxyRollbackRequest,
    ) -> BoxFuture<'_, Result<ProxyRollbackResult, ConsoleRpcError>> {
        Box::pin(async move {
            let now_ns = self.clock.now_ns();
            let _io_guard = self.config_io_lock.lock().await;

            {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                validate_expected_generation(req.expected_generation, st.effective_generation())?;
            }

            // Atomic rollback on disk runs strictly OUTSIDE `state` RwLock.
            let support_dir = self.config.support_dir.clone();
            let snapshot_id = req.snapshot_id.clone();
            let expected_digest = req.expected_digest.clone();
            let (rolled_meta, canonical_bytes, refreshed_status, failover_info) =
                tokio::task::spawn_blocking(move || -> Result<_, ConsoleRpcError> {
                    let config_store = ManagedConfigStore::new(&support_dir);
                    let restored = config_store
                        .rollback(Some(&snapshot_id), Some(&expected_digest))
                        .map_err(ConsoleRpcError::from)?;
                    let canonical_bytes = ZeroizingBuf::from_vec_min_capacity(
                        restored
                            .canonical_config_bytes()
                            .map_err(ConsoleRpcError::from)?,
                        0,
                    );
                    let meta = restored.metadata().clone();
                    let (group, fallback_group, members, test_url) =
                        extract_managed_failover_info(&restored);
                    let failover_info = Some(CachedManagedFailoverInfo {
                        digest_v2: meta.digest_v2.clone(),
                        group,
                        fallback_group,
                        members,
                        test_url,
                    });
                    let status = config_store.status().unwrap_or_else(|_| empty_snapshot_status());
                    Ok((meta, canonical_bytes, status, failover_info))
                })
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))??;

            let (mode_is_builtin, new_gen, groups_rev, failover_review_required) = {
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                st.cached_config_status = refreshed_status;
                st.cached_managed_failover = failover_info;
                let failover_review_required = st
                    .cached_managed_pin
                    .as_deref()
                    .is_some_and(|pin| !ct_eq_slices(pin.as_bytes(), rolled_meta.digest_v2.as_bytes()));

                st.groups_revision = st.groups_revision.saturating_add(1);
                let mode_is_builtin = st.mode == ProxyMode::BuiltinAppOnly;
                // Rollback NEVER restores historical admission evidence; ALWAYS revokes!
                let new_gen = st.revoke_and_bump_generation(
                    now_ns,
                    "已回滚内置配置 · 需重新完成保护验证",
                );
                self.gate.block("已回滚内置配置 · 需重新完成保护验证");
                if mode_is_builtin {
                    st.restart_backoff.acknowledge_user_reset();
                    st.selected_group = Some(rolled_meta.entry_group.clone());
                    st.selected_leaf = None;
                }
                (
                    mode_is_builtin,
                    new_gen,
                    st.groups_revision,
                    failover_review_required,
                )
            };

            let mut reloaded_core = false;
            if mode_is_builtin {
                if let Some(helper) = self.get_helper_client().await {
                    if helper.hello().mode == HelperModeWire::Managed {
                        let applied = helper
                            .apply_managed_config_bytes(
                                canonical_bytes.as_slice(),
                                &rolled_meta.digest_v2,
                            )
                            .await
                            .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?;
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        if !st.policy.closed() && st.mode == ProxyMode::BuiltinAppOnly {
                            st.managed_credentials = Some(Arc::clone(&applied.proxy_credentials));
                            self.gate.set_upstream(
                                UpstreamMode::ManagedAuth {
                                    port: self.config.managed_upstream_port,
                                    creds: applied.proxy_credentials,
                                },
                                "内置 Mihomo 已回滚配置 · 等待重新验证",
                            );
                            reloaded_core = true;
                        }
                    }
                }
                self.vpn_wake.notify_one();
            }

            drop(canonical_bytes);

            Ok(ProxyRollbackResult {
                generation: new_gen,
                groups_revision: groups_rev,
                snapshot: rolled_meta,
                reloaded_core,
                failover_review_required,
            })
        })
    }

    fn proxy_cm_import(
        &self,
        req: ProxyCmImportRequest,
    ) -> BoxFuture<'_, Result<ProxyCmImportResult, ConsoleRpcError>> {
        Box::pin(async move {
            let now_ns = self.clock.now_ns();
            let _io_guard = self.config_io_lock.lock().await;

            // Optional optimistic concurrency guard.
            if let Some(exp_gen) = req.expected_generation() {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                validate_expected_generation(exp_gen, st.effective_generation())?;
            }

            let profile = CoreProfile::parse_import_text(req.content())
                .map_err(ConsoleRpcError::invalid_node)?;
            let node_count = profile.nodes.len();

            // Stop any running legacy Managed Mihomo core to eliminate split-brain!
            let managed_helper_connected = if let Some(helper) = self.get_helper_client().await {
                if helper.hello().mode == HelperModeWire::Managed {
                    let _ = helper.stop_managed_core("imported cm-core profile").await;
                    true
                } else {
                    false
                }
            } else {
                false
            };

            // Revoke old Gate & PolicyEngine BEFORE persisting & swapping driver!
            let prev_gen_revoked = {
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                if let Some(exp_gen) = req.expected_generation() {
                    validate_expected_generation(exp_gen, st.effective_generation())?;
                }
                if st.mode == ProxyMode::BuiltinAppOnly {
                    let g = st.revoke_and_bump_generation(
                        now_ns,
                        "正在导入自研内核配置 · 已撤销旧放行",
                    );
                    self.gate.block("正在导入自研内核配置 · 已撤销旧放行");
                    Some(g)
                } else {
                    None
                }
            };

            // Persist cm-profile.json off the Tokio worker via `spawn_blocking`.
            let cm_core = Arc::clone(&self.cm_core);
            let (digest_v2, driver) = tokio::task::spawn_blocking(move || cm_core.apply_profile(profile))
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                .map_err(ConsoleRpcError::invalid_node)?;
            let active_node = driver.active_node_name();
            let active_protocol = driver.kind().to_string();

            let (new_gen, groups_rev) = {
                let now_after = self.clock.now_ns();
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                st.groups_revision = st.groups_revision.saturating_add(1);
                if st.mode == ProxyMode::BuiltinAppOnly {
                    st.selected_group = Some("cm-core".to_string());
                    st.selected_leaf = Some(active_node.clone());
                    st.selected_protocol = Some(active_protocol.clone());
                    st.managed_credentials = None;
                    st.mihomo_hb = None;
                    self.gate.set_upstream(
                        UpstreamMode::DirectOutbound(driver),
                        "已导入自研内核配置 · 等待重新验证",
                    );
                    let cm_epoch = format!("cm-core:{active_node}:{digest_v2}");
                    if !managed_helper_connected && st.policy.audit_current_ns(now_after) {
                        let _ = st.policy.step_ns(
                            now_after,
                            Event::ManagedEpochChange {
                                epoch: Some(cm_epoch.clone()),
                                filter_error: false,
                                reason: Some("已导入自研内核配置 · 等待重新验证".to_string()),
                            },
                        );
                        let _ = st.policy.step_ns(
                            now_after,
                            Event::TunUpdate {
                                ok: true,
                                device: APP_SCOPE.to_string(),
                                reason: "自研 Rust 安全内核 (cm-core) 应用隔离已就绪".to_string(),
                                managed_epoch: Some(cm_epoch),
                            },
                        );
                    }
                    sync_gate_from_policy(&st.policy, &self.gate, now_after);
                    let g = prev_gen_revoked
                        .map(|_| st.effective_generation())
                        .unwrap_or_else(|| st.effective_generation());
                    (g, st.groups_revision)
                } else {
                    st.generation_base = st.generation_base.saturating_add(1);
                    (st.effective_generation(), st.groups_revision)
                }
            };
            self.vpn_wake.notify_one();

            Ok(ProxyCmImportResult {
                digest_v2,
                node_count,
                active_node,
                active_protocol,
                generation: new_gen,
                groups_revision: groups_rev,
            })
        })
    }

    fn proxy_cm_delete(
        &self,
        req: ProxyCmDeleteRequest,
    ) -> BoxFuture<'_, Result<ProxyCmDeleteResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;

            // Optimistic concurrency check BEFORE revoking or deleting.
            {
                let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                validate_expected_generation(req.expected_generation, st.effective_generation())?;
            }

            // Revoke active cm-core driver immediately.
            if let Some(drv) = self.cm_core.active_driver() {
                drv.on_gate_revoked("已删除自研内核配置");
            }

            let cm_core = Arc::clone(&self.cm_core);
            let deleted = tokio::task::spawn_blocking(move || cm_core.clear_profile())
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                .map_err(ConsoleRpcError::helper_rejected)?;

            let (new_gen, groups_rev) = {
                let now_after = self.clock.now_ns();
                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                st.groups_revision = st.groups_revision.saturating_add(1);
                if st.mode == ProxyMode::BuiltinAppOnly {
                    st.selected_group = None;
                    st.selected_leaf = None;
                    st.selected_protocol = None;
                    st.managed_credentials = None;
                    let _ = st.revoke_and_bump_generation(
                        now_after,
                        "已删除自研内核配置 · 等待重新导入",
                    );
                    let _ = st.policy.step_ns(
                        now_after,
                        Event::ManagedEpochChange {
                            epoch: None,
                            filter_error: false,
                            reason: Some("已删除自研内核配置".to_string()),
                        },
                    );
                    let _ = st.policy.step_ns(
                        now_after,
                        Event::TunUpdate {
                            ok: false,
                            device: String::new(),
                            reason: "尚未导入自研内核配置 · 受保护应用已断网".to_string(),
                            managed_epoch: None,
                        },
                    );
                    self.gate.set_upstream(
                        UpstreamMode::ManagedUnconfigured,
                        "已删除自研内核配置 · 网关已阻断",
                    );
                    sync_gate_from_policy(&st.policy, &self.gate, now_after);
                    (st.effective_generation(), st.groups_revision)
                } else {
                    st.generation_base = st.generation_base.saturating_add(1);
                    (st.effective_generation(), st.groups_revision)
                }
            };
            self.vpn_wake.notify_one();

            Ok(ProxyCmDeleteResult {
                deleted,
                generation: new_gen,
                groups_revision: groups_rev,
            })
        })
    }

    fn traffic_snapshot(
        &self,
        limit: usize,
    ) -> BoxFuture<'_, Result<TrafficSnapshot, ConsoleRpcError>> {
        Box::pin(async move { Ok(self.traffic_monitor.snapshot(limit)) })
    }

    fn traffic_set_policy(
        &self,
        policy: TrafficPolicyConfig,
        kill_matching_deny: bool,
    ) -> BoxFuture<'_, Result<TrafficPolicyConfig, ConsoleRpcError>> {
        Box::pin(async move {
            let mon = Arc::clone(&self.traffic_monitor);
            let applied = tokio::task::spawn_blocking(move || mon.set_policy(policy))
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                .map_err(ConsoleRpcError::invalid_node)?;
            if kill_matching_deny {
                let _ = self.traffic_monitor.enforce_policy_on_active_flows();
            }
            Ok(applied)
        })
    }

    fn traffic_kill_flow(
        &self,
        flow_id: u64,
    ) -> BoxFuture<'_, Result<TrafficKillFlowResult, ConsoleRpcError>> {
        Box::pin(async move {
            let killed = self.traffic_monitor.kill_flow(flow_id);
            Ok(TrafficKillFlowResult { flow_id, killed })
        })
    }

    // ---- Multi-Slot RPCs ----

    fn slots_list(&self) -> BoxFuture<'_, Result<SlotsListResult, ConsoleRpcError>> {
        Box::pin(async move {
            let slots = self.slot_manager.list_slots();
            let iso = self.slot_manager.os_isolation();
            Ok(SlotsListResult {
                slots,
                max_slots: MAX_SLOTS,
                isolation_mode: iso.isolation_mode_label().to_string(),
                isolation_capabilities: iso.capabilities(),
            })
        })
    }

    fn slots_create(
        &self,
        req: SlotsCreateRequest,
    ) -> BoxFuture<'_, Result<SlotSingleResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            if get_policy_pack(&req.config.policy_pack_id).is_none() {
                return Err(ConsoleRpcError::invalid_node(format!(
                    "unknown policy_pack_id '{}'",
                    req.config.policy_pack_id
                )));
            }
            let candidates =
                self.collect_slot_candidate_ips(&req.config, req.egress_ip.as_deref());
            self.validate_slot_ip_hygiene(req.config.tier, &candidates, false)?;

            let slot_mgr = Arc::clone(&self.slot_manager);
            let cfg = req.config;
            let pack_id = cfg.policy_pack_id.clone();
            let anti_level = cfg.anti_location_level;
            let summary = tokio::task::spawn_blocking(move || slot_mgr.create_slot(cfg, None))
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                .map_err(ConsoleRpcError::invalid_node)?;
            self.sync_slot_traffic_policy(&summary.slot_id, &pack_id, anti_level)?;
            Ok(SlotSingleResult { slot: summary })
        })
    }

    fn slots_update(
        &self,
        req: SlotsUpdateRequest,
    ) -> BoxFuture<'_, Result<SlotSingleResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            if get_policy_pack(&req.config.policy_pack_id).is_none() {
                return Err(ConsoleRpcError::invalid_node(format!(
                    "unknown policy_pack_id '{}'",
                    req.config.policy_pack_id
                )));
            }
            let candidates =
                self.collect_slot_candidate_ips(&req.config, req.egress_ip.as_deref());
            self.validate_slot_ip_hygiene(req.config.tier, &candidates, false)?;

            let slot_mgr = Arc::clone(&self.slot_manager);
            let cfg = req.config;
            let pack_id = cfg.policy_pack_id.clone();
            let anti_level = cfg.anti_location_level;
            let summary = tokio::task::spawn_blocking(move || slot_mgr.update_slot_config(cfg))
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                .map_err(ConsoleRpcError::invalid_node)?;
            self.sync_slot_traffic_policy(&summary.slot_id, &pack_id, anti_level)?;
            Ok(SlotSingleResult { slot: summary })
        })
    }

    fn slots_delete(
        &self,
        slot_id: String,
    ) -> BoxFuture<'_, Result<SlotsDeleteResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            let slot_mgr = Arc::clone(&self.slot_manager);
            let id_clone = slot_id.clone();
            tokio::task::spawn_blocking(move || slot_mgr.remove_slot(&id_clone))
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                .map_err(ConsoleRpcError::invalid_node)?;
            Ok(SlotsDeleteResult {
                slot_id,
                deleted: true,
            })
        })
    }

    fn slots_start(
        &self,
        req: SlotsStartRequest,
    ) -> BoxFuture<'_, Result<SlotSingleResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            let existing = self
                .slot_manager
                .get_slot_summary(&req.slot_id)
                .ok_or_else(|| {
                    ConsoleRpcError::invalid_node(format!("slot '{}' not found", req.slot_id))
                })?;
            let cfg = slot_config_from_summary(&existing);
            let candidates = self.collect_slot_candidate_ips(&cfg, req.egress_ip.as_deref());
            // Fail closed: HighRiskClean requires a verified Healthy IP on start!
            let ip_health_state =
                self.validate_slot_ip_hygiene(cfg.tier, &candidates, true)?;

            let driver = match cfg.node_or_chain_id.as_deref() {
                Some(node_name) => self
                    .cm_core
                    .driver_for_node(node_name)
                    .map_err(ConsoleRpcError::invalid_node)?,
                None => self.cm_core.active_driver().ok_or_else(|| {
                    ConsoleRpcError::no_builtin_config(
                        "no cm-core node or chain configured for slot startup",
                    )
                })?,
            };

            self.sync_slot_traffic_policy(
                &cfg.slot_id,
                &cfg.policy_pack_id,
                cfg.anti_location_level,
            )?;
            let summary = self
                .slot_manager
                .start_slot(&req.slot_id, driver, ip_health_state)
                .await
                .map_err(ConsoleRpcError::invalid_node)?;
            Ok(SlotSingleResult { slot: summary })
        })
    }

    fn slots_stop(
        &self,
        req: SlotsStopRequest,
    ) -> BoxFuture<'_, Result<SlotSingleResult, ConsoleRpcError>> {
        Box::pin(async move {
            let reason = req.reason.unwrap_or_else(|| "slot stopped".to_string());
            let summary = self
                .slot_manager
                .stop_slot(&req.slot_id, reason)
                .map_err(ConsoleRpcError::invalid_node)?;
            Ok(SlotSingleResult { slot: summary })
        })
    }

    fn slots_revoke(
        &self,
        req: SlotsRevokeRequest,
    ) -> BoxFuture<'_, Result<SlotSingleResult, ConsoleRpcError>> {
        Box::pin(async move {
            let reason = req.reason.unwrap_or_else(|| "slot revoked".to_string());
            let summary = self
                .slot_manager
                .revoke_slot(&req.slot_id, reason)
                .map_err(ConsoleRpcError::invalid_node)?;
            Ok(SlotSingleResult { slot: summary })
        })
    }

    fn slots_browser_policy(
        &self,
        slot_id: String,
    ) -> BoxFuture<'_, Result<SlotsBrowserPolicyResult, ConsoleRpcError>> {
        Box::pin(async move {
            let bundle = self
                .slot_manager
                .export_browser_integration(&slot_id)
                .map_err(ConsoleRpcError::invalid_node)?;
            Ok(SlotsBrowserPolicyResult { bundle })
        })
    }

    // ---- Chains & Residential Nodes RPCs (Zero-Secret) ----

    fn chain_list(&self) -> BoxFuture<'_, Result<ChainListResult, ConsoleRpcError>> {
        Box::pin(async move {
            match self.cm_core.profile_summary() {
                Some(summary) => Ok(ChainListResult {
                    configured: true,
                    active_node: summary.active_node,
                    failover_enabled: summary.failover_enabled,
                    digest_v2: Some(summary.digest_v2),
                    nodes: summary.nodes,
                }),
                None => Ok(ChainListResult {
                    configured: false,
                    active_node: None,
                    failover_enabled: true,
                    digest_v2: None,
                    nodes: Vec::new(),
                }),
            }
        })
    }

    fn chain_import(
        &self,
        req: ChainImportRequest,
    ) -> BoxFuture<'_, Result<ChainImportResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            let imported = CoreProfile::parse_import_text(req.content())
                .map_err(ConsoleRpcError::invalid_node)?;
            let merge = req.merge();
            // Explicitly drop `req` so raw credential text is volatile-zeroized right away.
            drop(req);

            let final_profile = if merge {
                if let Some(mut existing) = self.cm_core.profile() {
                    for node in imported.nodes {
                        if let Some(pos) = existing
                            .nodes
                            .iter()
                            .position(|n| n.name() == node.name())
                        {
                            existing.nodes[pos] = node;
                        } else {
                            existing.nodes.push(node);
                        }
                    }
                    if existing.active_node.is_none() {
                        existing.active_node = imported.active_node;
                    }
                    existing.validate().map_err(ConsoleRpcError::invalid_node)?;
                    existing
                } else {
                    imported
                }
            } else {
                imported
            };

            let cm_core = Arc::clone(&self.cm_core);
            let (digest_v2, _driver) =
                tokio::task::spawn_blocking(move || cm_core.apply_profile(final_profile))
                    .await
                    .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                    .map_err(ConsoleRpcError::invalid_node)?;

            let summary = self
                .cm_core
                .profile_summary()
                .ok_or_else(|| ConsoleRpcError::helper_rejected("profile summary unavailable"))?;
            Ok(ChainImportResult {
                digest_v2,
                node_count: summary.nodes.len(),
                active_node: summary.active_node,
                nodes: summary.nodes,
            })
        })
    }

    fn chain_import_mihomo_yaml(
        &self,
        req: ChainImportRequest,
    ) -> BoxFuture<'_, Result<ChainImportMihomoResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            let report =
                crate::mihomo_compat::parse_mihomo_yaml_to_core_profile(req.content().as_bytes())
                    .map_err(ConsoleRpcError::invalid_node)?;
            let merge = req.merge();
            drop(req);

            let chain_count = report.chain_count;
            let skipped_count = report.skipped_count;
            let skipped = report.skipped;
            let imported = report.profile;

            let final_profile = if merge {
                if let Some(mut existing) = self.cm_core.profile() {
                    for node in imported.nodes {
                        if let Some(pos) = existing
                            .nodes
                            .iter()
                            .position(|n| n.name() == node.name())
                        {
                            existing.nodes[pos] = node;
                        } else {
                            existing.nodes.push(node);
                        }
                    }
                    if existing.active_node.is_none() {
                        existing.active_node = imported.active_node;
                    }
                    existing.validate().map_err(ConsoleRpcError::invalid_node)?;
                    existing
                } else {
                    imported
                }
            } else {
                imported
            };

            let cm_core = Arc::clone(&self.cm_core);
            let (digest_v2, _driver) =
                tokio::task::spawn_blocking(move || cm_core.apply_profile(final_profile))
                    .await
                    .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                    .map_err(ConsoleRpcError::invalid_node)?;

            let summary = self
                .cm_core
                .profile_summary()
                .ok_or_else(|| ConsoleRpcError::helper_rejected("profile summary unavailable"))?;
            Ok(ChainImportMihomoResult {
                digest_v2,
                node_count: summary.nodes.len(),
                chain_count,
                skipped_count,
                active_node: summary.active_node,
                nodes: summary.nodes,
                skipped,
            })
        })
    }

    fn chain_delete(
        &self,
        req: ChainDeleteRequest,
    ) -> BoxFuture<'_, Result<ChainDeleteResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            let cm_core = Arc::clone(&self.cm_core);
            let name = req.name.clone();
            let deleted = tokio::task::spawn_blocking(move || match name {
                Some(n) => cm_core.remove_node(&n).map(|_| true),
                None => cm_core.clear_profile(),
            })
            .await
            .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
            .map_err(ConsoleRpcError::invalid_node)?;

            let summary = self.cm_core.profile_summary();
            Ok(ChainDeleteResult {
                deleted,
                name: req.name,
                remaining_nodes: summary.as_ref().map(|s| s.nodes.len()).unwrap_or(0),
                active_node: summary.as_ref().and_then(|s| s.active_node.clone()),
                digest_v2: summary.map(|s| s.digest_v2),
            })
        })
    }

    fn chain_probe(
        &self,
        req: ChainProbeRequest,
    ) -> BoxFuture<'_, Result<ChainProbeResult, ConsoleRpcError>> {
        Box::pin(async move {
            let timeout_ms = req.timeout_ms.unwrap_or(8_000).clamp(1_000, 30_000);
            match self
                .cm_core
                .probe_node_rtt(&req.name, Duration::from_millis(timeout_ms))
                .await
            {
                Ok(res) => Ok(ChainProbeResult {
                    name: res.node,
                    protocol: Some(res.protocol),
                    ok: true,
                    rtt_ms: Some(res.rtt_ms),
                    egress_ip: res.egress_ip,
                    egress_country: res.egress_cc,
                    error: None,
                }),
                Err(err) => Ok(ChainProbeResult {
                    name: req.name,
                    protocol: None,
                    ok: false,
                    rtt_ms: None,
                    egress_ip: None,
                    egress_country: None,
                    error: Some(err.to_string()),
                }),
            }
        })
    }

    // ---- Egress Pinning RPCs ----

    fn egress_pin_get(
        &self,
        req: EgressPinGetRequest,
    ) -> BoxFuture<'_, Result<EgressPinGetResult, ConsoleRpcError>> {
        Box::pin(async move {
            if let Some(ref slot_id) = req.slot_id {
                let summary = self
                    .slot_manager
                    .get_slot_summary(slot_id)
                    .ok_or_else(|| {
                        ConsoleRpcError::invalid_node(format!("slot '{slot_id}' not found"))
                    })?;
                let (configured, policy) = match summary.egress_pin {
                    Some(p) => (true, p),
                    None => (false, EgressPinPolicy::default()),
                };
                Ok(EgressPinGetResult {
                    slot_id: Some(slot_id.clone()),
                    configured,
                    policy,
                })
            } else {
                let guard = self
                    .global_egress_pin
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                let (configured, policy) = match guard.as_ref() {
                    Some(p) => (true, p.clone()),
                    None => (false, EgressPinPolicy::default()),
                };
                Ok(EgressPinGetResult {
                    slot_id: None,
                    configured,
                    policy,
                })
            }
        })
    }

    fn egress_pin_set(
        &self,
        req: EgressPinSetRequest,
    ) -> BoxFuture<'_, Result<EgressPinSetResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            req.policy
                .validate()
                .map_err(|e| ConsoleRpcError::invalid_node(e.to_string()))?;

            if let Some(ref slot_id) = req.slot_id {
                let summary = self
                    .slot_manager
                    .get_slot_summary(slot_id)
                    .ok_or_else(|| {
                        ConsoleRpcError::invalid_node(format!("slot '{slot_id}' not found"))
                    })?;
                let mut cfg = slot_config_from_summary(&summary);
                cfg.egress_pin = Some(req.policy.clone());
                let candidates = self.collect_slot_candidate_ips(&cfg, None);
                self.validate_slot_ip_hygiene(cfg.tier, &candidates, false)?;

                let slot_mgr = Arc::clone(&self.slot_manager);
                tokio::task::spawn_blocking(move || slot_mgr.update_slot_config(cfg))
                    .await
                    .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                    .map_err(ConsoleRpcError::invalid_node)?;

                Ok(EgressPinSetResult {
                    slot_id: Some(slot_id.clone()),
                    policy: req.policy,
                })
            } else {
                let path = self.egress_pin_path.clone();
                let policy_clone = req.policy.clone();
                tokio::task::spawn_blocking(move || {
                    save_global_egress_pin_atomic(&path, &policy_clone)
                })
                .await
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                .map_err(ConsoleRpcError::helper_rejected)?;

                let mut guard = self
                    .global_egress_pin
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                *guard = Some(req.policy.clone());
                Ok(EgressPinSetResult {
                    slot_id: None,
                    policy: req.policy,
                })
            }
        })
    }

    fn egress_evaluate(
        &self,
        req: EgressEvaluateRequest,
    ) -> BoxFuture<'_, Result<EgressEvaluateResult, ConsoleRpcError>> {
        Box::pin(async move {
            let effective_policy = if let Some(p) = req.policy {
                p
            } else if let Some(ref slot_id) = req.slot_id {
                let summary = self
                    .slot_manager
                    .get_slot_summary(slot_id)
                    .ok_or_else(|| {
                        ConsoleRpcError::invalid_node(format!("slot '{slot_id}' not found"))
                    })?;
                summary.egress_pin.unwrap_or_default()
            } else {
                self.global_egress_pin
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                    .unwrap_or_default()
            };

            let verdict = EgressGuard::evaluate(&effective_policy, &req.observation);
            let allowed = verdict.is_allowed();
            let violations = verdict.violations().to_vec();
            Ok(EgressEvaluateResult {
                slot_id: req.slot_id,
                allowed,
                verdict,
                violations,
            })
        })
    }

    // ---- IP Hygiene & Geo-Recovery RPCs ----

    fn ip_hygiene_list(
        &self,
        req: IpHygieneListRequest,
    ) -> BoxFuture<'_, Result<IpHygieneListResult, ConsoleRpcError>> {
        Box::pin(async move {
            let ledger = self.ip_hygiene.lock().unwrap_or_else(|e| e.into_inner());
            let records = if let Some(ref ip) = req.ip {
                ledger.get(ip).cloned().into_iter().collect()
            } else {
                ledger.records.values().cloned().collect()
            };
            Ok(IpHygieneListResult {
                config: ledger.config.clone(),
                records,
                honest_disclaimer: HONEST_CORRECTION_DISCLAIMER.to_string(),
            })
        })
    }

    fn ip_hygiene_probe_geo_drift(
        &self,
        req: IpHygieneProbeGeoDriftRequest,
    ) -> BoxFuture<'_, Result<IpHygieneProbeGeoDriftResult, ConsoleRpcError>> {
        Box::pin(async move {
            if let Some(p) = req.proxy_port {
                validate_probe_gateway_port(p).map_err(ConsoleRpcError::invalid_node)?;
            }
            let now_ms = unix_now_ms();
            // Mode 1: Direct observation provided by caller (e.g., offline probe result).
            if let Some(obs) = req.observation {
                let ip = obs
                    .ip
                    .as_deref()
                    .ok_or_else(|| {
                        ConsoleRpcError::invalid_node(
                            "observation.ip is required when recording an observation",
                        )
                    })?
                    .to_string();
                let _io_guard = self.config_io_lock.lock().await;
                let expected = req.expected_country.as_deref();
                let record = self.mutate_ip_hygiene_and_save(|ledger| {
                    ledger
                        .record_observation(&ip, expected, &obs, now_ms)
                        .cloned()
                })?;
                let drift = record.state == IpHealthState::GeoDrifted;
                return Ok(IpHygieneProbeGeoDriftResult {
                    ok: true,
                    available: true,
                    status: record.state.as_str().to_string(),
                    drift_detected: Some(drift),
                    error: None,
                    report: None,
                    record: Some(record),
                });
            }

            // Mode 2: Live probe via `cfc-checks geo-drift` (never silently fakes clean!).
            let checks_bin = self.config.resolved_checks_binary();
            if !checks_bin.is_file() {
                return Ok(IpHygieneProbeGeoDriftResult {
                    ok: false,
                    available: false,
                    status: "unavailable".to_string(),
                    drift_detected: None,
                    error: Some(
                        "cfc-checks binary is unavailable in this environment; cannot probe live geo-drift"
                            .to_string(),
                    ),
                    report: None,
                    record: None,
                });
            }

            let (target_port, slot_auth) = if let Some(p) = req.proxy_port {
                validate_probe_gateway_port(p).map_err(ConsoleRpcError::invalid_node)?;
                (p, None)
            } else if let Some(ref slot_id) = req.slot_id {
                let summary = self
                    .slot_manager
                    .get_slot_summary(slot_id)
                    .ok_or_else(|| {
                        ConsoleRpcError::invalid_node(format!("slot '{slot_id}' not found"))
                    })?;
                let bound_port = summary
                    .bound_addr
                    .as_deref()
                    .and_then(|a| a.rsplit(':').next())
                    .and_then(|p| p.parse::<u16>().ok());
                match bound_port {
                    Some(p) if validate_probe_gateway_port(p).is_ok() => {
                        let auth = if summary.require_proxy_auth {
                            let support_dir = self.config.support_dir.clone();
                            let sid = slot_id.clone();
                            tokio::task::spawn_blocking(move || {
                                load_slot_proxy_auth_for_probe(&support_dir, &sid)
                            })
                            .await
                            .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                            .map_err(ConsoleRpcError::helper_rejected)?
                        } else {
                            None
                        };
                        (p, auth)
                    }
                    _ => {
                        return Ok(IpHygieneProbeGeoDriftResult {
                            ok: false,
                            available: true,
                            status: "slot_not_running".to_string(),
                            drift_detected: None,
                            error: Some(format!("slot '{slot_id}' is not currently running")),
                            report: None,
                            record: None,
                        });
                    }
                }
            } else {
                validate_probe_gateway_port(self.app_port)
                    .map_err(ConsoleRpcError::invalid_node)?;
                (self.app_port, None)
            };

            let expected_cc = req.expected_country.clone();
            let probe_out = run_checks_geo_drift(
                &checks_bin,
                target_port,
                expected_cc.as_deref(),
                slot_auth,
            )
            .await;

            match probe_out {
                Err(err_msg) => Ok(IpHygieneProbeGeoDriftResult {
                    ok: false,
                    available: true,
                    status: "error".to_string(),
                    drift_detected: None,
                    error: Some(err_msg),
                    report: None,
                    record: None,
                }),
                Ok(report) => {
                    let report_ok = report.get("ok").and_then(Value::as_bool).unwrap_or(false);
                    let status_str = report
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    let drift_detected = report.get("drift_detected").and_then(Value::as_bool);
                    let egress_ip = report
                        .get("egress_ip")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(ToString::to_string);

                    let record = if let Some(ref ip) = egress_ip {
                        let obs = hygiene_observation_from_geo_drift_report(&report, now_ms);
                        let _io_guard = self.config_io_lock.lock().await;
                        Some(self.mutate_ip_hygiene_and_save(|ledger| {
                            ledger
                                .record_observation(ip, expected_cc.as_deref(), &obs, now_ms)
                                .cloned()
                        })?)
                    } else {
                        None
                    };

                    Ok(IpHygieneProbeGeoDriftResult {
                        ok: report_ok,
                        available: true,
                        status: status_str,
                        drift_detected,
                        error: if report_ok {
                            None
                        } else {
                            report
                                .get("recommended_action")
                                .and_then(Value::as_str)
                                .map(ToString::to_string)
                        },
                        report: Some(report),
                        record,
                    })
                }
            }
        })
    }

    fn ip_hygiene_quarantine(
        &self,
        req: IpHygieneQuarantineRequest,
    ) -> BoxFuture<'_, Result<IpHygieneRecordResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            let now_ms = unix_now_ms();
            let record = self.mutate_ip_hygiene_and_save(|ledger| {
                ledger
                    .quarantine(&req.ip, &req.reason, req.cooldown_days, now_ms)
                    .cloned()
            })?;
            Ok(IpHygieneRecordResult { record })
        })
    }

    fn ip_hygiene_release_quarantine(
        &self,
        req: IpHygieneReleaseRequest,
    ) -> BoxFuture<'_, Result<IpHygieneRecordResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            let now_ms = unix_now_ms();
            let record = self.mutate_ip_hygiene_and_save(|ledger| {
                ledger.release_quarantine(&req.ip, now_ms).cloned()
            })?;
            Ok(IpHygieneRecordResult { record })
        })
    }

    fn ip_hygiene_correction_dossier(
        &self,
        req: IpHygieneCorrectionDossierRequest,
    ) -> BoxFuture<'_, Result<IpHygieneCorrectionDossierResult, ConsoleRpcError>> {
        Box::pin(async move {
            let obs = if let Some(o) = req.observation {
                o
            } else {
                let ledger = self.ip_hygiene.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(rec) = ledger.get(&req.ip) {
                    HygieneObservation {
                        ip: Some(rec.ip.clone()),
                        country: rec.last_observed_country.clone(),
                        google_observed_country: rec.last_google_country.clone(),
                        google_domain_redirect: rec.last_google_domain.clone(),
                        observed_at_unix_ms: rec.last_checked_at_unix_ms.unwrap_or_else(unix_now_ms),
                        source: "ip_hygiene_ledger".to_string(),
                        ..HygieneObservation::default()
                    }
                } else {
                    HygieneObservation {
                        ip: Some(req.ip.clone()),
                        observed_at_unix_ms: unix_now_ms(),
                        source: "manual".to_string(),
                        ..HygieneObservation::default()
                    }
                }
            };
            let dossier = generate_correction_dossier(
                &req.ip,
                &req.expected_country,
                req.expected_city.as_deref(),
                &obs,
            )
            .map_err(ConsoleRpcError::invalid_node)?;
            Ok(IpHygieneCorrectionDossierResult { dossier })
        })
    }

    fn ip_hygiene_record_submission(
        &self,
        req: IpHygieneRecordSubmissionRequest,
    ) -> BoxFuture<'_, Result<IpHygieneRecordResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            let now_ms = unix_now_ms();
            let record = self.mutate_ip_hygiene_and_save(|ledger| {
                ledger
                    .record_correction_submission(
                        &req.ip,
                        &req.provider,
                        &req.reference_note,
                        now_ms,
                    )
                    .cloned()
            })?;
            Ok(IpHygieneRecordResult { record })
        })
    }

    // ---- Shield & Policy Packs RPCs ----

    fn shield_status(
        &self,
        req: ShieldStatusRequest,
    ) -> BoxFuture<'_, Result<ShieldStatusResult, ConsoleRpcError>> {
        Box::pin(async move {
            let mon = self.resolve_traffic_monitor(req.slot_id.as_deref())?;
            let level: crate::anti_location::AntiLocationLevel = mon.anti_location_level().into();
            let status = mon.anti_location_status();
            Ok(ShieldStatusResult {
                slot_id: req.slot_id,
                status,
                chromium_policy: chromium_anti_location_policy_for(level),
                chromium_launch_flags: chromium_launch_flags_for(level),
            })
        })
    }

    fn shield_set_level(
        &self,
        req: ShieldSetLevelRequest,
    ) -> BoxFuture<'_, Result<ShieldSetLevelResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            let mon = self.resolve_traffic_monitor(req.slot_id.as_deref())?;
            let mon_clone = Arc::clone(&mon);
            let level = req.level;
            let updated_level =
                tokio::task::spawn_blocking(move || mon_clone.set_anti_location_level(level))
                    .await
                    .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
                    .map_err(ConsoleRpcError::invalid_node)?;

            if req.slot_id.is_none() {
                self.anti_location_shield.set_level(updated_level.into());
            } else if let Some(ref sid) = req.slot_id {
                // Persist slot config if stopped so shield level survives restarts.
                if let Some(summary) = self.slot_manager.get_slot_summary(sid) {
                    if summary.status != SlotStatus::Running {
                        let mut cfg = slot_config_from_summary(&summary);
                        cfg.anti_location_level = updated_level.into();
                        let _ = self.slot_manager.update_slot_config(cfg);
                    }
                }
            }

            let status = mon.anti_location_status();
            Ok(ShieldSetLevelResult {
                slot_id: req.slot_id,
                level: updated_level,
                status,
            })
        })
    }

    fn policy_packs_list(
        &self,
    ) -> BoxFuture<'_, Result<PolicyPacksListResult, ConsoleRpcError>> {
        Box::pin(async move {
            Ok(PolicyPacksListResult {
                packs: list_policy_packs(),
            })
        })
    }

    fn policy_packs_apply(
        &self,
        req: PolicyPacksApplyRequest,
    ) -> BoxFuture<'_, Result<PolicyPacksApplyResult, ConsoleRpcError>> {
        Box::pin(async move {
            let _io_guard = self.config_io_lock.lock().await;
            let pack = if let Some(custom) = req.custom_pack {
                custom.validate().map_err(ConsoleRpcError::invalid_node)?;
                custom
            } else {
                get_policy_pack(&req.pack_id).ok_or_else(|| {
                    ConsoleRpcError::invalid_node(format!(
                        "unknown policy pack '{}'",
                        req.pack_id
                    ))
                })?
            };

            let mon = self.resolve_traffic_monitor(req.slot_id.as_deref())?;
            let pack_json = pack.to_traffic_policy_json();
            let mon_clone = Arc::clone(&mon);
            let policy = tokio::task::spawn_blocking(move || {
                mon_clone.apply_policy_pack_json(&pack_json)
            })
            .await
            .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?
            .map_err(ConsoleRpcError::invalid_node)?;

            if req.slot_id.is_none() {
                self.anti_location_shield
                    .set_level(policy.anti_location_level.into());
            } else if let Some(ref sid) = req.slot_id {
                if let Some(summary) = self.slot_manager.get_slot_summary(sid) {
                    if summary.status != SlotStatus::Running {
                        let mut cfg = slot_config_from_summary(&summary);
                        cfg.policy_pack_id = pack.id.clone();
                        cfg.anti_location_level = policy.anti_location_level.into();
                        let _ = self.slot_manager.update_slot_config(cfg);
                    }
                }
            }

            Ok(PolicyPacksApplyResult {
                pack_id: pack.id.clone(),
                slot_id: req.slot_id,
                policy,
                pack,
            })
        })
    }

    fn handle_standard_action(
        &self,
        session_id: &str,
        action: StandardAction,
    ) -> BoxFuture<'_, Result<StandardActionResult, ConsoleRpcError>> {
        let session_id = session_id.to_string();
        Box::pin(async move {
            let now_ns = self.clock.now_ns();
            match action {
                StandardAction::Block => {
                    self.set_manual_blocked(true)?;
                    Ok(StandardActionResult {
                        message: Some("手动断网 · 受保护应用已阻断".to_string()),
                        authorized: None,
                        data: None,
                    })
                }
                StandardAction::Resume => {
                    self.set_manual_blocked(false)?;
                    Ok(StandardActionResult {
                        message: Some("正在重新检测，连续两次成功后恢复".to_string()),
                        authorized: None,
                        data: None,
                    })
                }
                StandardAction::Setup => {
                    let configure = {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        let first = !st.setup_configured;
                        st.setup_configured = true;
                        first
                    };
                    let ctx = self.build_setup_context(configure);
                    let report = tokio::task::spawn_blocking(move || inspect_setup_json(&ctx))
                        .await
                        .map_err(|e| {
                            ConsoleRpcError::helper_rejected(format!("setup task failed: {e}"))
                        })?;
                    let _ = self.console_events_tx.try_send(ConsoleEvent::Setup {
                        v: crate::console::CONSOLE_PROTOCOL_VERSION,
                        report: Some(report.clone()),
                    });
                    Ok(StandardActionResult {
                        message: None,
                        authorized: None,
                        data: Some(report),
                    })
                }
                StandardAction::AutoAuthorize { target } => {
                    let (handoff_confirm, audit_ok, verify_iso) = {
                        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                        (
                            st.handoff_confirm_active,
                            st.policy.audit_current_ns(now_ns),
                            st.verify_isolation,
                        )
                    };
                    if handoff_confirm {
                        let msg = "正在核验新版控制台连接".to_string();
                        let snap = self.status_snapshot().await;
                        let _ = self.console_events_tx.try_send(ConsoleEvent::status(snap));
                        let _ = self
                            .console_events_tx
                            .try_send(ConsoleEvent::info(msg.clone(), Some(true)));
                        return Ok(StandardActionResult {
                            message: Some(msg),
                            authorized: Some(true),
                            data: None,
                        });
                    }
                    if audit_ok && !verify_iso {
                        let msg = "已连接正在运行的网关，沿用本次防火墙核验".to_string();
                        let snap = self.status_snapshot().await;
                        let _ = self.console_events_tx.try_send(ConsoleEvent::status(snap));
                        let _ = self
                            .console_events_tx
                            .try_send(ConsoleEvent::info(msg.clone(), Some(true)));
                        return Ok(StandardActionResult {
                            message: Some(msg),
                            authorized: Some(true),
                            data: None,
                        });
                    }
                    self.run_authorize(false, target).await
                }
                StandardAction::Authorize { target } => {
                    let mode = self.current_mode();
                    let (audit_ok, verify_iso) = {
                        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                        (st.policy.audit_current_ns(now_ns), st.verify_isolation)
                    };
                    if audit_ok && !verify_iso {
                        if let Some(helper) = self.get_helper_client().await {
                            let expected_helper_mode = self.effective_helper_mode(mode);
                            let verify_mode = if expected_helper_mode == HelperModeWire::External {
                                ProxyMode::ExternalTun
                            } else {
                                mode
                            };
                            if helper.hello().mode == expected_helper_mode
                                && helper
                                    .verify_firewall_baseline(self.app_port, verify_mode)
                                    .await
                                    .is_ok()
                            {
                                let msg =
                                    "系统防火墙自检通过，TUN 与代理检测通过后才能启动受保护应用"
                                        .to_string();
                                let snap = self.status_snapshot().await;
                                let _ =
                                    self.console_events_tx.try_send(ConsoleEvent::status(snap));
                                let _ = self
                                    .console_events_tx
                                    .try_send(ConsoleEvent::info(msg.clone(), Some(true)));
                                return Ok(StandardActionResult {
                                    message: Some(msg),
                                    authorized: Some(true),
                                    data: None,
                                });
                            }
                        }
                    }
                    self.run_authorize(false, target).await
                }
                StandardAction::Santa { target } => self.run_authorize(true, target).await,
                StandardAction::Launch { target } => {
                    let label = match target.as_str() {
                        "claude" => "Claude",
                        "chrome" => "Google Chrome",
                        "chromium" => "Clash Chromium",
                        _ => return Err(ConsoleRpcError::invalid_node("未知应用")),
                    };
                    let (permitted, santa_required, santa_ok, santa_detail) = {
                        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                        (
                            st.policy.permitted_ns(now_ns),
                            st.santa_required,
                            st.santa_json
                                .get("ok")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                            st.santa_json
                                .get("detail")
                                .and_then(Value::as_str)
                                .unwrap_or("等待核验 Santa 启动规则")
                                .to_string(),
                        )
                    };
                    if !permitted {
                        return Err(ConsoleRpcError::unauthorized(
                            "网络隔离、代理与出口必检必须全部通过，才能启动软件",
                        ));
                    }
                    if self.is_target_alive(&target).0 {
                        let msg = "此应用已通过统一网关运行".to_string();
                        let _ = self
                            .console_events_tx
                            .try_send(ConsoleEvent::info(msg.clone(), None));
                        return Ok(StandardActionResult {
                            message: Some(msg),
                            authorized: None,
                            data: None,
                        });
                    }
                    if self.config.check_host_running_targets {
                        if let Some(protected_gid) = protected_gid_for_uid(self.config.uid) {
                            if has_unprotected_running_target(
                                &target,
                                &self.config.home_dir,
                                protected_gid,
                            ) {
                                return Err(ConsoleRpcError::unauthorized(format!(
                                    "请先保存工作并完全退出当前 {label}，再从这里启动；现有进程无法补加专用防火墙身份"
                                )));
                            }
                        }
                    }
                    if target == "claude" {
                        if santa_required && !santa_ok {
                            return Err(ConsoleRpcError::unauthorized(santa_detail));
                        }
                        if self.config.check_target_app_installed
                            && find_installed_claude_app(&self.config.home_dir).is_none()
                            && !self
                                .config
                                .support_dir
                                .join("DesktopUpdates/current/Claude.zip")
                                .is_file()
                        {
                            return Err(ConsoleRpcError::helper_rejected("未安装 Claude Desktop"));
                        }
                    } else if self.config.check_target_app_installed {
                        let expected_bin = if target == "chrome" {
                            PathBuf::from(
                                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                            )
                        } else {
                            self.config.home_dir.join(
                                "Applications/Clash Chromium.app/Contents/Helpers/Chromium.app/Contents/MacOS/Chromium",
                            )
                        };
                        if !expected_bin.is_file() {
                            return Err(ConsoleRpcError::helper_rejected(if target == "chrome" {
                                "未安装 Google Chrome"
                            } else {
                                "未安装 Clash Chromium"
                            }));
                        }
                    }

                    let helper_bin = self.config.resolved_helper_binary();
                    if !helper_bin.is_file() {
                        return Err(ConsoleRpcError::binary_untrusted(
                            "未找到原生保护助手 cm-helper",
                        ));
                    }

                    let mode = self.current_mode();
                    let helper_target = if target == "chromium" {
                        "chrome"
                    } else {
                        target.as_str()
                    };
                    let launch_mode_arg =
                        if mode == ProxyMode::BuiltinAppOnly && self.cm_core.is_configured() {
                            "cm-core"
                        } else {
                            self.effective_helper_mode(mode).as_cli_arg()
                        };
                    let mut args = vec![
                        "launch".to_string(),
                        "--uid".to_string(),
                        self.config.uid.to_string(),
                        "--port".to_string(),
                        self.app_port.to_string(),
                        "--blocked-port".to_string(),
                        self.blocked_port.to_string(),
                        "--mode".to_string(),
                        launch_mode_arg.to_string(),
                        "--target".to_string(),
                        helper_target.to_string(),
                    ];
                    if target == "chromium" {
                        let chromium_bin = self.config.home_dir.join(
                            "Applications/Clash Chromium.app/Contents/Helpers/Chromium.app/Contents/MacOS/Chromium",
                        );
                        if let Some(bin_str) = chromium_bin.to_str() {
                            args.push("--binary".to_string());
                            args.push(bin_str.to_string());
                        }
                    }

                    let result = self
                        .config
                        .privileged_launcher
                        .run_helper(&helper_bin, args)
                        .await
                        .map_err(ConsoleRpcError::helper_rejected)?;

                    let result = self.check_helper_result(result, "受保护应用启动失败")?;

                    let pid = result
                        .get("pid")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .filter(|&p| p > 0)
                        .ok_or_else(|| {
                            ConsoleRpcError::helper_rejected("管理员助手未返回有效的受保护进程 PID")
                        })?;
                    let desktop_version = result
                        .get("desktop_version")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);

                    let launch_gen = {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        st.children_pids.insert(target.clone(), pid);
                        st.effective_generation()
                    };

                    if self.config.launch_settle_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(self.config.launch_settle_ms))
                            .await;
                    }
                    if !self.is_target_alive(&target).0 {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        if st.children_pids.get(&target).copied() == Some(pid) {
                            st.children_pids.remove(&target);
                        }
                        return Err(ConsoleRpcError::helper_rejected(
                            "应用启动后立即退出，请查看本地 applications.log",
                        ));
                    }

                    // Spawn post-launch Claude Desktop confirmation task (`guard.py::confirm_desktop`).
                    if target == "claude" && santa_required {
                        if let Some(ref ver) = desktop_version {
                            if let Some(backend) = self.self_weak.get().and_then(Weak::upgrade) {
                                let ver_c = ver.clone();
                                let delay_ms = self.config.desktop_confirm_delay_ms;
                                tokio::spawn(async move {
                                    if delay_ms > 0 {
                                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                    }
                                    let now_check = backend.clock.now_ns();
                                    let still_valid = {
                                        let st = backend
                                            .state
                                            .read()
                                            .unwrap_or_else(|e| e.into_inner());
                                        let santa_ok = st
                                            .santa_json
                                            .get("ok")
                                            .and_then(Value::as_bool)
                                            .unwrap_or(false);
                                        st.children_pids.get("claude").copied() == Some(pid)
                                            && st.effective_generation() == launch_gen
                                            && st.policy.permitted_ns(now_check)
                                            && st.policy.audit_current_ns(now_check)
                                            && santa_ok
                                    };
                                    if !still_valid || !backend.is_target_alive("claude").0 {
                                        return;
                                    }
                                    let support_dir = backend.config.support_dir.clone();
                                    let ver_task = ver_c.clone();
                                    let res = tokio::task::spawn_blocking(move || {
                                        confirm_claude_desktop(&support_dir, &ver_task)
                                    })
                                    .await;
                                    if let Ok(Ok(true)) = res {
                                        let mut st = backend
                                            .state
                                            .write()
                                            .unwrap_or_else(|e| e.into_inner());
                                        st.desktop_update = json!({
                                            "phase": "current",
                                            "original": ver_c,
                                            "detail": format!(
                                                "{ver_c} 已通过受保护启动复核，已保留上一版可供回滚。"
                                            ),
                                        });
                                    }
                                });
                            }
                        }
                    }

                    let msg = format!("{label} 已在专用防火墙身份下启动");
                    let _ = self
                        .console_events_tx
                        .try_send(ConsoleEvent::info(msg.clone(), None));
                    Ok(StandardActionResult {
                        message: Some(msg),
                        authorized: None,
                        data: Some(json!({
                            "target": target,
                            "pid": pid,
                            "desktop_version": desktop_version,
                        })),
                    })
                }
                StandardAction::SampleDns => {
                    let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                    if st.policy.permitted_ns(now_ns) {
                        st.leak_monitor.requested = true;
                    }
                    Ok(StandardActionResult {
                        message: Some("已请求 DNS 诊断采样".to_string()),
                        authorized: None,
                        data: None,
                    })
                }
                StandardAction::UpdateInterval { target } => {
                    let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                    st.release_schedule
                        .configure_hours(&target)
                        .map_err(|e| ConsoleRpcError::invalid_node(e.user_message()))?;
                    Ok(StandardActionResult {
                        message: Some(format!("更新检查间隔已设为 {target} 小时")),
                        authorized: None,
                        data: None,
                    })
                }
                StandardAction::AutoUpgrade { enabled } => {
                    let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                    st.auto_upgrade = enabled;
                    Ok(StandardActionResult {
                        message: None,
                        authorized: None,
                        data: Some(json!({ "auto_upgrade": enabled })),
                    })
                }
                StandardAction::CheckUpdates => {
                    let (due_desktop, due_monitor) = {
                        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
                        (
                            st.release_schedule.is_due(CheckChannel::Desktop, true),
                            st.release_schedule.is_due(CheckChannel::Monitor, true),
                        )
                    };
                    let support_for_slots = self.config.support_dir.clone();
                    let installed_claude = find_installed_claude_app(&self.config.home_dir);
                    let slots = tokio::task::spawn_blocking(move || {
                        inspect_desktop_slots(&support_for_slots, installed_claude.as_deref()).ok()
                    })
                    .await
                    .ok()
                    .flatten();

                    if !self.gate.is_permitted_now() {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        st.monitor_update = json!({
                            "phase": "idle",
                            "current": GATEWAY_VERSION,
                            "detail": "网关未放行，暂无法通过受保护通道检查更新",
                        });
                        if let Some(ref s) = slots {
                            st.desktop_update = json!({
                                "phase": "idle",
                                "original": s.original,
                                "cached": s.cached,
                                "previous": s.previous,
                                "rollback_pending": s.rollback_pending,
                                "detail": "网关未放行，暂无法检查 Claude Desktop 更新",
                            });
                        }
                        return Ok(StandardActionResult {
                            message: Some("网关未放行，暂无法检查更新".to_string()),
                            authorized: None,
                            data: Some(json!({
                                "desktop_due": due_desktop,
                                "monitor_due": due_monitor,
                                "gated": true,
                            })),
                        });
                    }
                    let client = UpdaterHttpClient::new(
                        self.internal_port,
                        self.internal_tokens.token_for(InternalScope::Updater),
                        Arc::clone(&self.gate),
                    )
                    .map_err(|e| ConsoleRpcError::helper_rejected(e.user_message()))?;
                    self.updater_cancel.store(false, Ordering::Release);
                    {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        st.monitor_update = json!({
                            "phase": "checking",
                            "current": GATEWAY_VERSION,
                            "detail": "正在经由受保护内部通道检查更新",
                        });
                    }
                    if self
                        .updater_busy
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        if let Some(backend) = self.self_weak.get().and_then(Weak::upgrade) {
                            let cancel = Arc::clone(&self.updater_cancel);
                            tokio::spawn(async move {
                                let mon_res = client.check_monitor_latest(Some(&cancel)).await;
                                let desk_res =
                                    client.check_claude_desktop_latest(Some(&cancel)).await;
                                let santa_res = client.check_santa_latest(Some(&cancel)).await;
                                let support_dir = backend.config.support_dir.clone();
                                let installed =
                                    find_installed_claude_app(&backend.config.home_dir);
                                let slot_summary = tokio::task::spawn_blocking(move || {
                                    inspect_desktop_slots(&support_dir, installed.as_deref()).ok()
                                })
                                .await
                                .ok()
                                .flatten();

                                let mut st =
                                    backend.state.write().unwrap_or_else(|e| e.into_inner());
                                match mon_res {
                                    Ok(Some(ver)) if ver != GATEWAY_VERSION => {
                                        st.monitor_latest = Some(ver.clone());
                                        st.monitor_update = json!({
                                            "phase": "available",
                                            "current": GATEWAY_VERSION,
                                            "latest": ver,
                                            "detail": format!("发现新版本 {ver}"),
                                        });
                                        st.release_schedule.record_finished(
                                            CheckChannel::Monitor,
                                            false,
                                            false,
                                        );
                                    }
                                    Ok(_) => {
                                        st.monitor_latest = None;
                                        st.monitor_update = json!({
                                            "phase": "checked",
                                            "current": GATEWAY_VERSION,
                                            "detail": format!("当前已是最新版本 {GATEWAY_VERSION}"),
                                        });
                                        st.release_schedule.record_finished(
                                            CheckChannel::Monitor,
                                            false,
                                            false,
                                        );
                                    }
                                    Err(err) => {
                                        let cancelled = matches!(err, UpdateError::Cancelled);
                                        st.monitor_update = json!({
                                            "phase": if cancelled { "idle" } else { "failed" },
                                            "current": GATEWAY_VERSION,
                                            "detail": err.user_message(),
                                        });
                                        st.release_schedule.record_finished(
                                            CheckChannel::Monitor,
                                            true,
                                            cancelled,
                                        );
                                    }
                                }
                                let orig = slot_summary
                                    .as_ref()
                                    .and_then(|s| s.original.clone());
                                let cached =
                                    slot_summary.as_ref().and_then(|s| s.cached.clone());
                                let prev = slot_summary
                                    .as_ref()
                                    .and_then(|s| s.previous.clone());
                                let rb_pend = slot_summary
                                    .as_ref()
                                    .is_some_and(|s| s.rollback_pending);
                                match desk_res {
                                    Ok((ver, path)) => {
                                        st.pending_desktop_latest = Some((ver.clone(), path));
                                        let up_to_date = orig.as_deref() == Some(ver.as_str());
                                        st.desktop_update = json!({
                                            "phase": if up_to_date { "current" } else { "available" },
                                            "latest": ver,
                                            "original": orig,
                                            "cached": cached,
                                            "previous": prev,
                                            "rollback_pending": rb_pend,
                                            "detail": if up_to_date {
                                                format!("Claude Desktop 已是最新版本 {ver}")
                                            } else {
                                                format!("官方最新版本 {ver}")
                                            },
                                        });
                                        st.release_schedule.record_finished(
                                            CheckChannel::Desktop,
                                            false,
                                            false,
                                        );
                                    }
                                    Err(err) => {
                                        let cancelled = matches!(err, UpdateError::Cancelled);
                                        st.desktop_update = json!({
                                            "phase": if cancelled { "idle" } else { "failed" },
                                            "original": orig,
                                            "cached": cached,
                                            "previous": prev,
                                            "rollback_pending": rb_pend,
                                            "detail": err.user_message(),
                                        });
                                        st.release_schedule.record_finished(
                                            CheckChannel::Desktop,
                                            true,
                                            cancelled,
                                        );
                                    }
                                }
                                if let Ok(santa_ver) = santa_res {
                                    st.santa_latest = Some(santa_ver.clone());
                                    if !st.runtime_handoff.is_object() {
                                        st.runtime_handoff = json!({});
                                    }
                                    if let Some(obj) = st.runtime_handoff.as_object_mut() {
                                        obj.insert(
                                            "santa".to_string(),
                                            json!({ "latest": santa_ver }),
                                        );
                                    }
                                }
                                backend.updater_busy.store(false, Ordering::Release);
                            });
                        } else {
                            self.updater_busy.store(false, Ordering::Release);
                        }
                    }
                    Ok(StandardActionResult {
                        message: Some("已触发受保护版本检查".to_string()),
                        authorized: None,
                        data: Some(json!({
                            "desktop_due": due_desktop,
                            "monitor_due": due_monitor,
                            "internal_port": self.internal_port,
                        })),
                    })
                }
                StandardAction::DesktopCheck => {
                    let support_dir = self.config.support_dir.clone();
                    let installed = find_installed_claude_app(&self.config.home_dir);
                    let slots = tokio::task::spawn_blocking(move || {
                        inspect_desktop_slots(&support_dir, installed.as_deref()).ok()
                    })
                    .await
                    .ok()
                    .flatten();
                    if !self.gate.is_permitted_now() {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        st.desktop_update = json!({
                            "phase": "idle",
                            "original": slots.as_ref().and_then(|s| s.original.clone()),
                            "cached": slots.as_ref().and_then(|s| s.cached.clone()),
                            "previous": slots.as_ref().and_then(|s| s.previous.clone()),
                            "rollback_pending": slots.as_ref().is_some_and(|s| s.rollback_pending),
                            "detail": "网关未放行，暂无法检查 Claude Desktop 更新",
                        });
                        return Ok(StandardActionResult {
                            message: Some("网关未放行，暂无法检查 Claude Desktop 更新".to_string()),
                            authorized: None,
                            data: Some(st.desktop_update.clone()),
                        });
                    }
                    let client = UpdaterHttpClient::new(
                        self.internal_port,
                        self.internal_tokens.token_for(InternalScope::Updater),
                        Arc::clone(&self.gate),
                    )
                    .map_err(|e| ConsoleRpcError::helper_rejected(e.user_message()))?;
                    self.updater_cancel.store(false, Ordering::Release);
                    let snapshot = {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        st.desktop_update = json!({
                            "phase": "checking",
                            "original": slots.as_ref().and_then(|s| s.original.clone()),
                            "cached": slots.as_ref().and_then(|s| s.cached.clone()),
                            "previous": slots.as_ref().and_then(|s| s.previous.clone()),
                            "rollback_pending": slots.as_ref().is_some_and(|s| s.rollback_pending),
                            "detail": "正在经由受保护通道检查 Claude Desktop 更新",
                        });
                        st.desktop_update.clone()
                    };
                    if self
                        .updater_busy
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        if let Some(backend) = self.self_weak.get().and_then(Weak::upgrade) {
                            let cancel = Arc::clone(&self.updater_cancel);
                            tokio::spawn(async move {
                                let res = client.check_claude_desktop_latest(Some(&cancel)).await;
                                let support_dir = backend.config.support_dir.clone();
                                let installed =
                                    find_installed_claude_app(&backend.config.home_dir);
                                let slot_summary = tokio::task::spawn_blocking(move || {
                                    inspect_desktop_slots(&support_dir, installed.as_deref()).ok()
                                })
                                .await
                                .ok()
                                .flatten();
                                let orig = slot_summary
                                    .as_ref()
                                    .and_then(|s| s.original.clone());
                                let cached =
                                    slot_summary.as_ref().and_then(|s| s.cached.clone());
                                let prev = slot_summary
                                    .as_ref()
                                    .and_then(|s| s.previous.clone());
                                let rb_pend = slot_summary
                                    .as_ref()
                                    .is_some_and(|s| s.rollback_pending);

                                let mut st =
                                    backend.state.write().unwrap_or_else(|e| e.into_inner());
                                match res {
                                    Ok((ver, path)) => {
                                        st.pending_desktop_latest = Some((ver.clone(), path));
                                        let up_to_date = orig.as_deref() == Some(ver.as_str());
                                        st.desktop_update = json!({
                                            "phase": if up_to_date { "current" } else { "available" },
                                            "latest": ver,
                                            "original": orig,
                                            "cached": cached,
                                            "previous": prev,
                                            "rollback_pending": rb_pend,
                                            "detail": if up_to_date {
                                                format!("Claude Desktop 已是最新版本 {ver}")
                                            } else {
                                                format!("发现 Claude Desktop {ver}")
                                            },
                                        });
                                        st.release_schedule.record_finished(
                                            CheckChannel::Desktop,
                                            false,
                                            false,
                                        );
                                    }
                                    Err(err) => {
                                        let cancelled = matches!(err, UpdateError::Cancelled);
                                        st.desktop_update = json!({
                                            "phase": if cancelled { "idle" } else { "failed" },
                                            "original": orig,
                                            "cached": cached,
                                            "previous": prev,
                                            "rollback_pending": rb_pend,
                                            "detail": err.user_message(),
                                        });
                                        st.release_schedule.record_finished(
                                            CheckChannel::Desktop,
                                            true,
                                            cancelled,
                                        );
                                    }
                                }
                                backend.updater_busy.store(false, Ordering::Release);
                            });
                        } else {
                            self.updater_busy.store(false, Ordering::Release);
                        }
                    }
                    Ok(StandardActionResult {
                        message: Some("已开始检查 Claude Desktop 更新".to_string()),
                        authorized: None,
                        data: Some(snapshot),
                    })
                }
                StandardAction::DesktopPrepare => {
                    if !self.gate.is_permitted_now() {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        st.desktop_update = json!({
                            "phase": "idle",
                            "detail": "网关未放行，暂无法下载 Claude Desktop 更新包",
                        });
                        return Ok(StandardActionResult {
                            message: Some("网关未放行，暂无法准备更新包".to_string()),
                            authorized: None,
                            data: Some(st.desktop_update.clone()),
                        });
                    }
                    let client = UpdaterHttpClient::new(
                        self.internal_port,
                        self.internal_tokens.token_for(InternalScope::Updater),
                        Arc::clone(&self.gate),
                    )
                    .map_err(|e| ConsoleRpcError::helper_rejected(e.user_message()))?;
                    self.updater_cancel.store(false, Ordering::Release);
                    let (cached_target, snapshot) = {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        st.desktop_update = json!({
                            "phase": "downloading",
                            "detail": "正在经由受保护内部通道下载 Claude Desktop 更新包",
                        });
                        (st.pending_desktop_latest.clone(), st.desktop_update.clone())
                    };
                    if self
                        .updater_busy
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        if let Some(backend) = self.self_weak.get().and_then(Weak::upgrade) {
                            let cancel = Arc::clone(&self.updater_cancel);
                            tokio::spawn(async move {
                                let target_res = match cached_target {
                                    Some(pair) => Ok(pair),
                                    None => client.check_claude_desktop_latest(Some(&cancel)).await,
                                };
                                let outcome = match target_res {
                                    Ok((ver, path)) => {
                                        let support_dir = backend.config.support_dir.clone();
                                        let root_res = tokio::task::spawn_blocking(move || {
                                            desktop_storage(&support_dir)
                                        })
                                        .await
                                        .map_err(|e| {
                                            UpdateError::DesktopUpdate(format!(
                                                "desktop storage task failed: {e}"
                                            ))
                                        })
                                        .and_then(|r| r);
                                        match root_res {
                                            Ok(root) => {
                                                let stage_dir = root.join(format!(
                                                    ".stage-{}",
                                                    backend.clock.now_ns()
                                                ));
                                                let stage_ok = DirBuilder::new()
                                                    .mode(0o700)
                                                    .create(&stage_dir);
                                                match stage_ok {
                                                    Ok(()) => {
                                                        let archive = stage_dir.join("Claude.zip");
                                                        let dl = client
                                                            .download_claude_desktop_archive(
                                                                &path,
                                                                &archive,
                                                                Some(&cancel),
                                                            )
                                                            .await;
                                                        match dl {
                                                            Ok(bytes) => {
                                                                let verifier = Arc::clone(
                                                                    &backend
                                                                        .config
                                                                        .desktop_verifier,
                                                                );
                                                                let ver_c = ver.clone();
                                                                let root_c = root.clone();
                                                                let stage_c = stage_dir.clone();
                                                                let pub_res =
                                                                    tokio::task::spawn_blocking(
                                                                        move || {
                                                                            publish_claude_desktop(
                                                                                &root_c,
                                                                                &stage_c,
                                                                                &ver_c,
                                                                                verifier.as_ref(),
                                                                            )
                                                                        },
                                                                    )
                                                                    .await
                                                                    .map_err(|e| {
                                                                        UpdateError::DesktopUpdate(
                                                                            format!(
                                                                                "publish task failed: {e}"
                                                                            ),
                                                                        )
                                                                    })
                                                                    .and_then(|r| r);
                                                                let _ =
                                                                    fs::remove_dir_all(&stage_dir);
                                                                match pub_res {
                                                                    Ok(()) => Ok((ver, bytes)),
                                                                    Err(err) => Err(err),
                                                                }
                                                            }
                                                            Err(err) => {
                                                                let _ =
                                                                    fs::remove_dir_all(&stage_dir);
                                                                Err(err)
                                                            }
                                                        }
                                                    }
                                                    Err(source) => Err(UpdateError::Io {
                                                        context: "create desktop stage dir",
                                                        source,
                                                    }),
                                                }
                                            }
                                            Err(err) => Err(err),
                                        }
                                    }
                                    Err(err) => Err(err),
                                };
                                let support_dir = backend.config.support_dir.clone();
                                let installed =
                                    find_installed_claude_app(&backend.config.home_dir);
                                let slot_summary = tokio::task::spawn_blocking(move || {
                                    inspect_desktop_slots(&support_dir, installed.as_deref()).ok()
                                })
                                .await
                                .ok()
                                .flatten();
                                let mut st =
                                    backend.state.write().unwrap_or_else(|e| e.into_inner());
                                match outcome {
                                    Ok((ver, bytes)) => {
                                        st.desktop_update = json!({
                                            "phase": "prepared",
                                            "latest": ver,
                                            "cached": ver,
                                            "original": slot_summary.as_ref().and_then(|s| s.original.clone()),
                                            "previous": slot_summary.as_ref().and_then(|s| s.previous.clone()),
                                            "done": bytes,
                                            "total": bytes,
                                            "detail": format!("已核验 Claude Desktop {ver}，下次启动 Claude 时生效"),
                                        });
                                    }
                                    Err(err) => {
                                        let cancelled = matches!(err, UpdateError::Cancelled);
                                        st.desktop_update = json!({
                                            "phase": if cancelled { "idle" } else { "failed" },
                                            "detail": err.user_message(),
                                        });
                                    }
                                }
                                backend.updater_busy.store(false, Ordering::Release);
                            });
                        } else {
                            self.updater_busy.store(false, Ordering::Release);
                        }
                    }
                    Ok(StandardActionResult {
                        message: Some("已开始准备 Claude Desktop 更新包".to_string()),
                        authorized: None,
                        data: Some(snapshot),
                    })
                }
                StandardAction::DesktopCancel => {
                    self.updater_cancel.store(true, Ordering::Release);
                    let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                    st.desktop_update = json!({ "phase": "idle", "detail": "已取消桌面更新" });
                    Ok(StandardActionResult {
                        message: Some("已取消 Claude Desktop 更新".to_string()),
                        authorized: None,
                        data: None,
                    })
                }
                StandardAction::DesktopRollback => {
                    let support_dir = self.config.support_dir.clone();
                    let installed = find_installed_claude_app(&self.config.home_dir);
                    let verifier = Arc::clone(&self.config.desktop_verifier);
                    let rb_res = tokio::task::spawn_blocking(move || -> Result<(String, crate::updates::DesktopSlotSummary), String> {
                        let root = desktop_storage(&support_dir)
                            .map_err(|e| e.user_message())?;
                        let summary = inspect_desktop_slots(&support_dir, installed.as_deref())
                            .map_err(|e| e.user_message())?;
                        let Some(prev_ver) = summary.previous.clone() else {
                            return Err("没有可回滚的上一版 Claude Desktop".to_string());
                        };
                        queue_claude_desktop_rollback(&root, &prev_ver, verifier.as_ref())
                            .map_err(|e| e.user_message())?;
                        let after = inspect_desktop_slots(&support_dir, installed.as_deref())
                            .map_err(|e| e.user_message())?;
                        Ok((prev_ver, after))
                    })
                    .await
                    .map_err(|e| ConsoleRpcError::helper_rejected(format!("rollback task: {e}")))?;

                    match rb_res {
                        Ok((prev_ver, after)) => {
                            let snapshot = {
                                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                                st.desktop_update = json!({
                                    "phase": "prepared",
                                    "original": after.original,
                                    "cached": prev_ver,
                                    "previous": after.previous,
                                    "rollback_pending": after.rollback_pending,
                                    "detail": format!("已准备回滚至 Claude Desktop {prev_ver}，下次启动 Claude 时生效"),
                                });
                                st.desktop_update.clone()
                            };
                            Ok(StandardActionResult {
                                message: Some(format!("已准备回滚 Claude Desktop 至 {prev_ver}")),
                                authorized: None,
                                data: Some(snapshot),
                            })
                        }
                        Err(msg) => {
                            {
                                let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                                st.desktop_update = json!({
                                    "phase": "failed",
                                    "detail": msg,
                                });
                            }
                            Err(ConsoleRpcError::helper_rejected(msg))
                        }
                    }
                }
                StandardAction::MonitorApply => self.trigger_monitor_apply().await,
                StandardAction::SantaInstall => {
                    let active_protected = self.is_target_alive("claude").0
                        || self.is_target_alive("chrome").0
                        || self.is_target_alive("chromium").0
                        || self
                            .state
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .code_sessions
                            > 0;
                    let santa_already_enrolled =
                        santa_enrolled_at(&self.config.santa_var_root, self.config.uid);
                    if santa_already_enrolled && active_protected {
                        return Err(ConsoleRpcError::unauthorized(
                            "请先退出正在运行的受保护应用或 Claude Code 会话，再升级 Santa",
                        ));
                    }

                    let existing_pkg = self.config.support_dir.join(SANTA_FILE);
                    let pkg_path = if existing_pkg.exists() {
                        let p = existing_pkg.clone();
                        tokio::task::spawn_blocking(move || verify_santa_pkg(&p))
                            .await
                            .map_err(|e| {
                                ConsoleRpcError::helper_rejected(format!("santa verify task: {e}"))
                            })?
                            .map_err(|e| ConsoleRpcError::helper_rejected(e.user_message()))?;
                        existing_pkg
                    } else {
                        if !self.gate.is_permitted_now() {
                            return Err(ConsoleRpcError::unauthorized(
                                "网关未放行，暂无法通过受保护通道下载 Santa 安装包",
                            ));
                        }
                        let client = UpdaterHttpClient::new(
                            self.internal_port,
                            self.internal_tokens.token_for(InternalScope::Updater),
                            Arc::clone(&self.gate),
                        )
                        .map_err(|e| ConsoleRpcError::helper_rejected(e.user_message()))?;
                        self.updater_cancel.store(false, Ordering::Release);
                        client
                            .download_and_stage_santa(
                                &self.config.support_dir,
                                Some(&self.updater_cancel),
                            )
                            .await
                            .map_err(|e| ConsoleRpcError::helper_rejected(e.user_message()))?
                    };

                    self.config
                        .app_opener
                        .open_installer(&pkg_path)
                        .map_err(ConsoleRpcError::helper_rejected)?;

                    {
                        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                        if !st.runtime_handoff.is_object() {
                            st.runtime_handoff = json!({});
                        }
                        if let Some(obj) = st.runtime_handoff.as_object_mut() {
                            obj.insert(
                                "santa".to_string(),
                                json!({
                                    "phase": "prepared",
                                    "verified": true,
                                    "opened": true,
                                    "detail": "已核验并打开 Santa 安装器，请按系统提示完成安装",
                                }),
                            );
                        }
                    }

                    Ok(StandardActionResult {
                        message: Some(
                            "Santa 安装包已通过签名核验并打开安装器，请按系统提示完成安装"
                                .to_string(),
                        ),
                        authorized: None,
                        data: Some(json!({ "verified": true, "opened": true })),
                    })
                }
                StandardAction::ConsoleReady { target } => {
                    let version = target.unwrap_or_else(|| GATEWAY_VERSION.to_string());
                    let confirmed = if !session_id.is_empty() {
                        let mut slot = self
                            .handoff_confirm_tx
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if slot
                            .as_ref()
                            .is_some_and(|(expected, _)| expected == &version)
                        {
                            if let Some((_, tx)) = slot.take() {
                                tx.send(version.clone()).is_ok()
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                    if !st.runtime_handoff.is_object() {
                        st.runtime_handoff = json!({});
                    }
                    if let Some(obj) = st.runtime_handoff.as_object_mut() {
                        obj.insert("console_ready".to_string(), json!(true));
                        obj.insert("confirmed".to_string(), json!(confirmed));
                        obj.insert("version".to_string(), json!(version));
                    }
                    Ok(StandardActionResult {
                        message: None,
                        authorized: None,
                        data: Some(st.runtime_handoff.clone()),
                    })
                }
                StandardAction::IssueChecksToken { scope } => {
                    let parsed_scope = match scope.as_deref() {
                        None | Some("checks") => InternalScope::Checks,
                        Some("resolver") => InternalScope::Resolver,
                        Some("updater") => InternalScope::Updater,
                        Some(other) => {
                            return Err(ConsoleRpcError::invalid_node(format!(
                                "unknown internal proxy scope: {other:?}"
                            )));
                        }
                    };
                    debug_assert_ne!(self.internal_port, self.app_port);
                    let token_str = std::str::from_utf8(
                        self.internal_tokens
                            .token_for(parsed_scope)
                            .expose_bytes(),
                    )
                    .map_err(|_| ConsoleRpcError::helper_rejected("invalid token encoding"))?
                    .to_string();
                    let auth_header = self
                        .internal_tokens
                        .proxy_authorization_value(parsed_scope);
                    Ok(StandardActionResult {
                        message: None,
                        authorized: None,
                        data: Some(json!({
                            "internal_port": self.internal_port,
                            "scope": parsed_scope.as_str(),
                            "token": token_str,
                            "proxy_authorization": auth_header,
                        })),
                    })
                }
                StandardAction::Quit => {
                    let _ = self.shutdown_tx.send(true);
                    Ok(StandardActionResult {
                        message: Some("网关正在安全关闭".to_string()),
                        authorized: None,
                        data: None,
                    })
                }
            }
        })
    }

    fn panel_status(&self) -> BoxFuture<'_, PanelStatusResponse> {
        Box::pin(async move {
            let now_ns = self.clock.now_ns();
            let logs = self.read_recent_log_lines();
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            let snap = st.policy.snapshot_ns(now_ns);
            PanelStatusResponse {
                ok: true,
                ready: snap.permitted,
                manual: snap.manual,
                firewall: snap.audit_current,
                reason: snap.reason,
                tun: snap.tun_current,
                tun_reason: st.policy.tun_reason().to_string(),
                vpn: snap.vpn_current,
                vpn_reason: st.policy.vpn_reason().to_string(),
                log: logs,
                managed: st.mode.is_builtin(),
            }
        })
    }

    fn panel_set_manual(&self, blocked: bool) -> BoxFuture<'_, PanelStatusResponse> {
        Box::pin(async move {
            match self.set_manual_blocked(blocked) {
                Ok(()) => self.panel_status().await,
                Err(err) => {
                    let mut resp = self.panel_status().await;
                    resp.ok = false;
                    resp.reason = err.message;
                    resp
                }
            }
        })
    }

    fn panel_list(&self) -> BoxFuture<'_, Result<PanelGroupsResponse, ConsoleRpcError>> {
        Box::pin(async move {
            let list = self.proxy_list().await?;
            let groups = list
                .groups
                .into_iter()
                .map(|g| PanelGroupView {
                    name: g.name,
                    group_type: g.group_type,
                    current: g.current,
                    selectable: g.selectable,
                    nodes: g
                        .members
                        .into_iter()
                        .map(|m| PanelNodeView {
                            name: m.name,
                            proxy_type: m.proxy_type,
                            delay: m.probe.delay_ms,
                        })
                        .collect(),
                })
                .collect();
            Ok(PanelGroupsResponse { ok: true, groups })
        })
    }

    fn panel_select(
        &self,
        group: String,
        node: String,
    ) -> BoxFuture<'_, Result<PanelGroupsResponse, ConsoleRpcError>> {
        Box::pin(async move {
            let gen = self.current_generation();
            let _ = self
                .proxy_select(ProxySelectRequest {
                    expected_generation: gen,
                    group,
                    node,
                })
                .await?;
            self.panel_list().await
        })
    }

    fn code_status(&self) -> BoxFuture<'_, CodeStatusResponse> {
        Box::pin(async move {
            let now_ns = self.clock.now_ns();
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            if st.santa_required {
                let santa_ok = st.policy.audit_current_ns(now_ns)
                    && st
                        .santa_json
                        .get("ok")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                if !santa_ok {
                    let detail = st
                        .santa_json
                        .get("detail")
                        .and_then(Value::as_str)
                        .unwrap_or("等待核验 Santa 启动规则");
                    return CodeStatusResponse::unavailable(detail);
                }
            }
            if !st.policy.audit_current_ns(now_ns) {
                return CodeStatusResponse::unavailable(
                    "防火墙监测尚未就绪，请检查 Clash Monitor 的系统保护",
                );
            }
            if !st.policy.permitted_ns(now_ns) {
                let msg = if !st.policy.ready() {
                    st.policy.last_reason()
                } else {
                    "代理或隔离检测待复核，请稍后重试"
                };
                return CodeStatusResponse::unavailable(msg);
            }
            match st.code_pid {
                Some(pid) if st.code_launchers.contains(&pid) => {
                    CodeStatusResponse::ready(pid, self.app_port)
                }
                _ => CodeStatusResponse::unavailable(
                    "Claude Code 启动器未就绪，请在 Clash Monitor 重新启用系统保护",
                ),
            }
        })
    }

    fn on_code_launcher_connected(&self, pid: u32) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            if let Some(expected) = st.pinned_code_pid {
                if expected != pid {
                    return false;
                }
            }
            if st.code_launchers.contains(&pid) {
                return false;
            }
            if st.code_pid.is_some_and(|existing| existing != pid) {
                return false;
            }
            st.code_launchers.insert(pid);
            st.code_pid = Some(pid);
            true
        })
    }

    fn on_code_launcher_disconnected(&self, pid: u32) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.code_launchers.remove(&pid);
            if st.code_pid == Some(pid) {
                st.code_pid = None;
            }
        })
    }

    fn code_start_check(
        &self,
        _peer_pid: u32,
        launcher_pid: u32,
    ) -> BoxFuture<'_, Option<CodeStatusResponse>> {
        Box::pin(async move {
            let status = self.code_status().await;
            if !status.ok || status.pid != Some(launcher_pid) {
                return None;
            }
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.code_sessions = st.code_sessions.saturating_add(1);
            Some(status)
        })
    }

    fn on_code_session_ended(&self, _peer_pid: u32) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.code_sessions = st.code_sessions.saturating_sub(1);
        })
    }
}

// ---------------------------------------------------------------------------
// 9. Probe Supervisers (`cfc-checks health` / `vpn-serve` / `resolver-sample` /
//    External TUN & Route Watcher / `cm_outside_claude` & `cm_peers`)
// ---------------------------------------------------------------------------

struct HealthChildPool {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<BufReader<ChildStdout>>,
    session: Option<(u16, u64, String)>,
}

/// Format the stdin command line for `cfc-checks health`:
/// - External mode (`proxy_auth == None`): legacy plain `"probe\n"` / `"retry\n"`.
/// - Managed mode (`proxy_auth == Some`): authenticated JSON
///   `{"op":"probe"|"retry","proxy_auth":{"user":...,"pass":...}}\n` matching
///   `checks-rs/src/health.rs::parse_command`.
fn build_health_probe_command(
    retry: bool,
    proxy_auth: Option<&ProxyCredentials>,
) -> Result<Vec<u8>, String> {
    let op = if retry { "retry" } else { "probe" };
    match proxy_auth {
        None => Ok(if retry {
            b"retry\n".to_vec()
        } else {
            b"probe\n".to_vec()
        }),
        Some(creds) => {
            let pass = std::str::from_utf8(creds.password().expose_bytes())
                .map_err(|_| "invalid UTF-8 in managed health proxy credentials".to_string())?;
            let mut line = serde_json::to_vec(&json!({
                "op": op,
                "proxy_auth": {
                    "user": creds.username(),
                    "pass": pass,
                },
            }))
            .map_err(|e| format!("serialize health command: {e}"))?;
            line.push(b'\n');
            Ok(line)
        }
    }
}

/// Format the stdin JSON request line for `cfc-checks vpn-serve`, including
/// optional Layer-2 `proxy_auth` (`{"user":...,"pass":...}`) in Managed mode.
fn build_vpn_probe_request(
    app_port: u16,
    retry_exit: bool,
    cooldowns: &BTreeMap<String, u64>,
    proxy_auth: Option<&ProxyCredentials>,
) -> Result<Vec<u8>, String> {
    let proxy_url = format!("http://127.0.0.1:{app_port}");
    let mut obj = serde_json::Map::new();
    obj.insert("exit_cooldowns".to_string(), json!(cooldowns));
    obj.insert("retry_exit".to_string(), json!(retry_exit));
    obj.insert(
        "proxy_env".to_string(),
        json!({
            "HTTP_PROXY": proxy_url,
            "HTTPS_PROXY": proxy_url,
            "ALL_PROXY": proxy_url,
            "http_proxy": proxy_url,
            "https_proxy": proxy_url,
            "all_proxy": proxy_url,
            "NO_PROXY": "",
            "no_proxy": "",
        }),
    );
    if let Some(creds) = proxy_auth {
        let pass = std::str::from_utf8(creds.password().expose_bytes())
            .map_err(|_| "invalid UTF-8 in managed VPN proxy credentials".to_string())?;
        obj.insert(
            "proxy_auth".to_string(),
            json!({
                "user": creds.username(),
                "pass": pass,
            }),
        );
    }
    let mut line = serde_json::to_vec(&Value::Object(obj))
        .map_err(|e| format!("serialize vpn-serve request: {e}"))?;
    line.push(b'\n');
    Ok(line)
}

/// Format the stdin JSON options line for `cfc-checks resolver-sample`, routing
/// diagnostics through Listener 1B (`internal_port` + `InternalScope::Resolver`).
fn build_resolver_sample_stdin(
    internal_port: u16,
    resolver_token: &crate::ipc::SessionSecret,
    managed: bool,
) -> Result<Vec<u8>, String> {
    let token_str = std::str::from_utf8(resolver_token.expose_bytes())
        .map_err(|_| "invalid UTF-8 in resolver internal token".to_string())?;
    let mut line = serde_json::to_vec(&json!({
        "internal_port": internal_port,
        "proxy_auth": {
            "user": InternalScope::Resolver.as_str(),
            "pass": token_str,
        },
        "managed": managed,
    }))
    .map_err(|e| format!("serialize resolver-sample stdin: {e}"))?;
    line.push(b'\n');
    Ok(line)
}

impl HealthChildPool {
    fn new() -> Self {
        Self {
            child: None,
            stdin: None,
            stdout: None,
            session: None,
        }
    }

    async fn close(&mut self) {
        self.stdin = None;
        self.stdout = None;
        self.session = None;
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }

    async fn probe(
        &mut self,
        checks_bin: &Path,
        upstream_port: u16,
        generation: u64,
        route_key: &str,
        retry: bool,
        proxy_auth: Option<&ProxyCredentials>,
    ) -> Result<(bool, Option<ProbeErrorKind>, bool, Option<u16>, u64, Option<String>), String> {
        let session = (upstream_port, generation, route_key.to_string());
        let timeout_ns = if upstream_port == MANAGED_UPSTREAM_PORT {
            HEALTH_RPC_TIMEOUT_MANAGED_NS
        } else if retry {
            8 * NS_PER_SEC
        } else {
            HEALTH_RPC_TIMEOUT_EXTERNAL_NS
        };
        let timeout = Duration::from_nanos(timeout_ns);

        let needs_spawn = self.session.as_ref() != Some(&session)
            || self
                .child
                .as_mut()
                .map_or(true, |c| c.try_wait().ok().flatten().is_some());
        if needs_spawn {
            self.close().await;
            let mut cmd = Command::new(checks_bin);
            cmd.args(["health", "--port", &upstream_port.to_string()])
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .env("LC_ALL", "C")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("spawn cfc-checks health failed: {e}"))?;
            let stdin = child.stdin.take().ok_or("missing health stdin")?;
            let stdout = child.stdout.take().ok_or("missing health stdout")?;
            self.child = Some(child);
            self.stdin = Some(stdin);
            self.stdout = Some(BufReader::new(stdout));
            self.session = Some(session);
        }

        let mut cmd_line = build_health_probe_command(retry, proxy_auth)?;
        let exchange = async {
            let stdin = self.stdin.as_mut().ok_or("missing health stdin")?;
            let stdout = self.stdout.as_mut().ok_or("missing health stdout")?;
            let write_res = stdin
                .write_all(&cmd_line)
                .await
                .map_err(|e| format!("write health probe: {e}"));
            crate::layer2::volatile_zeroize_vec(&mut cmd_line);
            write_res?;
            stdin
                .flush()
                .await
                .map_err(|e| format!("flush health probe: {e}"))?;
            let mut line = Vec::with_capacity(256);
            let n = stdout
                .take(MAX_HEALTH_OUTPUT_BYTES as u64)
                .read_until(b'\n', &mut line)
                .await
                .map_err(|e| format!("read health output: {e}"))?;
            if n == 0 || line.len() >= MAX_HEALTH_OUTPUT_BYTES {
                return Err("health worker EOF or oversized output".to_string());
            }
            Ok(line)
        };

        let line = match tokio::time::timeout(timeout, exchange).await {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => {
                self.close().await;
                return Ok((
                    false,
                    Some(ProbeErrorKind::ProbeComponentFault),
                    false,
                    None,
                    0,
                    Some(e),
                ));
            }
            Err(_) => {
                self.close().await;
                return Ok((
                    false,
                    Some(ProbeErrorKind::ProbeComponentFault),
                    true,
                    None,
                    timeout_ns / NS_PER_MS,
                    Some(format!("health RPC timed out after {}ms", timeout.as_millis())),
                ));
            }
        };

        let Ok(report) = serde_json::from_slice::<Value>(&line) else {
            self.close().await;
            return Ok((
                false,
                Some(ProbeErrorKind::ProbeComponentFault),
                false,
                None,
                0,
                Some("invalid health JSON".to_string()),
            ));
        };
        let ok = report.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let kind = report.get("kind").and_then(Value::as_str).unwrap_or("");
        let status = report
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok());
        let elapsed_ms = report.get("elapsed_ms").and_then(Value::as_u64).unwrap_or(0);
        let detail = report
            .get("detail")
            .and_then(Value::as_str)
            .map(|s| s.chars().take(240).collect::<String>());

        if ok && kind == "ok" && status == Some(200) {
            return Ok((true, None, false, Some(200), elapsed_ms, None));
        }
        let (err_kind, timed_out) = match kind {
            "timeout" => (ProbeErrorKind::TlsTimeout, true),
            "http_status" => (ProbeErrorKind::HttpStatus, false),
            "oversize" => (ProbeErrorKind::ResponseRead, false),
            "connection" => (ProbeErrorKind::LocalProxyConnect, false),
            _ => (ProbeErrorKind::ProbeComponentFault, false),
        };
        Ok((false, Some(err_kind), timed_out, status, elapsed_ms, detail))
    }
}

struct VpnChildPool {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<BufReader<ChildStdout>>,
    session: Option<(String, u16, u64, String)>,
    retry_session: Option<(String, u16, u64, String)>,
}

impl VpnChildPool {
    fn new() -> Self {
        Self {
            child: None,
            stdin: None,
            stdout: None,
            session: None,
            retry_session: None,
        }
    }

    async fn close(&mut self) {
        self.stdin = None;
        self.stdout = None;
        self.session = None;
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }

    async fn probe(
        &mut self,
        checks_bin: &Path,
        device: &str,
        app_port: u16,
        generation: u64,
        route_key: &str,
        cooldowns: &BTreeMap<String, u64>,
        proxy_auth: Option<&ProxyCredentials>,
    ) -> Value {
        let session = (device.to_string(), app_port, generation, route_key.to_string());
        let retry_exit = self.retry_session.as_ref() == Some(&session);
        let mut req_line = match build_vpn_probe_request(app_port, retry_exit, cooldowns, proxy_auth)
        {
            Ok(b) => b,
            Err(_) => return vpn_failure_json("序列化 VPN 必检参数失败"),
        };

        let needs_spawn = self.session.as_ref() != Some(&session)
            || self
                .child
                .as_mut()
                .map_or(true, |c| c.try_wait().ok().flatten().is_some());
        if needs_spawn {
            self.close().await;
            let mut cmd = Command::new(checks_bin);
            cmd.args([
                "vpn-serve",
                "--port",
                &app_port.to_string(),
                "--device",
                device,
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
            let Ok(mut child) = cmd.spawn() else {
                crate::layer2::volatile_zeroize_vec(&mut req_line);
                return vpn_failure_json("无法启动 cfc-checks vpn-serve");
            };
            let Some(stdin) = child.stdin.take() else {
                crate::layer2::volatile_zeroize_vec(&mut req_line);
                let _ = child.kill().await;
                return vpn_failure_json("vpn-serve stdin 不可用");
            };
            let Some(stdout) = child.stdout.take() else {
                crate::layer2::volatile_zeroize_vec(&mut req_line);
                let _ = child.kill().await;
                return vpn_failure_json("vpn-serve stdout 不可用");
            };
            self.child = Some(child);
            self.stdin = Some(stdin);
            self.stdout = Some(BufReader::new(stdout));
            self.session = Some(session.clone());
        }

        let rpc_timeout = Duration::from_nanos(VPN_RPC_TIMEOUT_NS);
        let exchange = async {
            let stdin = self.stdin.as_mut().ok_or("missing stdin")?;
            let stdout = self.stdout.as_mut().ok_or("missing stdout")?;
            let write_res = stdin
                .write_all(&req_line)
                .await
                .map_err(|e| format!("write vpn-serve: {e}"));
            crate::layer2::volatile_zeroize_vec(&mut req_line);
            write_res?;
            stdin
                .flush()
                .await
                .map_err(|e| format!("flush vpn-serve: {e}"))?;
            let mut line = Vec::with_capacity(2048);
            let n = stdout
                .take(MAX_VPN_OUTPUT_BYTES as u64)
                .read_until(b'\n', &mut line)
                .await
                .map_err(|e| format!("read vpn-serve: {e}"))?;
            if n == 0 || line.len() >= MAX_VPN_OUTPUT_BYTES {
                return Err("vpn-serve EOF or oversized line".to_string());
            }
            Ok(line)
        };

        let line = match tokio::time::timeout(rpc_timeout, exchange).await {
            Ok(Ok(l)) => l,
            Ok(Err(_)) | Err(_) => {
                self.close().await;
                return vpn_failure_json("出口检测组件响应超时或中断，保持阻断");
            }
        };

        let Ok(report) = serde_json::from_slice::<Value>(&line) else {
            self.close().await;
            return vpn_failure_json("出口检测响应格式无效，保持阻断");
        };
        match validate_vpn_report(&report, device) {
            Ok(is_retryable) => {
                self.retry_session = if is_retryable { Some(session) } else { None };
                report
            }
            Err(err_msg) => {
                self.close().await;
                vpn_failure_json(&format!("{err_msg}，保持阻断"))
            }
        }
    }
}

fn vpn_failure_json(reason: &str) -> Value {
    json!({
        "ok": false,
        "checks": [],
        "exit": {},
        "checked_at": unix_now_secs(),
        "reason": reason,
        "backend": "rust",
    })
}

async fn run_policy_tick_supervisor(
    backend: Arc<GatewayBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(POLICY_TICK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let auto_upgrade_in_flight = Arc::new(AtomicBool::new(false));
    loop {
        tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => break,
            _ = ticker.tick() => {
                backend.tick_policy();
                if backend.config.enable_background_supervisors
                    && backend.gate.is_permitted_now()
                    && !backend.updater_busy.load(Ordering::Acquire)
                {
                    let (due_any, should_auto_apply) = {
                        let st = backend.state.read().unwrap_or_else(|e| e.into_inner());
                        let due_desk = st.release_schedule.is_due(CheckChannel::Desktop, false);
                        let due_mon = st.release_schedule.is_due(CheckChannel::Monitor, false);
                        let mon_avail = st.monitor_update.get("phase").and_then(Value::as_str)
                            == Some("available");
                        (
                            due_desk || due_mon,
                            st.auto_upgrade && mon_avail && !st.handoff_confirm_active,
                        )
                    };
                    if due_any {
                        let _ = backend
                            .handle_standard_action("scheduler", StandardAction::CheckUpdates)
                            .await;
                    } else if should_auto_apply
                        && auto_upgrade_in_flight
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                    {
                        let b = Arc::clone(&backend);
                        let flag = Arc::clone(&auto_upgrade_in_flight);
                        tokio::spawn(async move {
                            let _ = b.trigger_monitor_apply().await;
                            flag.store(false, Ordering::Release);
                        });
                    }
                }
            }
        }
    }
}

async fn run_external_tun_and_route_supervisor(
    backend: Arc<GatewayBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut tun_tick = tokio::time::interval(EXTERNAL_TUN_INTERVAL);
    tun_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut route_tick = tokio::time::interval(EXTERNAL_ROUTE_WATCH_INTERVAL);
    route_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => break,
            _ = tun_tick.tick() => {
                if backend.current_mode() != ProxyMode::ExternalTun {
                    continue;
                }
                poll_external_tun_once(&backend).await;
            }
            _ = route_tick.tick() => {
                if backend.current_mode() != ProxyMode::ExternalTun {
                    continue;
                }
                poll_external_route_once(&backend).await;
            }
        }
    }
}

async fn poll_external_tun_once(backend: &GatewayBackend) {
    let Some(sock) = backend.config.find_external_controller_socket() else {
        backend.step_policy_event(Event::TunUpdate {
            ok: false,
            device: String::new(),
            reason: "无法连接 Clash 控制器 · 受保护应用已断网".to_string(),
            managed_epoch: None,
        });
        return;
    };
    let client = UnixHttpClient::new(sock);
    let configs = match client.get_configs().await {
        Ok(c) => c,
        Err(_) => {
            backend.step_policy_event(Event::TunUpdate {
                ok: false,
                device: String::new(),
                reason: "无法读取 Clash TUN 运行状态 · 受保护应用已断网".to_string(),
                managed_epoch: None,
            });
            return;
        }
    };
    let device = match configs.tun_device {
        Some(ref d)
            if configs.tun_enable
                && configs.tun_auto_route
                && d.starts_with("utun")
                && d.len() > 4
                && d[4..].bytes().all(|b| b.is_ascii_digit()) =>
        {
            d.clone()
        }
        _ => {
            backend.step_policy_event(Event::TunUpdate {
                ok: false,
                device: String::new(),
                reason: "Clash 未启用 TUN 或自动路由 · 受保护应用已断网".to_string(),
                managed_epoch: None,
            });
            return;
        }
    };

    let mut addrs = configs.tun_inet4_addresses;
    addrs.extend(configs.tun_inet6_addresses);
    if let Some(ref native) = backend.native_status {
        if let Err(err) = native.check_interface(&device, &addrs) {
            backend.step_policy_event(Event::TunUpdate {
                ok: false,
                device: String::new(),
                reason: format!("{err} · 受保护应用已断网"),
                managed_epoch: None,
            });
            return;
        }
    }

    // Check active default route to `1.1.1.1` points to `device`.
    let route_ok = match tokio::time::timeout(
        Duration::from_millis(350),
        Command::new("/sbin/route")
            .args(["-n", "get", "1.1.1.1"])
            .env_clear()
            .env("PATH", "/sbin:/usr/sbin:/bin:/usr/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    {
        Ok(Ok(out)) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            text.lines().any(|line| {
                line.trim()
                    .strip_prefix("interface:")
                    .is_some_and(|rhs| rhs.trim() == device)
            })
        }
        _ => false,
    };

    if route_ok {
        backend.step_policy_event(Event::TunUpdate {
            ok: true,
            device: device.clone(),
            reason: format!("TUN 已启用 · {device}"),
            managed_epoch: None,
        });
    } else {
        backend.step_policy_event(Event::TunUpdate {
            ok: false,
            device: String::new(),
            reason: "TUN 路由未生效 · 受保护应用已断网".to_string(),
            managed_epoch: None,
        });
    }
}

/// Rotate the active `cm-core` node to the next configured backup node when
/// multi-node failover is enabled, verifying mode/open state BEFORE rotating
/// in memory (zero blocking `fsync()` on unverified hops!) and revoking the old
/// generation fail-closed so the backup node undergoes full VPN + 2x health
/// re-verification before admission.
fn try_cm_core_failover(backend: &GatewayBackend, reason: &str) -> Option<String> {
    if !backend.cm_core.can_failover() {
        return None;
    }
    let now_ns = backend.clock.now_ns();
    let next_name = {
        let mut st = backend.state.write().unwrap_or_else(|e| e.into_inner());
        if st.mode != ProxyMode::BuiltinAppOnly || st.policy.closed() {
            return None;
        }
        let (next_name, next_driver) = backend.cm_core.try_failover_next_in_memory(reason)?;
        let digest = backend.cm_core.digest_v2().unwrap_or_default();
        let next_epoch = format!("cm-core:{next_name}:{digest}");
        let proto_kind = next_driver.kind().to_string();

        st.selected_group = Some("cm-core".to_string());
        st.selected_leaf = Some(next_name.clone());
        st.selected_protocol = Some(proto_kind);
        st.groups_revision = st.groups_revision.saturating_add(1);
        st.route_note =
            format!("主节点不可用，已自动切换至备用节点「{next_name}」，正在重新验证");

        backend.gate.set_upstream(
            UpstreamMode::DirectOutbound(next_driver),
            format!("自动切换至备用节点 {next_name} · 等待重新验证"),
        );
        let _ = st.policy.step_ns(
            now_ns,
            Event::ManagedEpochChange {
                epoch: Some(next_epoch.clone()),
                filter_error: false,
                reason: Some(format!("自动切换至备用节点 {next_name}")),
            },
        );
        let _ = st.policy.step_ns(
            now_ns,
            Event::TunUpdate {
                ok: true,
                device: APP_SCOPE.to_string(),
                reason: format!("自研内核已切换至备用节点 {next_name}，等待重新核验"),
                managed_epoch: Some(next_epoch),
            },
        );
        sync_gate_from_policy(&st.policy, &backend.gate, now_ns);
        next_name
    };
    backend.vpn_wake.notify_one();
    Some(next_name)
}

/// Execute the complete 5-check VPN verification suite natively over our
/// pure-Rust `cm-core` driver (`scope` + `tunnel` TLS 1.3/SPKI `/ctrl` +
/// `dns` remote `/dns` + `exit` public IP & safe country + `policy` zero-direct).
async fn run_cm_core_vpn_checks(
    driver: &Arc<dyn crate::outbound::OutboundDriver>,
) -> (bool, bool, bool, Option<String>, Option<String>, String, Value) {
    let node_name = driver.active_node_name();
    let proto = driver.kind();

    // Check 1: App-scope PF isolation is already enforced before VPN check runs.
    let c_scope = json!({
        "key": "scope",
        "title": "应用级防火墙隔离",
        "ok": true,
        "detail": format!("受保护进程组已锁死至应用网关 ({APP_SCOPE})")
    });

    // Check 2: Real TLS 1.3 + SPKI-pinned tunnel control probe (/ctrl Ping/Pong or in-tunnel egress).
    let probe = match driver.probe_rtt(Duration::from_secs(5)).await {
        Ok(p) => p,
        Err(err) => {
            let reason = format!("自研内核隧道连接失败 ({node_name}): {err}");
            let report = json!({
                "ok": false,
                "reason": reason,
                "exit": { "state": "unavailable", "source": "cm-server", "reason": reason },
                "checks": [
                    c_scope,
                    { "key": "tunnel", "title": "加密隧道与证书固定", "ok": false, "detail": err.to_string() },
                    { "key": "dns", "title": "隧道远端 DNS 解析", "ok": false, "detail": "隧道未建立" },
                    { "key": "exit", "title": "海外公网出口核验", "ok": false, "detail": "隧道未建立" },
                    { "key": "policy", "title": "零直连与零 MITM 策略", "ok": true, "detail": format!("{proto} 直连出站，无 DIRECT 回落") }
                ]
            });
            return (false, false, true, None, None, reason, report);
        }
    };
    let c_tunnel = json!({
        "key": "tunnel",
        "title": "加密隧道与证书固定",
        "ok": true,
        "detail": format!("{node_name} ({proto}) 握手与心跳通过 · {} ms", probe.rtt_ms)
    });

    // Check 3: Real remote DNS check strictly inside tunnel (`POST /<prefix>/dns` or in-tunnel DoH).
    let dns_res = driver
        .probe_remote_dns("api.anthropic.com", Duration::from_secs(5))
        .await;
    let (dns_ok, dns_detail) = match dns_res {
        Ok(r) if r.ok => (
            true,
            format!("远端 DNS 解析通过（{} 条公网记录 · {} ms）", r.ips.len(), r.elapsed_ms),
        ),
        Ok(r) => (
            false,
            r.reason.unwrap_or_else(|| "远端 DNS 未返回有效公网记录".to_string()),
        ),
        Err(e) => (false, format!("远端 DNS 校验失败: {e}")),
    };
    let c_dns = json!({
        "key": "dns",
        "title": "隧道远端 DNS 解析",
        "ok": dns_ok,
        "detail": dns_detail
    });

    // Check 4: Strict public non-domestic egress IP & country verification (fail-closed!).
    let exit_ip = probe.egress_ip.clone();
    let exit_cc = probe.egress_cc.clone();
    let (exit_ok, exit_state, exit_detail) = match (&exit_ip, &exit_cc) {
        (Some(ip_str), Some(cc_str)) => match ip_str.parse::<IpAddr>() {
            Ok(ip) if !cm_proto::ssrf::is_forbidden_egress_ip(ip) => {
                if crate::outbound::is_safe_egress_country(cc_str) {
                    (true, "safe", format!("已核验公网出口 {ip_str} ({cc_str})"))
                } else {
                    (
                        false,
                        "unsafe",
                        format!("出口国家受限 ({cc_str} / {ip_str}) · 强制阻断"),
                    )
                }
            }
            _ => (
                false,
                "unsafe",
                format!("出口 IP 非公网地址 ({ip_str}) · 强制阻断"),
            ),
        },
        _ => (
            false,
            "unavailable",
            "服务端未声明出口 IP 或国家代码（请在 cm-server 配置 --egress-ip 与 --egress-country）".to_string(),
        ),
    };
    let c_exit = json!({
        "key": "exit",
        "title": "海外公网出口核验",
        "ok": exit_ok,
        "detail": exit_detail
    });

    // Check 5: Zero-direct & zero-MITM enforcement.
    let c_policy = json!({
        "key": "policy",
        "title": "零直连与零 MITM 策略",
        "ok": true,
        "detail": format!("{proto} 进程内直连，强制防 SSRF 与 TLS SNI 一致性")
    });

    let all_ok = dns_ok && exit_ok;
    let retryable = dns_ok && !exit_ok && exit_state == "unavailable";
    let reason = if all_ok {
        format!("自研内核 5 项必检通过 · 出口 {} ({})", exit_ip.as_deref().unwrap_or(""), exit_cc.as_deref().unwrap_or(""))
    } else if !dns_ok {
        format!("远端 DNS 校验未通过：{dns_detail}")
    } else {
        exit_detail.clone()
    };

    let report = json!({
        "ok": all_ok,
        "reason": reason,
        "exit": {
            "ok": exit_ok,
            "state": exit_state,
            "source": "cm-server",
            "ip": exit_ip,
            "country": exit_cc,
            "reason": exit_detail,
        },
        "checks": [c_scope, c_tunnel, c_dns, c_exit, c_policy],
    });
    (all_ok, retryable, false, exit_ip, exit_cc, reason, report)
}

async fn run_health_probe_supervisor(
    backend: Arc<GatewayBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let checks_bin = backend.config.resolved_checks_binary();
    let mut pool = HealthChildPool::new();
    let mut cm_consec_fails: u32 = 0;
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let now_ns = backend.clock.now_ns();
        let (should_probe, using_cm_core, upstream_port, gen, route_key, is_ready, is_manual, managed_creds) = {
            let st = backend.state.read().unwrap_or_else(|e| e.into_inner());
            let using_cm = st.mode == ProxyMode::BuiltinAppOnly && backend.cm_core.is_configured();
            let upstream = st.current_upstream_port(&backend.config);
            let creds = if !using_cm && upstream == MANAGED_UPSTREAM_PORT {
                st.managed_credentials.clone()
            } else {
                None
            };
            let auth_ready = using_cm || upstream != MANAGED_UPSTREAM_PORT || creds.is_some();
            let bin_ready = using_cm || checks_bin.is_file();
            let ready_for_probe = st.policy.backend_available_ns(now_ns)
                && (st.mode != ProxyMode::ExternalTun || st.active_route_key.is_some())
                && st.policy.tun_current_ns(now_ns)
                && st.policy.vpn_current_ns(now_ns)
                && bin_ready
                && auth_ready;
            let rk = st.probe_route_key();
            (
                ready_for_probe,
                using_cm,
                upstream,
                st.policy.generation(),
                rk,
                st.policy.ready(),
                st.policy.manual(),
                creds,
            )
        };

        if !should_probe {
            pool.close().await;
            cm_consec_fails = 0;
            tokio::select! {
                biased;
                _ = wait_watch_true(&mut shutdown_rx) => break,
                _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
            }
        }

        backend.step_policy_event(Event::ProxyProbeStart {
            generation: Some(gen),
            route_key: Some(route_key.clone()),
            retry: false,
        });

        if using_cm_core {
            let Some(driver) = backend.cm_core.active_driver() else {
                continue;
            };
            let probe_res = tokio::select! {
                biased;
                _ = wait_watch_true(&mut shutdown_rx) => break,
                r = driver.probe_rtt(Duration::from_secs(5)) => r,
            };
            match probe_res {
                Ok(p) => {
                    cm_consec_fails = 0;
                    {
                        let mut st = backend.state.write().unwrap_or_else(|e| e.into_inner());
                        st.latency_ms = p.rtt_ms;
                    }
                    backend.step_policy_event(Event::ProxyProbeResult {
                        ok: true,
                        generation: Some(gen),
                        route_key: Some(route_key.clone()),
                        error_kind: None,
                        timed_out: false,
                        http_status: Some(200),
                        elapsed_ms: Some(p.rtt_ms),
                        is_retry: false,
                        cycle_timed_out: false,
                        detail: None,
                    });
                }
                Err(err) => {
                    cm_consec_fails = cm_consec_fails.saturating_add(1);
                    let detail = err.to_string();
                    backend.step_policy_event(Event::ProxyProbeResult {
                        ok: false,
                        generation: Some(gen),
                        route_key: Some(route_key.clone()),
                        error_kind: Some(ProbeErrorKind::TunnelEstablish),
                        timed_out: matches!(err, crate::outbound::OutboundError::Timeout(_)),
                        http_status: None,
                        elapsed_ms: None,
                        is_retry: false,
                        cycle_timed_out: false,
                        detail: Some(detail.clone()),
                    });
                    // Immediately wake VPN supervisor on cm-core health failure!
                    backend.vpn_wake.notify_one();
                    if cm_consec_fails >= 2 && backend.cm_core.can_failover() {
                        cm_consec_fails = 0;
                        let _ = try_cm_core_failover(&backend, &detail);
                    }
                }
            }
        } else {
            let cold_retry = !is_ready;
            let res = tokio::select! {
                biased;
                _ = wait_watch_true(&mut shutdown_rx) => break,
                r = pool.probe(&checks_bin, upstream_port, gen, &route_key, cold_retry, managed_creds.as_deref()) => r,
            };

            if let Ok((ok, err_kind, timed_out, status, elapsed_ms, detail)) = res {
                {
                    let mut st = backend.state.write().unwrap_or_else(|e| e.into_inner());
                    st.latency_ms = elapsed_ms;
                }
                backend.step_policy_event(Event::ProxyProbeResult {
                    ok,
                    generation: Some(gen),
                    route_key: Some(route_key.clone()),
                    error_kind: err_kind,
                    timed_out,
                    http_status: status,
                    elapsed_ms: Some(elapsed_ms),
                    is_retry: false,
                    cycle_timed_out: false,
                    detail,
                });
            }
        }

        let cadence = if is_ready || is_manual {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(250)
        };
        tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => break,
            _ = tokio::time::sleep(cadence) => {}
        }
    }
    pool.close().await;
}

async fn run_vpn_probe_supervisor(
    backend: Arc<GatewayBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let checks_bin = backend.config.resolved_checks_binary();
    let mut pool = VpnChildPool::new();
    let mut failover_attempts_in_round: usize = 0;
    let mut failed_rounds: u32 = 0;
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let now_ns = backend.clock.now_ns();
        let (eligible, using_cm_core, device, gen, route_key, managed_epoch, cooldowns, managed_creds) = {
            let st = backend.state.read().unwrap_or_else(|e| e.into_inner());
            let using_cm = st.mode == ProxyMode::BuiltinAppOnly && backend.cm_core.is_configured();
            let device = st.policy.tun_device().to_string();
            let creds = if !using_cm && device == APP_SCOPE {
                st.managed_credentials.clone()
            } else {
                None
            };
            let auth_ready = using_cm || device != APP_SCOPE || creds.is_some();
            let bin_ready = using_cm || checks_bin.is_file();
            let eligible = st.policy.backend_available_ns(now_ns)
                && (st.mode != ProxyMode::ExternalTun || st.active_route_key.is_some())
                && st.policy.tun_current_ns(now_ns)
                && bin_ready
                && auth_ready;
            let gen = st.policy.generation();
            let rk = st.probe_route_key();
            let ep = st.policy.managed_epoch().map(ToOwned::to_owned);
            let cd = st.exit_backoff.schedule(now_ns);
            (eligible, using_cm, device, gen, rk, ep, cd, creds)
        };

        if !eligible || device.is_empty() {
            pool.close().await;
            failover_attempts_in_round = 0;
            failed_rounds = 0;
            tokio::select! {
                biased;
                _ = wait_watch_true(&mut shutdown_rx) => break,
                _ = backend.vpn_wake.notified() => continue,
                _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
            }
        }

        let (ok, retryable, transport_failure, exit_ip, exit_country, reason, report) =
            if using_cm_core {
                let Some(driver) = backend.cm_core.active_driver() else {
                    continue;
                };
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => break,
                    r = run_cm_core_vpn_checks(&driver) => r,
                }
            } else {
                let rep = tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => break,
                    r = pool.probe(
                        &checks_bin,
                        &device,
                        backend.app_port,
                        gen,
                        &route_key,
                        &cooldowns,
                        managed_creds.as_deref(),
                    ) => r,
                };
                let ok = rep.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let retryable = is_vpn_report_retryable(&rep);
                let transport_failure = is_vpn_transport_failure(&rep);
                let exit_ip = rep
                    .get("exit")
                    .and_then(|e| e.get("ip"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let exit_country = rep
                    .get("exit")
                    .and_then(|e| e.get("country"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let reason = rep
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("VPN 检测无有效结果")
                    .to_string();
                (ok, retryable, transport_failure, exit_ip, exit_country, reason, rep)
            };

        let after_ns = backend.clock.now_ns();
        {
            let mut st = backend.state.write().unwrap_or_else(|e| e.into_inner());
            st.exit_backoff.observe(after_ns, &report);
            st.leak_monitor.note_exit(&report);
            st.vpn_result = report;
        }

        backend.step_policy_event(Event::VpnReport {
            ok,
            retryable,
            exit_unavailable: retryable,
            transport_failure,
            device: Some(device),
            route_key: Some(route_key),
            managed_epoch,
            generation: Some(gen),
            exit_ip,
            exit_country,
            reason: reason.clone(),
        });

        if ok {
            failover_attempts_in_round = 0;
            failed_rounds = 0;
            // Persist active node via `spawn_blocking` ONLY after it passes verification!
            if using_cm_core {
                let cm_core = Arc::clone(&backend.cm_core);
                let _ = tokio::task::spawn_blocking(move || cm_core.persist_if_dirty()).await;
            }
        } else if using_cm_core && transport_failure && backend.cm_core.can_failover() {
            // Bounded failover round: rotate immediately at most `node_count - 1` times,
            // then sleep with bounded exponential backoff (2s -> 5s -> 10s) to prevent
            // infinite spin-loop & CPU/disk storm when all nodes are unreachable!
            let max_immediate_hops = backend.cm_core.node_count().saturating_sub(1);
            if failover_attempts_in_round < max_immediate_hops {
                if try_cm_core_failover(&backend, &reason).is_some() {
                    failover_attempts_in_round += 1;
                    continue;
                }
            } else {
                failover_attempts_in_round = 0;
                failed_rounds = failed_rounds.saturating_add(1);
            }
        } else if !using_cm_core && transport_failure {
            failover_attempts_in_round = 0;
            external_route::recheck_external_pool_on_transport_failure(&backend).await;
        } else {
            failover_attempts_in_round = 0;
        }

        let delay = if ok {
            Duration::from_nanos(VPN_INTERVAL_NS)
        } else if using_cm_core {
            let secs = match failed_rounds {
                0 | 1 => 2,
                2 => 5,
                _ => 10,
            };
            Duration::from_secs(secs)
        } else {
            Duration::from_nanos(VPN_RETRY_INTERVAL_NS)
        };
        tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => break,
            _ = backend.vpn_wake.notified() => {}
            _ = tokio::time::sleep(delay) => {}
        }
    }
    pool.close().await;
}

async fn run_resolver_sample_supervisor(
    backend: Arc<GatewayBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let checks_bin = backend.config.resolved_checks_binary();
    loop {
        tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => break,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }

        if !checks_bin.is_file() {
            continue;
        }

        let now_ns = backend.clock.now_ns();
        let maybe_gen = {
            let mut st = backend.state.write().unwrap_or_else(|e| e.into_inner());
            let gen = st.effective_generation();
            if !st.policy.permitted_ns(now_ns) || st.leak_monitor.busy {
                None
            } else {
                if st.leak_monitor.dns_generation != Some(gen) {
                    st.leak_monitor.dns_generation = None;
                    st.leak_monitor.dns_status = None;
                    st.leak_monitor.dns_detail = None;
                    st.leak_monitor.dns_retry = false;
                    st.leak_monitor.next_due_ns = 0;
                }
                let due = st.leak_monitor.requested || now_ns >= st.leak_monitor.next_due_ns;
                let throttled = st
                    .leak_monitor
                    .last_start_ns
                    .is_some_and(|last| now_ns.saturating_sub(last) < RESOLVER_RETRY_NS);
                if due && !throttled {
                    st.leak_monitor.busy = true;
                    st.leak_monitor.requested = false;
                    st.leak_monitor.last_start_ns = Some(now_ns);
                    Some((gen, st.mode == ProxyMode::BuiltinAppOnly))
                } else {
                    None
                }
            }
        };

        let Some((gen, is_managed)) = maybe_gen else {
            continue;
        };

        let port = backend.app_port;
        let resolver_stdin = build_resolver_sample_stdin(
            backend.internal_port,
            backend.internal_tokens.token_for(InternalScope::Resolver),
            is_managed,
        );
        let sample_fut = async {
            let mut stdin_bytes = resolver_stdin.map_err(io::Error::other)?;
            let mut child = Command::new(&checks_bin)
                .args(["resolver-sample", "--port", &port.to_string()])
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .env("LC_ALL", "C")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                let write_res = stdin.write_all(&stdin_bytes).await;
                let flush_res = stdin.flush().await;
                drop(stdin);
                crate::layer2::volatile_zeroize_vec(&mut stdin_bytes);
                write_res?;
                flush_res?;
            } else {
                crate::layer2::volatile_zeroize_vec(&mut stdin_bytes);
            }
            child.wait_with_output().await
        };

        let outcome = tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => break,
            r = tokio::time::timeout(RESOLVER_TIMEOUT, sample_fut) => r,
        };

        let (status, detail, ok_sources, total_sources, warning) = match outcome {
            Ok(Ok(out)) if out.status.success() && out.stdout.len() <= MAX_RESOLVER_OUTPUT_BYTES => {
                match serde_json::from_slice::<Value>(&out.stdout)
                    .ok()
                    .and_then(|v| summarize_resolver_sample(&v).ok())
                {
                    Some(summary) => summary,
                    None => ("unknown".to_string(), "采样组件返回无效数据".to_string(), 0, 4, false),
                }
            }
            Ok(_) => ("unknown".to_string(), "采样前置检查未通过".to_string(), 0, 4, false),
            Err(_) => ("unknown".to_string(), "采样超时".to_string(), 0, 4, false),
        };

        let finish_ns = backend.clock.now_ns();
        {
            let mut st = backend.state.write().unwrap_or_else(|e| e.into_inner());
            st.leak_monitor.busy = false;
            if st.effective_generation() == gen && st.policy.permitted_ns(finish_ns) {
                let retry = status != "sample" && !st.leak_monitor.dns_retry;
                let delay = if retry {
                    RESOLVER_RETRY_NS
                } else {
                    RESOLVER_INTERVAL_NS
                };
                st.leak_monitor.dns_retry = retry;
                st.leak_monitor.next_due_ns = finish_ns.saturating_add(delay);
                st.leak_monitor.dns_generation = Some(gen);
                st.leak_monitor.dns_status = Some(status);
                st.leak_monitor.dns_detail = Some(detail.clone());
                st.leak_monitor.dns_checked_unix = Some(unix_now_secs());
            }
        }

        // Purely observational event: NEVER grants or extends any lease.
        backend.step_policy_event(Event::DnsDiagnostic {
            sources_ok: ok_sources,
            sources_total: total_sources,
            warning,
            detail: Some(detail),
        });
    }
}

async fn run_native_process_monitor(
    backend: Arc<GatewayBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Some(native) = backend.native_status.clone() else {
        return;
    };
    let Some(protected_gid) = protected_gid_for_uid(backend.config.uid) else {
        return;
    };
    let uid = backend.config.uid;
    let app_port = backend.app_port;
    let mut next_peers_ns: MonotonicNs = 0;

    loop {
        tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => break,
            _ = tokio::time::sleep(OUTSIDE_CLAUDE_INTERVAL) => {}
        }

        let n1 = Arc::clone(&native);
        let outside = tokio::task::spawn_blocking(move || n1.outside_claude(uid, protected_gid))
            .await
            .ok()
            .flatten();
        {
            let mut st = backend.state.write().unwrap_or_else(|e| e.into_inner());
            st.outside_claude = outside;
        }

        let now_ns = backend.clock.now_ns();
        if now_ns >= next_peers_ns {
            let n2 = Arc::clone(&native);
            let peers =
                tokio::task::spawn_blocking(move || n2.peers(uid, protected_gid, app_port))
                    .await
                    .ok()
                    .flatten();
            {
                let mut st = backend.state.write().unwrap_or_else(|e| e.into_inner());
                st.leak_monitor.peers = Some((now_ns, peers));
            }
            next_peers_ns = now_ns.saturating_add(PEER_MONITOR_INTERVAL_NS);
        }
    }
}

// ---------------------------------------------------------------------------
// 10. `GatewayService` Resident Daemon Lifecycle
// ---------------------------------------------------------------------------

/// Full resident `cfc-gateway --service` daemon handle owning:
/// - Exclusive [`GatewayLock`] (`guard.lock`, released cleanly on shutdown)
/// - Listener 1A ([`Gate`] + deadline watchdog + accept loop)
/// - Listener 1B ([`InternalProxyHandle`] on ephemeral memory-only port)
/// - Blocked sink listener (`blocked_port`)
/// - Authenticated `console-v2.sock` ([`ConsoleServerHandle`])
/// - Restricted `proxy-panel.sock` ([`ProxyPanelServerHandle`])
/// - Background supervisor tasks + [`GatewayBackend`]
pub struct GatewayService {
    /// Held for the entire service lifetime; released last on shutdown.
    lock: Option<GatewayLock>,
    backend: Arc<GatewayBackend>,
    console_handle: Arc<ConsoleServerHandle>,
    panel_handle: Option<ProxyPanelServerHandle>,
    panel_socket_path: PathBuf,
    internal_proxy_handle: InternalProxyHandle,
    gate_watchdog_task: JoinHandle<()>,
    gate_accept_task: JoinHandle<()>,
    blocked_sink_task: JoinHandle<()>,
    console_event_relay_task: JoinHandle<()>,
    supervisor_tasks: Vec<JoinHandle<()>>,
    shutdown_tx: watch::Sender<bool>,
    install_signal_handlers: bool,
}

impl GatewayService {
    /// Start the full fail-closed `cfc-gateway --service` daemon:
    /// 1. Acquires exclusive `guard.lock` FIRST (clean fatal error if locked by 0.6.2).
    /// 2. Loads `gateway.json`, `manual-block`, and explicit `proxy-mode.json`
    ///    (defaulting strictly to [`ProxyMode::ExternalTun`]).
    /// 3. Binds Listener 1A (`Gate`, default-blocked, `ready = false`, `generation = 0`)
    ///    and Listener 1B (`InternalProxy`, ephemeral port, default-blocked).
    /// 4. Binds `console-v2.sock` and restricted `proxy-panel.sock`.
    /// 5. Starts watchdog, status broadcaster, and (when enabled) probe supervisors.
    pub async fn start(config: ServiceConfig) -> Result<Self, ServiceError> {
        Self::start_with_os_isolation(config, default_os_isolation_backend()).await
    }

    /// Start [`GatewayService`] with an explicit [`OsIsolationBackend`]
    /// (used by standalone portable `cfc-gateway cm-core-serve` with
    /// [`PortableLoopbackBackend`]).
    pub async fn start_portable(config: ServiceConfig) -> Result<Self, ServiceError> {
        Self::start_with_os_isolation(config, Arc::new(PortableLoopbackBackend::new())).await
    }

    /// Start [`GatewayService`] with a custom [`OsIsolationBackend`].
    pub async fn start_with_os_isolation(
        config: ServiceConfig,
        os_isolation: Arc<dyn OsIsolationBackend>,
    ) -> Result<Self, ServiceError> {
        // Step 1: Acquire exclusive `guard.lock` BEFORE touching ANY socket or file.
        let lock = GatewayLock::acquire(&config.support_dir)?;

        // Step 2: Load explicit `proxy-mode.json` (strictly defaults to ExternalTun!).
        let mode_store = ProxyModeStore::new(&config.support_dir);
        let mode = mode_store.load_mode()?;
        let pin_store = PinStore::new(&config.support_dir);
        let config_store = ManagedConfigStore::new(&config.support_dir);

        // Load persisted `gateway.json` port record (fail-closed on corruption!).
        let saved_port_record = load_gateway_port_record(&config.support_dir)?;
        let requested_app_port = match config.override_app_port {
            Some(p) => p,
            None => saved_port_record.as_ref().map(|r| r.port).unwrap_or(0),
        };
        if requested_app_port == EXTERNAL_UPSTREAM_PORT
            || requested_app_port == MANAGED_UPSTREAM_PORT
        {
            return Err(ServiceError::InvalidGatewayPort(
                "应用网关端口与代理内核端口冲突".into(),
            ));
        }

        // Load persisted `manual-block` marker.
        let manual_at_startup = manual_block_marker_present(&config.support_dir);

        // Load mode-isolated failover pins & cached managed snapshot status upfront.
        let cached_external_pin = pin_store.read_v2_pin(ProxyMode::ExternalTun).ok().flatten();
        let cached_managed_pin = pin_store.read_v2_pin(ProxyMode::BuiltinAppOnly).ok().flatten();
        let initial_route_pin = match pin_store.read_v2_pin(mode) {
            Ok(p) => p,
            Err(_) => Some("invalid".to_string()),
        };
        let cached_config_status = config_store.status().unwrap_or_else(|_| empty_snapshot_status());
        let cached_managed_failover = config_store.load_active().ok().flatten().map(|s| {
            let (group, fallback_group, members, test_url) = extract_managed_failover_info(&s);
            CachedManagedFailoverInfo {
                digest_v2: s.metadata().digest_v2.clone(),
                group,
                fallback_group,
                members,
                test_url,
            }
        });

        // Step 3: Initialize pure PolicyEngine (default-blocked, ready = false, generation = 0).
        let santa_required = santa_enrolled_at(&config.santa_var_root, config.uid);
        let mut policy_cfg = PolicyConfig::for_mode(mode.to_policy_mode());
        policy_cfg.upstream_port = Some(match mode {
            ProxyMode::ExternalTun => config.external_upstream_port,
            ProxyMode::BuiltinAppOnly => config.managed_upstream_port,
        });
        policy_cfg.manual_at_startup = manual_at_startup;
        policy_cfg.santa_required = santa_required;
        policy_cfg.route_pin = initial_route_pin;
        policy_cfg.strict_vpn_fencing = true;
        let policy = PolicyEngine::new(policy_cfg);

        // Bind Listener 1A strictly on `127.0.0.1:<requested_app_port>`.
        let listener_1a = Gate::bind_loopback(requested_app_port).await.map_err(|_| {
            ServiceError::InvalidGatewayPort(
                "原网关端口被占用，保持断网；不会改用新端口导致现有应用失联".into(),
            )
        })?;
        let app_port = listener_1a
            .local_addr()
            .map_err(|e| ServiceError::Io(format!("listener 1A local_addr failed: {e}")))?
            .port();
        if app_port == EXTERNAL_UPSTREAM_PORT || app_port == MANAGED_UPSTREAM_PORT {
            return Err(ServiceError::InvalidGatewayPort(
                "应用网关端口与代理内核端口冲突".into(),
            ));
        }

        // Persist Listener 1A `<app_port>` atomically to `gateway.json`.
        save_gateway_port_record(&config.support_dir, app_port, mode.is_builtin())?;

        // Bind sink blocked-port listener (`127.0.0.1:0`, drops every accepted socket).
        let blocked_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .map_err(|e| ServiceError::Io(format!("bind blocked sink port failed: {e}")))?;
        let blocked_port = blocked_listener
            .local_addr()
            .map_err(|e| ServiceError::Io(format!("blocked sink local_addr failed: {e}")))?
            .port();

        // Load self-developed pure-Rust `cm-core` profile, Wave 1 multi-slot / IP hygiene /
        // egress-pin / anti-location shield components, and `TrafficMonitor`.
        let cm_core = Arc::new(CmCoreManager::load_or_empty(&config.support_dir));
        let slot_manager = Arc::new(
            SlotManager::open(
                Some(&config.support_dir),
                os_isolation,
                Arc::clone(&config.clock),
            )
            .map_err(|e| ServiceError::Io(format!("load slots.json failed: {e}")))?,
        );
        let ip_hygiene_path = IpHygieneLedger::ledger_path(&config.support_dir);
        let ip_hygiene_ledger = IpHygieneLedger::load_or_new(&ip_hygiene_path)
            .map_err(|e| ServiceError::Io(format!("load ip-hygiene.json failed: {e}")))?;
        let ip_hygiene = Arc::new(Mutex::new(ip_hygiene_ledger));
        let egress_pin_path = config.support_dir.join("managed").join(EGRESS_PIN_FILE);
        let initial_egress_pin = load_global_egress_pin(&egress_pin_path)?;

        let protected_gid = protected_gid_for_uid(config.uid).unwrap_or(0);
        let attributor: Arc<dyn ClientAttributor> = DarwinClientAttributor::load(
            &config.resolved_cm_status_dylib(),
            config.uid,
            protected_gid,
        )
        .map(|a| Arc::new(a) as Arc<dyn ClientAttributor>)
        .unwrap_or_else(|| Arc::new(NoopClientAttributor));
        let traffic_monitor = Arc::new(TrafficMonitor::new(Some(&config.support_dir), attributor));
        let anti_location_shield = Arc::new(AntiLocationShield::new(
            traffic_monitor.anti_location_level().into(),
        ));
        traffic_monitor.set_location_telemetry_filter(Arc::new(AntiLocationShieldFilter::new(
            Arc::clone(&anti_location_shield),
        )));

        // Construct default-blocked Gate (`phase = Blocked`, `generation = 0`).
        // In BuiltinAppOnly mode, use self-developed `cm-core` DirectOutbound if configured,
        // otherwise stay strictly in `UpstreamMode::ManagedUnconfigured`.
        let initial_upstream = match mode {
            ProxyMode::ExternalTun => UpstreamMode::ExternalPlain {
                port: config.external_upstream_port,
            },
            ProxyMode::BuiltinAppOnly => match cm_core.active_driver() {
                Some(drv) => UpstreamMode::DirectOutbound(drv),
                None => UpstreamMode::ManagedUnconfigured,
            },
        };
        let probe_backend_slot: Arc<OnceLock<Weak<GatewayBackend>>> = Arc::new(OnceLock::new());
        let coalescer = Arc::new(RouteAdmissionCoalescer::new(Arc::new(
            LiveServiceRouteProbe {
                backend: Arc::clone(&probe_backend_slot),
            },
        )));
        let gate_cfg = GateConfig::new(initial_upstream)
            .with_clock(Arc::clone(&config.clock))
            .with_coalescer(coalescer)
            .with_traffic_monitor(Arc::clone(&traffic_monitor));
        let gate = Gate::new(gate_cfg);

        // Bind Listener 1B (`127.0.0.1:0`, ephemeral memory-only, NEVER persisted!).
        let internal_tokens = Arc::new(InternalScopeTokens::generate()?);
        let allowlist = config
            .internal_allowlist
            .clone()
            .unwrap_or_else(|| Arc::new(InternalAllowlist::bundled_default()));
        let internal_proxy = InternalProxyServer::bind_with_config(
            Arc::clone(&gate),
            Arc::clone(&internal_tokens),
            allowlist,
            InternalProxyConfig {
                forbidden_app_port: Some(app_port),
                ..InternalProxyConfig::default()
            },
        )
        .await?;
        let internal_port = internal_proxy.local_port();
        let internal_proxy_handle = internal_proxy.spawn();

        // Optional `CMStatus.dylib` loader.
        let native_status = NativeDarwinStatus::try_load(&config.resolved_cm_status_dylib());

        // Check `claude_binding` status read-only.
        let binding = ClaudeBinding::new(&config.home_dir, &config.support_dir);
        let code_entry = if binding.requested() {
            if binding.connected() {
                "claude".to_string()
            } else {
                "changed".to_string()
            }
        } else {
            "guard".to_string()
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (console_events_tx, mut console_events_rx) = mpsc::channel::<ConsoleEvent>(32);

        let initial_state = ServiceState {
            mode,
            policy,
            generation_base: 0,
            groups_revision: 0,
            selection_mode: ProxySelectionMode::Unknown,
            selected_group: None,
            selected_leaf: None,
            selected_protocol: None,
            preview_store: PreviewStore::new(Arc::clone(&config.clock)),
            cached_config_status,
            cached_external_pin,
            cached_managed_pin,
            cached_managed_failover,
            restart_backoff: RestartBackoff::new(),
            release_schedule: ReleaseCheckSchedule::with_clock(Arc::clone(&config.clock)),
            last_valid_audit: None,
            santa_required,
            santa_json: json!({"ok": false, "enabled": santa_required, "detail": if santa_required { "等待核验 Santa 启动规则" } else { "尚未接入 Santa" }}),
            claude_updates: None,
            mihomo_hb: None,
            managed_credentials: None,
            active_route_key: None,
            route_view: None,
            route_note: String::new(),
            rechecking_pool: false,
            last_recheck_unix: None,
            next_recheck_ns: 0,
            latency_ms: 0,
            vpn_result: vpn_failure_json("等待 VPN 必检"),
            exit_backoff: ExitBackoff::new(),
            leak_monitor: LeakMonitorState::default(),
            outside_claude: None,
            delay_cache: HashMap::new(),
            children_pids: HashMap::new(),
            pinned_code_pid: None,
            code_pid: None,
            code_launchers: HashSet::new(),
            code_sessions: 0,
            code_entry,
            auto_upgrade: false,
            desktop_update: json!({"phase": "idle"}),
            monitor_update: json!({"phase": "idle"}),
            monitor_latest: None,
            santa_latest: None,
            pending_desktop_latest: None,
            runtime_handoff: json!({}),
            handoff_confirm_active: false,
            setup_configured: false,
            verify_isolation: config.verify_isolation,
        };

        let backend = Arc::new(GatewayBackend {
            config: config.clone(),
            app_port,
            internal_port,
            blocked_port,
            clock: Arc::clone(&config.clock),
            gate: Arc::clone(&gate),
            traffic_monitor: Arc::clone(&traffic_monitor),
            cm_core: Arc::clone(&cm_core),
            slot_manager: Arc::clone(&slot_manager),
            ip_hygiene: Arc::clone(&ip_hygiene),
            ip_hygiene_path,
            anti_location_shield: Arc::clone(&anti_location_shield),
            egress_pin_path,
            global_egress_pin: RwLock::new(initial_egress_pin),
            internal_tokens: Arc::clone(&internal_tokens),
            delay_limiter: DelayLimiter::with_clock(Arc::clone(&config.clock)),
            native_status,
            state: RwLock::new(initial_state),
            config_io_lock: AsyncMutex::new(()),
            manual_block_lock: Mutex::new(()),
            helper: AsyncMutex::new(None),
            authorize_lock: AsyncMutex::new(()),
            active_helper_session_id: AtomicU64::new(0),
            next_helper_session_id: AtomicU64::new(1),
            vpn_wake: Arc::new(Notify::new()),
            shutdown_tx: shutdown_tx.clone(),
            console_events_tx,
            self_weak: OnceLock::new(),
            updater_cancel: Arc::new(AtomicBool::new(false)),
            updater_busy: Arc::new(AtomicBool::new(false)),
            handoff_confirm_tx: Mutex::new(None),
        });
        let _ = backend.self_weak.set(Arc::downgrade(&backend));
        let _ = probe_backend_slot.set(Arc::downgrade(&backend));

        // Step 4: Bind `console-v2.sock` and restricted `proxy-panel.sock`.
        let backend_trait: Arc<dyn ConsoleBackend> = Arc::clone(&backend) as Arc<dyn ConsoleBackend>;
        let console_server = match ConsoleServer::bind(
            &config.support_dir,
            config.console_config.clone(),
            Arc::clone(&backend_trait),
        ) {
            Ok(s) => s,
            Err(e) => {
                internal_proxy_handle.shutdown().await;
                gate.close("startup failed");
                return Err(e.into());
            }
        };
        let console_handle = Arc::new(console_server.start());

        let (panel_handle, panel_socket_path) = if config.enable_panel_server {
            let panel_server = match ProxyPanelServer::bind(
                &config.support_dir,
                config.panel_config.clone(),
                backend_trait,
            ) {
                Ok(s) => s,
                Err(e) => {
                    if let Ok(handle) = Arc::try_unwrap(console_handle) {
                        handle.shutdown().await;
                    }
                    internal_proxy_handle.shutdown().await;
                    gate.close("startup failed");
                    return Err(e.into());
                }
            };
            let handle = panel_server.start();
            let path = handle.socket_path().to_path_buf();
            (Some(handle), path)
        } else {
            (
                None,
                config
                    .support_dir
                    .join(crate::console::PROXY_PANEL_SOCKET_NAME),
            )
        };

        // Step 5: Spawn Gate watchdog, Listener 1A accept loop, blocked sink, and supervisors.
        let gate_watchdog_task = gate.spawn_deadline_watchdog();
        let gate_accept_task = tokio::spawn({
            let gate = Arc::clone(&gate);
            async move {
                let _ = gate.serve_listener(listener_1a).await;
            }
        });
        let blocked_sink_task = tokio::spawn({
            let mut stop_rx = shutdown_rx.clone();
            async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut stop_rx) => break,
                        res = blocked_listener.accept() => match res {
                            Ok((stream, _)) => drop(stream),
                            Err(_) => break,
                        },
                    }
                }
            }
        });

        // Relay async `ConsoleEvent`s (e.g. `setup` reports) to attached console clients.
        let console_event_relay_task = tokio::spawn({
            let console = Arc::clone(&console_handle);
            let mut stop_rx = shutdown_rx.clone();
            async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut stop_rx) => break,
                        item = console_events_rx.recv() => {
                            let Some(evt) = item else { break };
                            let _ = console.publish_event(&evt);
                        }
                    }
                }
            }
        });

        let mut supervisor_tasks = Vec::new();
        supervisor_tasks.push(tokio::spawn(run_policy_tick_supervisor(
            Arc::clone(&backend),
            shutdown_rx.clone(),
        )));

        if config.enable_background_supervisors {
            supervisor_tasks.push(tokio::spawn(run_external_tun_and_route_supervisor(
                Arc::clone(&backend),
                shutdown_rx.clone(),
            )));
            supervisor_tasks.push(tokio::spawn(run_health_probe_supervisor(
                Arc::clone(&backend),
                shutdown_rx.clone(),
            )));
            supervisor_tasks.push(tokio::spawn(run_vpn_probe_supervisor(
                Arc::clone(&backend),
                shutdown_rx.clone(),
            )));
            supervisor_tasks.push(tokio::spawn(run_resolver_sample_supervisor(
                Arc::clone(&backend),
                shutdown_rx.clone(),
            )));
            supervisor_tasks.push(tokio::spawn(run_native_process_monitor(
                Arc::clone(&backend),
                shutdown_rx.clone(),
            )));
        }

        Ok(Self {
            lock: Some(lock),
            backend,
            console_handle,
            panel_handle,
            panel_socket_path,
            internal_proxy_handle,
            gate_watchdog_task,
            gate_accept_task,
            blocked_sink_task,
            console_event_relay_task,
            supervisor_tasks,
            shutdown_tx,
            install_signal_handlers: config.install_signal_handlers,
        })
    }

    pub fn app_port(&self) -> u16 {
        self.backend.app_port
    }

    pub fn internal_port(&self) -> u16 {
        self.backend.internal_port
    }

    pub fn blocked_port(&self) -> u16 {
        self.backend.blocked_port
    }

    pub fn console_socket_path(&self) -> &Path {
        self.console_handle.socket_path()
    }

    pub fn panel_socket_path(&self) -> &Path {
        &self.panel_socket_path
    }

    pub fn panel_enabled(&self) -> bool {
        self.panel_handle.is_some()
    }

    pub fn gate(&self) -> &Arc<Gate> {
        &self.backend.gate
    }

    pub fn traffic_monitor(&self) -> &Arc<TrafficMonitor> {
        &self.backend.traffic_monitor
    }

    pub fn cm_core(&self) -> &Arc<CmCoreManager> {
        &self.backend.cm_core
    }

    pub fn slot_manager(&self) -> &Arc<SlotManager> {
        &self.backend.slot_manager
    }

    pub fn ip_hygiene(&self) -> &Arc<Mutex<IpHygieneLedger>> {
        &self.backend.ip_hygiene
    }

    pub fn anti_location_shield(&self) -> &Arc<AntiLocationShield> {
        &self.backend.anti_location_shield
    }

    pub fn os_isolation(&self) -> &Arc<dyn OsIsolationBackend> {
        self.backend.slot_manager.os_isolation()
    }

    // ---- High-level zero-secret GatewayService helpers for all Wave 1/2 RPCs ----

    pub async fn slots_list(&self) -> Result<SlotsListResult, ConsoleRpcError> {
        self.backend.slots_list().await
    }

    pub async fn slots_create(
        &self,
        req: SlotsCreateRequest,
    ) -> Result<SlotSingleResult, ConsoleRpcError> {
        self.backend.slots_create(req).await
    }

    pub async fn slots_update(
        &self,
        req: SlotsUpdateRequest,
    ) -> Result<SlotSingleResult, ConsoleRpcError> {
        self.backend.slots_update(req).await
    }

    pub async fn slots_delete(&self, slot_id: String) -> Result<SlotsDeleteResult, ConsoleRpcError> {
        self.backend.slots_delete(slot_id).await
    }

    pub async fn slots_start(
        &self,
        req: SlotsStartRequest,
    ) -> Result<SlotSingleResult, ConsoleRpcError> {
        self.backend.slots_start(req).await
    }

    pub async fn slots_stop(
        &self,
        req: SlotsStopRequest,
    ) -> Result<SlotSingleResult, ConsoleRpcError> {
        self.backend.slots_stop(req).await
    }

    pub async fn slots_revoke(
        &self,
        req: SlotsRevokeRequest,
    ) -> Result<SlotSingleResult, ConsoleRpcError> {
        self.backend.slots_revoke(req).await
    }

    pub async fn slots_browser_policy(
        &self,
        slot_id: String,
    ) -> Result<SlotsBrowserPolicyResult, ConsoleRpcError> {
        self.backend.slots_browser_policy(slot_id).await
    }

    pub async fn chain_list(&self) -> Result<ChainListResult, ConsoleRpcError> {
        self.backend.chain_list().await
    }

    pub async fn chain_import(
        &self,
        req: ChainImportRequest,
    ) -> Result<ChainImportResult, ConsoleRpcError> {
        self.backend.chain_import(req).await
    }

    pub async fn chain_import_mihomo_yaml(
        &self,
        req: ChainImportRequest,
    ) -> Result<ChainImportMihomoResult, ConsoleRpcError> {
        self.backend.chain_import_mihomo_yaml(req).await
    }

    pub async fn chain_delete(
        &self,
        req: ChainDeleteRequest,
    ) -> Result<ChainDeleteResult, ConsoleRpcError> {
        self.backend.chain_delete(req).await
    }

    pub async fn chain_probe(
        &self,
        req: ChainProbeRequest,
    ) -> Result<ChainProbeResult, ConsoleRpcError> {
        self.backend.chain_probe(req).await
    }

    pub async fn egress_pin_get(
        &self,
        req: EgressPinGetRequest,
    ) -> Result<EgressPinGetResult, ConsoleRpcError> {
        self.backend.egress_pin_get(req).await
    }

    pub async fn egress_pin_set(
        &self,
        req: EgressPinSetRequest,
    ) -> Result<EgressPinSetResult, ConsoleRpcError> {
        self.backend.egress_pin_set(req).await
    }

    pub async fn egress_evaluate(
        &self,
        req: EgressEvaluateRequest,
    ) -> Result<EgressEvaluateResult, ConsoleRpcError> {
        self.backend.egress_evaluate(req).await
    }

    pub async fn ip_hygiene_list(
        &self,
        req: IpHygieneListRequest,
    ) -> Result<IpHygieneListResult, ConsoleRpcError> {
        self.backend.ip_hygiene_list(req).await
    }

    pub async fn ip_hygiene_probe_geo_drift(
        &self,
        req: IpHygieneProbeGeoDriftRequest,
    ) -> Result<IpHygieneProbeGeoDriftResult, ConsoleRpcError> {
        self.backend.ip_hygiene_probe_geo_drift(req).await
    }

    pub async fn ip_hygiene_quarantine(
        &self,
        req: IpHygieneQuarantineRequest,
    ) -> Result<IpHygieneRecordResult, ConsoleRpcError> {
        self.backend.ip_hygiene_quarantine(req).await
    }

    pub async fn ip_hygiene_release_quarantine(
        &self,
        req: IpHygieneReleaseRequest,
    ) -> Result<IpHygieneRecordResult, ConsoleRpcError> {
        self.backend.ip_hygiene_release_quarantine(req).await
    }

    pub async fn ip_hygiene_correction_dossier(
        &self,
        req: IpHygieneCorrectionDossierRequest,
    ) -> Result<IpHygieneCorrectionDossierResult, ConsoleRpcError> {
        self.backend.ip_hygiene_correction_dossier(req).await
    }

    pub async fn ip_hygiene_record_submission(
        &self,
        req: IpHygieneRecordSubmissionRequest,
    ) -> Result<IpHygieneRecordResult, ConsoleRpcError> {
        self.backend.ip_hygiene_record_submission(req).await
    }

    pub async fn shield_status(
        &self,
        req: ShieldStatusRequest,
    ) -> Result<ShieldStatusResult, ConsoleRpcError> {
        self.backend.shield_status(req).await
    }

    pub async fn shield_set_level(
        &self,
        req: ShieldSetLevelRequest,
    ) -> Result<ShieldSetLevelResult, ConsoleRpcError> {
        self.backend.shield_set_level(req).await
    }

    pub async fn policy_packs_list(&self) -> Result<PolicyPacksListResult, ConsoleRpcError> {
        self.backend.policy_packs_list().await
    }

    pub async fn policy_packs_apply(
        &self,
        req: PolicyPacksApplyRequest,
    ) -> Result<PolicyPacksApplyResult, ConsoleRpcError> {
        self.backend.policy_packs_apply(req).await
    }

    pub fn internal_tokens(&self) -> &Arc<InternalScopeTokens> {
        &self.backend.internal_tokens
    }

    pub fn backend(&self) -> &Arc<GatewayBackend> {
        &self.backend
    }

    pub fn console_handle(&self) -> &ConsoleServerHandle {
        &self.console_handle
    }

    pub fn panel_handle(&self) -> Option<&ProxyPanelServerHandle> {
        self.panel_handle.as_ref()
    }

    /// Signal the daemon to begin graceful shutdown.
    pub fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Create a fresh one-shot `0o700` helper rendezvous directory and `helper.sock`.
    pub fn create_helper_rendezvous(&self) -> Result<HelperRendezvous, ServiceError> {
        HelperRendezvous::create(&self.backend.config.rendezvous_root)
    }

    /// Accept `cm-helper` on `rendezvous`, immediately unlink `helper.sock` &
    /// rmdir parent, verify peer credentials, execute `Hello`/`HelloAck`, wire
    /// priority `Heartbeat` frames directly into `PolicyEngine` + `Gate`, and
    /// attach the active [`HelperClient`] to this service.
    pub async fn accept_helper_rendezvous(
        &self,
        rendezvous: HelperRendezvous,
        accept_timeout: Duration,
    ) -> Result<Arc<HelperClient>, ServiceError> {
        GatewayBackend::accept_helper_rendezvous_internal(
            Arc::clone(&self.backend),
            rendezvous,
            accept_timeout,
            None,
        )
        .await
    }

    /// Run until console `quit`, startup idle timeout, explicit shutdown signal,
    /// or `SIGTERM`/`SIGINT`, then perform full clean teardown.
    pub async fn run_until_shutdown(self) -> Result<(), ServiceError> {
        if self.install_signal_handlers {
            SIGNAL_STOP_REQUESTED.store(false, Ordering::Release);
            // SAFETY: `handle_termination_signal` performs only an async-signal-safe atomic store.
            unsafe {
                libc::signal(
                    libc::SIGTERM,
                    handle_termination_signal as *const () as libc::sighandler_t,
                );
                libc::signal(
                    libc::SIGINT,
                    handle_termination_signal as *const () as libc::sighandler_t,
                );
            }
        }

        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let mut console_stop_rx = self.console_handle.subscribe_stop();

        loop {
            if *shutdown_rx.borrow_and_update() {
                break;
            }
            if let Some(reason) = console_stop_rx.borrow_and_update().clone() {
                match reason {
                    ConsoleStopReason::QuitRequested
                    | ConsoleStopReason::IdleStartupTimeout
                    | ConsoleStopReason::Shutdown
                    | ConsoleStopReason::AcceptFailed(_) => break,
                }
            }
            if self.install_signal_handlers && SIGNAL_STOP_REQUESTED.load(Ordering::Acquire) {
                break;
            }
            tokio::select! {
                biased;
                _ = wait_watch_true(&mut shutdown_rx) => break,
                changed = console_stop_rx.changed() => {
                    if changed.is_err() || console_stop_rx.borrow().is_some() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(100)), if self.install_signal_handlers => {}
            }
        }

        self.shutdown().await
    }

    /// Perform clean daemon teardown:
    /// 1. Permanently closes `PolicyEngine` + `Gate` FIRST so protected apps stop forwarding
    ///    immediately while `cfc-gateway` remains alive during `0x16 Shutdown`.
    /// 2. Sends `0x16 Shutdown` to `cm-helper` (stopping Mihomo while preserving PF anchor).
    /// 3. Shuts down Listener 1B, `console-v2.sock`, and `proxy-panel.sock` (unlinking sockets).
    /// 4. Gracefully joins background supervisor tasks (so `pool.close()` reaps `cfc-checks`
    ///    cleanly before falling back to abort + `kill_on_drop`).
    /// 5. Releases `guard.lock` strictly last.
    pub async fn shutdown(mut self) -> Result<(), ServiceError> {
        let _ = self.shutdown_tx.send(true);

        // 1. Permanently close PolicyEngine & Gate FIRST so zero traffic forwards
        //    during the up-to-2.0s `0x16 Shutdown` RPC and late heartbeats cannot re-permit Gate.
        {
            let now_ns = self.backend.clock.now_ns();
            let mut st = self.backend.state.write().unwrap_or_else(|e| e.into_inner());
            let _ = st.policy.close(now_ns);
            st.preview_store.clear();
            st.managed_credentials = None;
        }
        self.backend.gate.close("网关已关闭");
        for slot in self.backend.slot_manager.list_slots() {
            if slot.status == SlotStatus::Running {
                let _ = self
                    .backend
                    .slot_manager
                    .stop_slot(&slot.slot_id, "网关已关闭");
            }
        }
        if let Some(drv) = self.backend.cm_core.active_driver() {
            drv.on_gate_revoked("网关已关闭");
            // Yield briefly so any queued `0x05 RevokeSession` frame flushes to the wire
            // before runtime teardown closes sockets.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // 2. Stop Mihomo via helper `0x16 Shutdown` (preserving PF anchor!).
        let maybe_helper = {
            let mut guard = self.backend.helper.lock().await;
            guard.take()
        };
        if let Some(helper) = maybe_helper {
            if helper.is_connected() {
                let _ = helper.shutdown().await;
            } else {
                helper.close().await;
            }
        }

        // 3. Abort relay task first so `console_handle` has refcount 1, then shut down
        //    Listener 1B, console-v2.sock, and proxy-panel.sock cleanly.
        self.console_event_relay_task.abort();
        let _ = self.console_event_relay_task.await;
        self.internal_proxy_handle.shutdown().await;
        if let Ok(console_handle) = Arc::try_unwrap(self.console_handle) {
            console_handle.shutdown().await;
        }
        if let Some(panel_handle) = self.panel_handle.take() {
            panel_handle.shutdown().await;
        }

        // 4. Gracefully join supervisor tasks briefly so `HealthChildPool`/`VpnChildPool`
        //    run `pool.close().await`, then abort any remaining tasks (`kill_on_drop` reaps children).
        for mut task in self.supervisor_tasks {
            if tokio::time::timeout(Duration::from_millis(300), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
        self.blocked_sink_task.abort();
        let _ = self.blocked_sink_task.await;
        let _ = self.gate_accept_task.await;
        let _ = self.gate_watchdog_task.await;

        // 5. Release exclusive `guard.lock` AFTER all sockets are unbound.
        drop(self.lock.take());
        Ok(())
    }
}

/// Top-level `cfc-gateway --service` daemon entrypoint for `main.rs`.
pub async fn run_daemon(config: ServiceConfig) -> Result<(), ServiceError> {
    let service = GatewayService::start(config).await?;
    service.run_until_shutdown().await
}

// ---------------------------------------------------------------------------
// 11. Unit Tests (Temp Dirs Only, Zero Live System / Network / Process Touch)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    mod selector_recovery;
    use crate::clock::VirtualClock;
    use crate::console::{
        CONSOLE_PROTOCOL_VERSION, CONSOLE_V2_SOCKET_NAME, PROXY_PANEL_SOCKET_NAME,
    };
    use crate::mihomo::MANAGED_PIN_V2_FILE;
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    const SAMPLE_YAML_V1: &str = r#"
proxies:
  - name: Tokyo-01
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: example.com
    network: tcp
    udp: false
    skip-cert-verify: false
  - name: Osaka-02
    type: trojan
    server: 203.0.113.20
    port: 443
    password: super-secret-trojan-password-v1
    sni: example.org
    network: tcp
    udp: false
    skip-cert-verify: false
proxy-groups:
  - name: Claude
    type: select
    proxies:
      - AutoPool
      - Tokyo-01
      - Osaka-02
  - name: AutoPool
    type: fallback
    proxies:
      - Tokyo-01
      - Osaka-02
    url: https://www.gstatic.com/generate_204
    interval: 300
    timeout: 3500
    lazy: true
"#;

    const SAMPLE_YAML_V2: &str = r#"
proxies:
  - name: Singapore-03
    type: vless
    server: 198.51.100.33
    port: 443
    uuid: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
    tls: true
    servername: sg.example.com
    network: tcp
    udp: false
    skip-cert-verify: false
  - name: Frankfurt-04
    type: trojan
    server: 203.0.113.44
    port: 443
    password: another-secret-password-v2
    sni: de.example.org
    network: tcp
    udp: false
    skip-cert-verify: false
proxy-groups:
  - name: Claude
    type: select
    proxies:
      - Singapore-03
      - Frankfurt-04
"#;

    struct TestConsoleClient {
        reader: BufReader<OwnedReadHalf>,
        writer: OwnedWriteHalf,
        next_id: u64,
        session_id: String,
    }

    impl TestConsoleClient {
        async fn connect_and_hello(socket_path: &Path) -> Self {
            let stream = UnixStream::connect(socket_path)
                .await
                .expect("connect console-v2.sock");
            let (r, w) = stream.into_split();
            let mut client = Self {
                reader: BufReader::new(r),
                writer: w,
                next_id: 1,
                session_id: String::new(),
            };
            let hello = json!({
                "v": CONSOLE_PROTOCOL_VERSION,
                "id": client.next_id,
                "action": "hello",
                "console_version": "0.7.0",
                "capabilities": ["proxy-v1"],
            });
            client.next_id += 1;
            client.send_json(&hello).await;
            let attached = client.read_next_event().await;
            assert_eq!(attached["event"], "attached", "unexpected: {attached}");
            assert_eq!(attached["protocol"], 2);
            client.session_id = attached["session_id"]
                .as_str()
                .expect("session_id")
                .to_string();
            client
        }

        async fn send_json(&mut self, value: &Value) {
            let mut line = serde_json::to_vec(value).expect("serialize req");
            line.push(b'\n');
            self.writer.write_all(&line).await.expect("write req");
            self.writer.flush().await.expect("flush req");
        }

        async fn read_next_event(&mut self) -> Value {
            let mut line = String::new();
            let n = tokio::time::timeout(Duration::from_secs(3), self.reader.read_line(&mut line))
                .await
                .expect("read timeout")
                .expect("read io");
            assert!(n > 0, "unexpected EOF from console-v2.sock");
            serde_json::from_str(&line).expect("parse NDJSON event")
        }

        async fn request(&mut self, mut payload: Value) -> Value {
            let id = self.next_id;
            self.next_id += 1;
            let obj = payload.as_object_mut().expect("payload object");
            obj.insert("v".into(), json!(CONSOLE_PROTOCOL_VERSION));
            obj.insert("id".into(), json!(id));
            if !obj.contains_key("session_id") {
                obj.insert("session_id".into(), json!(self.session_id));
            }
            self.send_json(&payload).await;
            loop {
                let evt = self.read_next_event().await;
                if evt["event"] == "reply" && evt["id"] == id {
                    return evt;
                }
            }
        }

        async fn wait_for_status(&mut self) -> Value {
            loop {
                let evt = self.read_next_event().await;
                if evt["event"] == "status" {
                    return evt;
                }
            }
        }
    }

    #[tokio::test]
    async fn service_startup_lock_exclusion_defaults_external_tun_blocked_and_reuses_port() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = ServiceConfig::for_tests(tmp.path()).expect("config");

        // Even if a dummy `Helpers/mihomo` binary and an active built-in snapshot
        // exist on disk, explicit `proxy-mode.json` absence MUST strictly default
        // to `ProxyMode::ExternalTun`!
        let helpers_dir = cfg.app_contents_dir.join("Helpers");
        fs::create_dir_all(&helpers_dir).unwrap();
        fs::write(helpers_dir.join("mihomo"), b"not-a-real-binary").unwrap();

        let service = GatewayService::start(cfg.clone())
            .await
            .expect("GatewayService::start");

        // 1. Exclusive guard.lock prevents a second gateway without touching first gateway.
        let second = GatewayService::start(cfg.clone()).await;
        assert!(
            matches!(second, Err(ServiceError::LockHeld)),
            "second gateway must fail with LockHeld"
        );
        assert!(service.console_socket_path().exists());
        assert!(service.panel_socket_path().exists());

        // 2. Both Listener 1A and Listener 1B start default-blocked (ready=false, generation=0).
        assert_eq!(service.backend().current_mode(), ProxyMode::ExternalTun);
        assert_eq!(service.gate().phase(), FencePhase::Blocked);
        assert_eq!(service.gate().generation(), 0);
        assert_eq!(service.backend().current_generation(), 0);
        assert_ne!(service.app_port(), 0);
        assert_ne!(service.internal_port(), 0);
        assert_ne!(service.app_port(), service.internal_port());

        // 3. `gateway.json` persists ONLY Listener 1A `<app_port>`, never `<internal_port>`.
        let saved = load_gateway_port_record(&cfg.support_dir)
            .expect("load gateway.json")
            .expect("gateway.json must exist");
        assert_eq!(saved.version, 1);
        assert_eq!(saved.port, service.app_port());
        assert!(!saved.managed);

        let persisted_port = service.app_port();
        let console_path = service.console_socket_path().to_path_buf();
        let panel_path = service.panel_socket_path().to_path_buf();

        // 4. Clean teardown removes sockets, closes gate, and releases guard.lock.
        service.shutdown().await.expect("clean shutdown");
        assert!(!console_path.exists(), "console-v2.sock must be unlinked");
        assert!(!panel_path.exists(), "proxy-panel.sock must be unlinked");
        assert!(!GatewayLock::probe_held(&cfg.support_dir).expect("probe lock"));

        // 5. Restarting reuses the exact persisted `app_port` from `gateway.json`.
        let restarted = GatewayService::start(cfg.clone())
            .await
            .expect("restart after clean teardown");
        assert_eq!(restarted.app_port(), persisted_port);
        assert_eq!(restarted.backend().current_mode(), ProxyMode::ExternalTun);
        assert_eq!(restarted.gate().phase(), FencePhase::Blocked);
        restarted.shutdown().await.expect("second shutdown");
    }

    #[tokio::test]
    async fn manual_block_persists_across_restart_and_resume_stays_blocked() {
        let tmp = TempDir::new().expect("tempdir");
        let mut cfg = ServiceConfig::for_tests(tmp.path()).expect("config");
        cfg.console_config.status_broadcast_interval = Duration::from_millis(80);

        let service = GatewayService::start(cfg.clone()).await.expect("start");
        let mut client = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

        let block_reply = client.request(json!({ "action": "block" })).await;
        assert_eq!(block_reply["ok"], true, "{block_reply}");
        assert!(manual_block_marker_present(&cfg.support_dir));

        let status = client.wait_for_status().await;
        assert_eq!(status["manual"], true);
        assert_eq!(status["ready"], false);
        assert_eq!(status["proxy"]["mode"], "external_tun");

        drop(client);
        service.shutdown().await.expect("shutdown 1");
        assert!(
            manual_block_marker_present(&cfg.support_dir),
            "manual-block must survive clean shutdown"
        );

        // Restart: manual block must remain active on startup!
        let restarted = GatewayService::start(cfg.clone()).await.expect("restart");
        let mut client2 =
            TestConsoleClient::connect_and_hello(restarted.console_socket_path()).await;
        let status2 = client2.wait_for_status().await;
        assert_eq!(status2["manual"], true);
        assert_eq!(status2["ready"], false);

        // Resume clears marker and manual flag, yet stays blocked until fresh probes pass.
        let resume_reply = client2.request(json!({ "action": "resume" })).await;
        assert_eq!(resume_reply["ok"], true, "{resume_reply}");
        assert!(!manual_block_marker_present(&cfg.support_dir));
        assert_eq!(restarted.gate().phase(), FencePhase::Blocked);

        let status3 = client2.wait_for_status().await;
        assert_eq!(status3["manual"], false);
        assert_eq!(status3["ready"], false);

        drop(client2);
        restarted.shutdown().await.expect("shutdown 2");
    }

    #[tokio::test]
    async fn proxy_rpc_flow_subscription_rejection_stale_gen_import_commit_mode_and_rollback() {
        let tmp = TempDir::new().expect("tempdir");
        let mut cfg = ServiceConfig::for_tests(tmp.path()).expect("config");
        cfg.console_config.status_broadcast_interval = Duration::from_millis(80);

        let service = GatewayService::start(cfg.clone()).await.expect("start");
        let mut client = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

        // 1. Reject remote HTTP/HTTPS subscription URL with E_SUBSCRIPTION_UNSUPPORTED_IN_0_7
        //    in BOTH `node_uris` and `local_yaml` modes.
        let sub_uri = client
            .request(json!({
                "action": "proxy.import_preview",
                "source_kind": "node_uris",
                "content": "https://sub.example.com/clash.yaml",
            }))
            .await;
        assert_eq!(sub_uri["ok"], false);
        assert_eq!(sub_uri["code"], "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7");

        let sub_yaml = client
            .request(json!({
                "action": "proxy.import_preview",
                "source_kind": "local_yaml",
                "content": "https://sub.example.com/profile",
            }))
            .await;
        assert_eq!(sub_yaml["ok"], false);
        assert_eq!(sub_yaml["code"], "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7");

        // 2. Switching to builtin_app_only before importing config fails with E_NO_BUILTIN_CONFIG.
        let gen0 = service.backend().current_generation();
        let no_cfg = client
            .request(json!({
                "action": "proxy.set_mode",
                "expected_generation": gen0,
                "mode": "builtin_app_only",
                "acknowledge_experimental": true,
            }))
            .await;
        assert_eq!(no_cfg["ok"], false);
        assert_eq!(no_cfg["code"], "E_NO_BUILTIN_CONFIG");

        // 3. Stale expected_generation fails with E_STALE_GENERATION.
        let stale = client
            .request(json!({
                "action": "proxy.set_mode",
                "expected_generation": gen0 + 77,
                "mode": "builtin_app_only",
                "acknowledge_experimental": true,
            }))
            .await;
        assert_eq!(stale["ok"], false);
        assert_eq!(stale["code"], "E_STALE_GENERATION");

        // 4. Import preview #1 (offline local YAML with IP-only nodes) -> zero secrets in reply!
        let prev1 = client
            .request(json!({
                "action": "proxy.import_preview",
                "source_kind": "local_yaml",
                "content": SAMPLE_YAML_V1,
            }))
            .await;
        assert_eq!(prev1["ok"], true, "{prev1}");
        let prev1_str = prev1.to_string();
        assert!(!prev1_str.contains("11111111-2222-3333-4444-555555555555"));
        assert!(!prev1_str.contains("super-secret-trojan-password-v1"));
        let token1 = prev1["data"]["preview_token"].as_str().unwrap().to_string();
        let digest1 = prev1["data"]["config_digest_v2"].as_str().unwrap().to_string();

        // 5. Commit #1 with wrong expected_generation -> E_STALE_GENERATION (token remains valid).
        let stale_commit = client
            .request(json!({
                "action": "proxy.import_commit",
                "expected_generation": gen0 + 5,
                "preview_token": token1,
                "expected_digest": digest1,
            }))
            .await;
        assert_eq!(stale_commit["ok"], false);
        assert_eq!(stale_commit["code"], "E_STALE_GENERATION");

        // 6. Commit #1 with exact expected_generation + token + digest succeeds!
        let commit1 = client
            .request(json!({
                "action": "proxy.import_commit",
                "expected_generation": gen0,
                "preview_token": token1,
                "expected_digest": digest1,
            }))
            .await;
        assert_eq!(commit1["ok"], true, "{commit1}");
        let snap1_id = commit1["data"]["snapshot"]["snapshot_id"]
            .as_str()
            .unwrap()
            .to_string();
        let gen1 = commit1["data"]["generation"].as_u64().unwrap();
        assert!(gen1 > gen0);

        // One-time preview_token replay fails with E_PREVIEW_EXPIRED.
        let replay_tok = client
            .request(json!({
                "action": "proxy.import_commit",
                "expected_generation": gen1,
                "preview_token": token1,
                "expected_digest": digest1,
            }))
            .await;
        assert_eq!(replay_tok["ok"], false);
        assert_eq!(replay_tok["code"], "E_PREVIEW_EXPIRED");

        // 7. Import preview #2 + commit #2 so rollback snapshot #1 becomes previous.
        let prev2 = client
            .request(json!({
                "action": "proxy.import_preview",
                "source_kind": "local_yaml",
                "content": SAMPLE_YAML_V2,
            }))
            .await;
        assert_eq!(prev2["ok"], true, "{prev2}");
        let token2 = prev2["data"]["preview_token"].as_str().unwrap().to_string();
        let digest2 = prev2["data"]["config_digest_v2"].as_str().unwrap().to_string();
        let commit2 = client
            .request(json!({
                "action": "proxy.import_commit",
                "expected_generation": gen1,
                "preview_token": token2,
                "expected_digest": digest2,
            }))
            .await;
        assert_eq!(commit2["ok"], true, "{commit2}");
        let gen2 = commit2["data"]["generation"].as_u64().unwrap();

        // 8. Check `proxy.rollback_info`.
        let rb_info = client.request(json!({ "action": "proxy.rollback_info" })).await;
        assert_eq!(rb_info["ok"], true, "{rb_info}");
        assert_eq!(rb_info["data"]["rollback_available"], true);
        assert_eq!(rb_info["data"]["previous"]["snapshot_id"], snap1_id);
        assert_eq!(rb_info["data"]["previous"]["digest_v2"], digest1);

        // 9. Switch mode to `builtin_app_only` -> succeeds & persists `proxy-mode.json`.
        let set_mode = client
            .request(json!({
                "action": "proxy.set_mode",
                "expected_generation": gen2,
                "mode": "builtin_app_only",
                "acknowledge_experimental": true,
            }))
            .await;
        assert_eq!(set_mode["ok"], true, "{set_mode}");
        let gen3 = set_mode["data"]["generation"].as_u64().unwrap();
        assert_eq!(
            ProxyModeStore::new(&cfg.support_dir).load_mode().unwrap(),
            ProxyMode::BuiltinAppOnly
        );

        // 10. `proxy.list` in built-in mode returns redacted nodes/groups with ZERO secrets.
        let list = client.request(json!({ "action": "proxy.list" })).await;
        assert_eq!(list["ok"], true, "{list}");
        let list_str = list.to_string();
        assert!(list_str.contains("Singapore-03"));
        assert!(!list_str.contains("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"));
        assert!(!list_str.contains("another-secret-password-v2"));

        // 11. Trust built-in failover pin -> writes isolated `managed-fallback-v2.sha256`.
        let trust = client
            .request(json!({
                "action": "proxy.trust_failover",
                "expected_generation": gen3,
                "expected_digest": digest2,
            }))
            .await;
        assert_eq!(trust["ok"], true, "{trust}");
        assert_eq!(trust["data"]["failover"]["state"], "trusted");
        assert!(cfg.support_dir.join(MANAGED_PIN_V2_FILE).is_file());
        assert!(!cfg.support_dir.join("fallback-v2.sha256").exists());
        let gen4 = trust["data"]["generation"].as_u64().unwrap();

        // 12. Rollback with wrong digest -> E_DIGEST_MISMATCH.
        let bad_rb = client
            .request(json!({
                "action": "proxy.rollback",
                "expected_generation": gen4,
                "snapshot_id": snap1_id,
                "expected_digest": "0".repeat(64),
            }))
            .await;
        assert_eq!(bad_rb["ok"], false);
        assert_eq!(bad_rb["code"], "E_DIGEST_MISMATCH");

        // 13. Valid rollback restores snapshot #1, flags failover_review_required=true, stays blocked!
        let rb = client
            .request(json!({
                "action": "proxy.rollback",
                "expected_generation": gen4,
                "snapshot_id": snap1_id,
                "expected_digest": digest1,
            }))
            .await;
        assert_eq!(rb["ok"], true, "{rb}");
        assert_eq!(rb["data"]["snapshot"]["snapshot_id"], snap1_id);
        assert_eq!(rb["data"]["failover_review_required"], true);
        assert_eq!(service.gate().phase(), FencePhase::Blocked);

        // 14. Revoke failover trust removes `managed-fallback-v2.sha256`.
        let gen5 = rb["data"]["generation"].as_u64().unwrap();
        let revoke = client
            .request(json!({
                "action": "proxy.revoke_failover_trust",
                "expected_generation": gen5,
            }))
            .await;
        assert_eq!(revoke["ok"], true, "{revoke}");
        assert!(!cfg.support_dir.join(MANAGED_PIN_V2_FILE).exists());

        drop(client);
        service.shutdown().await.expect("clean shutdown");
    }

    #[tokio::test]
    async fn helper_client_rendezvous_immediate_unlink_heartbeat_apply_and_shutdown() {
        let tmp = tempfile::Builder::new()
            .prefix("cm-svc-")
            .tempdir_in("/private/tmp")
            .expect("tempdir in /private/tmp");
        let clock = Arc::new(VirtualClock::from_secs(1000));
        let cfg = ServiceConfig::for_tests(tmp.path())
            .expect("config")
            .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);

        let service = GatewayService::start(cfg.clone()).await.expect("start");

        // Commit a built-in config & switch mode to `builtin_app_only` BEFORE connecting
        // the `Managed` mock helper so `Hello.mode == expected_helper_mode (Managed)` matches!
        let mut client = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;
        let prev = client
            .request(json!({
                "action": "proxy.import_preview",
                "source_kind": "local_yaml",
                "content": SAMPLE_YAML_V1,
            }))
            .await;
        assert_eq!(prev["ok"], true);
        let gen = service.backend().current_generation();
        let commit = client
            .request(json!({
                "action": "proxy.import_commit",
                "expected_generation": gen,
                "preview_token": prev["data"]["preview_token"],
                "expected_digest": prev["data"]["config_digest_v2"],
            }))
            .await;
        assert_eq!(commit["ok"], true);
        let gen_pre_mode = commit["data"]["generation"].as_u64().unwrap();
        let mode_init = client
            .request(json!({
                "action": "proxy.set_mode",
                "expected_generation": gen_pre_mode,
                "mode": "builtin_app_only",
                "acknowledge_experimental": true,
            }))
            .await;
        assert_eq!(mode_init["ok"], true, "{mode_init}");

        let rendezvous = service
            .create_helper_rendezvous()
            .expect("create rendezvous");

        // Verify 0700 parent dir & 0600 helper.sock before accept.
        let rdir = rendezvous.dir_path().to_path_buf();
        let rsock = rendezvous.socket_path().to_path_buf();
        assert!(rdir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(RENDEZVOUS_DIR_PREFIX));
        assert_eq!(fs::symlink_metadata(&rdir).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::symlink_metadata(&rsock).unwrap().mode() & 0o777, 0o600);

        let shutdown_observed = Arc::new(AtomicBool::new(false));
        let apply_observed = Arc::new(AtomicBool::new(false));
        let select_observed = Arc::new(AtomicBool::new(false));
        let delay_observed = Arc::new(AtomicBool::new(false));
        let mock_clock = Arc::clone(&clock);
        let mock_sock = rsock.clone();
        let mock_shutdown_flag = Arc::clone(&shutdown_observed);
        let mock_apply_flag = Arc::clone(&apply_observed);
        let mock_select_flag = Arc::clone(&select_observed);
        let mock_delay_flag = Arc::clone(&delay_observed);

        // Spawn mock in-process `cm-helper` speaking exact §3.3 binary protocol.
        let helper_task = tokio::spawn(async move {
            let mut stream = UnixStream::connect(&mock_sock)
                .await
                .expect("mock helper connect");
            let hello = HelperHello {
                protocol: HELPER_IPC_PROTOCOL,
                helper_pid: std::process::id(),
                mode: HelperModeWire::Managed,
                pf_baseline: ["a".repeat(64), "b".repeat(64)],
                mihomo_sha256: Some("c".repeat(64)),
            };
            let hello_frame =
                encode_helper_frame(TAG_HELLO, &serde_json::to_vec(&hello).unwrap()).unwrap();
            write_helper_frame_async(&mut stream, &hello_frame, Duration::from_secs(2))
                .await
                .unwrap();

            let (ack_kind, ack_payload) =
                read_helper_frame_async(&mut stream, Some(Duration::from_secs(2)))
                    .await
                    .unwrap();
            assert_eq!(ack_kind, TAG_HELLO_ACK);
            let ack: HelperHelloAck = serde_json::from_slice(&ack_payload).unwrap();
            assert_eq!(ack.protocol, HELPER_IPC_PROTOCOL);
            assert_eq!(ack.gateway_pid, std::process::id());
            assert_eq!(ack.mode, HelperModeWire::Managed);

            // Send initial healthy Heartbeat (`0x03`).
            let hb1 = HelperHeartbeat {
                seq: 1,
                checked_monotonic_ns: mock_clock.now_ns(),
                ok: true,
                reason: None,
                pf_ok: true,
                process_count: 2,
                recheck_ps: false,
                santa: None,
                updates: None,
                mihomo: None,
            };
            let hb1_frame =
                encode_helper_frame(TAG_HEARTBEAT, &serde_json::to_vec(&hb1).unwrap()).unwrap();
            write_helper_frame_async(&mut stream, &hb1_frame, Duration::from_secs(2))
                .await
                .unwrap();

            // Serve incoming RPC frames (`0x10 ApplyConfig`, `0x14 ProxySelect`,
            // `0x15 DelayProbe`, `0x16 Shutdown`).
            while let Ok((kind, payload)) =
                read_helper_frame_async(&mut stream, Some(Duration::from_secs(5))).await
            {
                match kind {
                    TAG_APPLY_CONFIG => {
                        let meta_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                        let meta: Value = serde_json::from_slice(&payload[2..2 + meta_len]).unwrap();
                        let req_id = meta["request_id"].as_u64().unwrap();
                        let digest_v2 = meta["expected_digest_v2"].as_str().unwrap().to_string();
                        let cfg_bytes = &payload[2 + meta_len..];
                        validate_helper_config_payload(cfg_bytes).expect("valid Stage-1 JSON");
                        mock_apply_flag.store(true, Ordering::Release);
                        let resp = HelperRpcResponse {
                            req_id,
                            ok: true,
                            data: Some(json!({
                                "config_digest": digest_v2,
                                "route_epoch": "epoch-1",
                                "proxy_auth": {
                                    "username": "0123456789abcdef0123456789abcdef",
                                    "password": "f".repeat(64),
                                },
                                "mihomo_pid": 4242,
                                "mihomo_birth_us": 123456789,
                            })),
                            error_code: None,
                            message: None,
                        };
                        let rf = encode_helper_frame(
                            TAG_RESPONSE,
                            &serde_json::to_vec(&resp).unwrap(),
                        )
                        .unwrap();
                        write_helper_frame_async(&mut stream, &rf, Duration::from_secs(2))
                            .await
                            .unwrap();
                    }
                    TAG_PROXY_SELECT => {
                        let req: Value = serde_json::from_slice(&payload).unwrap();
                        let req_id = req["req_id"].as_u64().unwrap();
                        assert_eq!(req["group"], "Claude");
                        assert_eq!(req["member"], "Osaka-02");
                        mock_select_flag.store(true, Ordering::Release);
                        let resp = HelperRpcResponse {
                            req_id,
                            ok: true,
                            data: Some(json!({ "route_epoch": "epoch-2" })),
                            error_code: None,
                            message: None,
                        };
                        let rf = encode_helper_frame(
                            TAG_RESPONSE,
                            &serde_json::to_vec(&resp).unwrap(),
                        )
                        .unwrap();
                        write_helper_frame_async(&mut stream, &rf, Duration::from_secs(2))
                            .await
                            .unwrap();
                    }
                    TAG_DELAY_PROBE => {
                        let req: Value = serde_json::from_slice(&payload).unwrap();
                        let req_id = req["req_id"].as_u64().unwrap();
                        assert_eq!(req["proxy"], "Tokyo-01");
                        mock_delay_flag.store(true, Ordering::Release);
                        let resp = HelperRpcResponse {
                            req_id,
                            ok: true,
                            data: Some(json!({ "delay_ms": 47 })),
                            error_code: None,
                            message: None,
                        };
                        let rf = encode_helper_frame(
                            TAG_RESPONSE,
                            &serde_json::to_vec(&resp).unwrap(),
                        )
                        .unwrap();
                        write_helper_frame_async(&mut stream, &rf, Duration::from_secs(2))
                            .await
                            .unwrap();
                    }
                    TAG_SHUTDOWN => {
                        let req: Value = serde_json::from_slice(&payload).unwrap();
                        let req_id = req["req_id"].as_u64().unwrap();
                        mock_shutdown_flag.store(true, Ordering::Release);
                        let resp = HelperRpcResponse {
                            req_id,
                            ok: true,
                            data: Some(json!({ "pf_anchor_preserved": true })),
                            error_code: None,
                            message: None,
                        };
                        let rf = encode_helper_frame(
                            TAG_RESPONSE,
                            &serde_json::to_vec(&resp).unwrap(),
                        )
                        .unwrap();
                        let _ = write_helper_frame_async(&mut stream, &rf, Duration::from_secs(2))
                            .await;
                        break;
                    }
                    _ => break,
                }
            }
        });

        let helper_client = service
            .accept_helper_rendezvous(rendezvous, Duration::from_secs(3))
            .await
            .expect("accept and handshake");

        // Rendezvous socket AND parent dir MUST already be unlinked/rmdir'd!
        assert!(!rsock.exists(), "helper.sock must be unlinked immediately");
        assert!(!rdir.exists(), "rendezvous dir must be rmdir'd immediately");
        assert!(helper_client.is_connected());

        // Wait briefly for heartbeat #1 to be consumed into PolicyEngine.
        tokio::time::sleep(Duration::from_millis(40)).await;
        let snap = service.backend().status_snapshot().await;
        assert!(snap.firewall, "priority Heartbeat must mark firewall_ok");
        assert_eq!(snap.audited_processes, 2);

        // Apply active built-in config via `proxy.set_mode` -> streams 0x10 to helper
        // and configures Gate with ManagedAuth credentials!
        let gen2 = service.backend().current_generation();
        let mode_res = client
            .request(json!({
                "action": "proxy.set_mode",
                "expected_generation": gen2,
                "mode": "builtin_app_only",
                "acknowledge_experimental": true,
            }))
            .await;
        assert_eq!(mode_res["ok"], true, "{mode_res}");
        assert!(apply_observed.load(Ordering::Acquire));
        assert!(
            service
                .gate()
                .snapshot_fence()
                .upstream
                .mode
                .is_managed(),
            "Gate must switch to ManagedAuth after helper ApplyConfig"
        );

        // Test `proxy.select` over helper (`0x14`) + `proxy.probe_delay` (`0x15` + 3s cooldown).
        let gen3 = mode_res["data"]["generation"].as_u64().unwrap();
        let sel_res = client
            .request(json!({
                "action": "proxy.select",
                "expected_generation": gen3,
                "group": "Claude",
                "node": "Osaka-02",
            }))
            .await;
        assert_eq!(sel_res["ok"], true, "{sel_res}");
        assert!(select_observed.load(Ordering::Acquire));
        assert_eq!(sel_res["data"]["selection_mode"], "manual");

        let probe_res = client
            .request(json!({
                "action": "proxy.probe_delay",
                "node": "Tokyo-01",
            }))
            .await;
        assert_eq!(probe_res["ok"], true, "{probe_res}");
        assert_eq!(probe_res["data"]["delay_ms"], 47);
        assert!(delay_observed.load(Ordering::Acquire));
        // Second immediate delay probe on same leaf hits 3s cooldown (`E_RATE_LIMITED`)!
        let probe_limited = client
            .request(json!({
                "action": "proxy.probe_delay",
                "node": "Tokyo-01",
            }))
            .await;
        assert_eq!(probe_limited["ok"], false);
        assert_eq!(probe_limited["code"], "E_RATE_LIMITED");
        // Delay probes MUST NEVER grant permission!
        assert_eq!(service.gate().phase(), FencePhase::Blocked);

        // Exercise priority Heartbeat -> full admission -> audit_pause -> resume -> PF revocation!
        clock.advance_ms(500);
        service.backend().ingest_helper_heartbeat(HelperHeartbeat {
            seq: 2,
            checked_monotonic_ns: clock.now_ns(),
            ok: true,
            reason: None,
            pf_ok: true,
            process_count: 1,
            recheck_ps: false,
            santa: None,
            updates: None,
            mihomo: Some(HelperMihomoHeartbeat {
                active: true,
                state: "running".to_string(),
                pid: Some(4242),
                birth_us: Some(123456789),
                listener_owned: true,
                config_digest: Some(prev["data"]["config_digest_v2"].as_str().unwrap().to_string()),
                route_epoch: Some("epoch-2".to_string()),
                entry_group: Some("Claude".to_string()),
                active_chain: vec!["Claude".to_string(), "Osaka-02".to_string()],
                tun_disabled: true,
                mode_global: true,
                restart_count: 0,
            }),
        });
        let pgen = service.backend().state.read().unwrap().policy.generation();
        service.backend().step_policy_event(Event::VpnReport {
            ok: true,
            retryable: false,
            exit_unavailable: false,
            transport_failure: false,
            device: Some(APP_SCOPE.to_string()),
            route_key: Some("epoch-2".to_string()),
            managed_epoch: Some("epoch-2".to_string()),
            generation: Some(pgen),
            exit_ip: Some("198.51.100.77".to_string()),
            exit_country: Some("JP".to_string()),
            reason: "VPN 必检 5/5 通过".to_string(),
        });
        for _ in 0..2 {
            service.backend().step_policy_event(Event::ProxyProbeStart {
                generation: Some(pgen),
                route_key: Some("epoch-2".to_string()),
                retry: false,
            });
            service.backend().step_policy_event(Event::ProxyProbeResult {
                ok: true,
                generation: Some(pgen),
                route_key: Some("epoch-2".to_string()),
                error_kind: None,
                timed_out: false,
                http_status: Some(200),
                elapsed_ms: Some(45),
                is_retry: false,
                cycle_timed_out: false,
                detail: None,
            });
        }
        assert_eq!(service.gate().phase(), FencePhase::Permitted);

        // Transient `recheck_ps` heartbeat enters `AuditPaused` without bumping generation.
        clock.advance_ms(100);
        let gen_before_pause = service.gate().generation();
        service.backend().ingest_helper_heartbeat(HelperHeartbeat {
            seq: 3,
            checked_monotonic_ns: clock.now_ns(),
            ok: false,
            reason: Some("transient ps recheck".to_string()),
            pf_ok: true,
            process_count: 1,
            recheck_ps: true,
            santa: None,
            updates: None,
            mihomo: Some(HelperMihomoHeartbeat {
                active: true,
                state: "running".to_string(),
                pid: Some(4242),
                birth_us: Some(123456789),
                listener_owned: true,
                config_digest: Some(prev["data"]["config_digest_v2"].as_str().unwrap().to_string()),
                route_epoch: Some("epoch-2".to_string()),
                entry_group: Some("Claude".to_string()),
                active_chain: vec!["Claude".to_string(), "Osaka-02".to_string()],
                tun_disabled: true,
                mode_global: true,
                restart_count: 0,
            }),
        });
        assert_eq!(service.gate().phase(), FencePhase::AuditPaused);
        assert_eq!(service.gate().generation(), gen_before_pause);

        // Clean heartbeat within <200ms resumes same generation.
        clock.advance_ms(50);
        service.backend().ingest_helper_heartbeat(HelperHeartbeat {
            seq: 4,
            checked_monotonic_ns: clock.now_ns(),
            ok: true,
            reason: None,
            pf_ok: true,
            process_count: 1,
            recheck_ps: false,
            santa: None,
            updates: None,
            mihomo: Some(HelperMihomoHeartbeat {
                active: true,
                state: "running".to_string(),
                pid: Some(4242),
                birth_us: Some(123456789),
                listener_owned: true,
                config_digest: Some(prev["data"]["config_digest_v2"].as_str().unwrap().to_string()),
                route_epoch: Some("epoch-2".to_string()),
                entry_group: Some("Claude".to_string()),
                active_chain: vec!["Claude".to_string(), "Osaka-02".to_string()],
                tun_disabled: true,
                mode_global: true,
                restart_count: 0,
            }),
        });
        assert_eq!(service.gate().phase(), FencePhase::Permitted);
        assert_eq!(service.gate().generation(), gen_before_pause);

        // PF tamper heartbeat (`pf_ok: false`) immediately hard-revokes Gate!
        clock.advance_ms(50);
        service.backend().ingest_helper_heartbeat(HelperHeartbeat {
            seq: 5,
            checked_monotonic_ns: clock.now_ns(),
            ok: false,
            reason: Some("PF anchor modified".to_string()),
            pf_ok: false,
            process_count: 0,
            recheck_ps: false,
            santa: None,
            updates: None,
            mihomo: None,
        });
        assert_eq!(service.gate().phase(), FencePhase::Blocked);
        assert!(service.gate().generation() > gen_before_pause);

        drop(client);
        // Clean shutdown MUST send `0x16 Shutdown` to helper!
        service.shutdown().await.expect("shutdown");
        helper_task.await.expect("mock helper joined");
        assert!(
            shutdown_observed.load(Ordering::Acquire),
            "GatewayService::shutdown must send 0x16 Shutdown to cm-helper"
        );
    }

    #[tokio::test]
    async fn helper_rendezvous_rejects_untrusted_peer_and_still_unlinks_immediately() {
        let tmp = tempfile::Builder::new()
            .prefix("cm-rej-")
            .tempdir_in("/private/tmp")
            .expect("tempdir in /private/tmp");
        let rdv = HelperRendezvous::create(tmp.path()).expect("create rendezvous");
        let rdir = rdv.dir_path().to_path_buf();
        let rsock = rdv.socket_path().to_path_buf();
        let sock_for_client = rsock.clone();

        let connect_task = tokio::spawn(async move {
            let _stream = UnixStream::connect(&sock_for_client).await.ok();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        // Require root euid=0 (our unprivileged test process has uid != 0) + fake path.
        let strict_policy = HelperPeerPolicy {
            expected_uid: 0,
            allowed_executables: vec![PathBuf::from("/nonexistent/cm-helper")],
        };
        let res = rdv
            .accept_and_handshake(
                &strict_policy,
                19999,
                HelperModeWire::External,
                Duration::from_secs(2),
                |_| {},
                |_| {},
            )
            .await;
        assert!(res.is_err(), "untrusted peer must be rejected");
        assert!(!rsock.exists(), "helper.sock must be unlinked even on auth failure");
        assert!(!rdir.exists(), "rendezvous dir must be rmdir'd even on auth failure");
        connect_task.await.unwrap();
    }

    #[tokio::test]
    async fn corrupt_or_conflicting_gateway_port_fails_closed_without_random_fallback() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = ServiceConfig::for_tests(tmp.path()).expect("config");
        ensure_private_support_dir(&cfg.support_dir).unwrap();

        // 1. Corrupt gateway.json must fail cleanly without substituting a random port.
        fs::write(cfg.support_dir.join(GATEWAY_PORT_FILE), b"{not-json").unwrap();
        let res = GatewayService::start(cfg.clone()).await;
        assert!(matches!(res, Err(ServiceError::InvalidGatewayPort(_))));

        // 2. Port colliding with external 7893 or managed 17893 must be rejected.
        fs::write(
            cfg.support_dir.join(GATEWAY_PORT_FILE),
            br#"{"version":1,"port":7893,"managed":false}"#,
        )
        .unwrap();
        let res7893 = GatewayService::start(cfg.clone()).await;
        assert!(matches!(res7893, Err(ServiceError::InvalidGatewayPort(_))));

        fs::write(
            cfg.support_dir.join(GATEWAY_PORT_FILE),
            br#"{"version":1,"port":17893,"managed":true}"#,
        )
        .unwrap();
        let res17893 = GatewayService::start(cfg.clone()).await;
        assert!(matches!(res17893, Err(ServiceError::InvalidGatewayPort(_))));
    }

    #[tokio::test]
    async fn standard_actions_panel_primitives_backup_copy_and_cooldowns() {
        let tmp = TempDir::new().expect("tempdir");
        let clock = Arc::new(VirtualClock::from_secs(2000));
        let cfg = ServiceConfig::for_tests(tmp.path())
            .expect("config")
            .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);

        let service = GatewayService::start(cfg.clone()).await.expect("start");
        let mut console = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

        // 1. Standard `setup` action runs zero-Python `setup::inspect_setup`.
        let setup_res = console.request(json!({ "action": "setup" })).await;
        assert_eq!(setup_res["ok"], true, "{setup_res}");
        assert_eq!(setup_res["data"]["data"]["managed"], false);
        assert_eq!(setup_res["data"]["data"]["builtinConfigured"], false);

        // 2. `update-interval` and `check-updates`.
        let upd_ok = console
            .request(json!({ "action": "update-interval", "target": "6" }))
            .await;
        assert_eq!(upd_ok["ok"], true);
        let upd_bad = console
            .request(json!({ "action": "update-interval", "target": "12" }))
            .await;
        assert_eq!(upd_bad["ok"], false);
        let check_upd = console.request(json!({ "action": "check-updates" })).await;
        assert_eq!(check_upd["ok"], true);

        // 3. `issue-checks-token` returns Listener 1B ephemeral port (!= app_port) + valid Basic Auth.
        let tok_res = console
            .request(json!({ "action": "issue-checks-token", "scope": "checks" }))
            .await;
        assert_eq!(tok_res["ok"], true, "{tok_res}");
        let issued_port = tok_res["data"]["data"]["internal_port"].as_u64().unwrap() as u16;
        assert_eq!(issued_port, service.internal_port());
        assert_ne!(issued_port, service.app_port());
        let auth_hdr = tok_res["data"]["data"]["proxy_authorization"]
            .as_str()
            .unwrap();
        assert_eq!(
            service
                .internal_tokens()
                .authenticate_header(auth_hdr.as_bytes()),
            Some(InternalScope::Checks)
        );

        // 4. Restricted `proxy-panel.sock`: allows `status`/`block`/`resume`, forbids `set_mode`.
        let panel_path = cfg.support_dir.join(PROXY_PANEL_SOCKET_NAME);
        assert_eq!(panel_path, service.panel_socket_path());
        assert_eq!(
            cfg.support_dir.join(CONSOLE_V2_SOCKET_NAME),
            service.console_socket_path()
        );
        {
            let mut s = UnixStream::connect(&panel_path).await.unwrap();
            s.write_all(b"{\"action\":\"block\"}\n").await.unwrap();
            let mut line = String::new();
            BufReader::new(s).read_line(&mut line).await.unwrap();
            let v: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(v["ok"], true);
            assert_eq!(v["manual"], true);
        }
        {
            let mut s = UnixStream::connect(&panel_path).await.unwrap();
            s.write_all(b"{\"action\":\"set_mode\",\"mode\":\"builtin_app_only\"}\n")
                .await
                .unwrap();
            let mut line = String::new();
            BufReader::new(s).read_line(&mut line).await.unwrap();
            let v: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(v["ok"], false);
            assert_eq!(v["code"], "E_UNAUTHORIZED");
        }
        // Unblock for remaining checks.
        let _ = console.request(json!({ "action": "resume" })).await;

        // 5. Verify exact backup summary copy when primary is available with 0 backups.
        assert_eq!(
            format_backup_summary(true, 0, 0),
            "当前节点可用，暂无可确认的备用节点"
        );

        // 6. Verify `ExitBackoff` monotonic exponential backoff schedule [60, 120, 240, 480, 900].
        let mut backoff = ExitBackoff::new();
        let report_429 = json!({
            "exit": {
                "diagnostics": [{ "source": "Mullvad", "kind": "http_status", "http": 429 }]
            }
        });
        let expected_delays = [60u64, 120, 240, 480, 900];
        for expected in expected_delays {
            let t = clock.now_ns();
            backoff.observe(t, &report_429);
            assert_eq!(backoff.schedule(t).get("Mullvad"), Some(&expected));
            clock.advance_secs(expected);
            assert!(backoff.schedule(clock.now_ns()).is_empty());
        }

        // 7. Verify `recheck_pool` 30-second monotonic cooldown.
        let backend = service.backend();
        // Seed valid audit + TUN + pin so recheck_pool becomes eligible while blocked.
        {
            let now_ns = clock.now_ns();
            let mut st = backend.state.write().unwrap();
            let _ = st.rebuild_policy_fail_closed(
                now_ns,
                ProxyMode::ExternalTun,
                Some("a".repeat(64)),
                false,
                &cfg,
            );
            let _ = st.policy.step_ns(
                now_ns,
                Event::AuditSample {
                    ok: true,
                    checked: ns_to_secs_f64(now_ns),
                    count: 1,
                    recheck_ps: false,
                    reason: None,
                    channel_closed: false,
                    santa_ok: None,
                },
            );
            let _ = st.policy.step_ns(
                now_ns,
                Event::TunUpdate {
                    ok: true,
                    device: "utun4".to_string(),
                    reason: "ok".to_string(),
                    managed_epoch: None,
                },
            );
        }
        assert!(backend.try_begin_recheck_pool(true));
        backend.finish_recheck_pool("rechecked".to_string());
        // Strict `< 30.0s` cooldown rejects at +29.999s.
        clock.advance_ms(29_999);
        // Refresh TUN + audit leases before checking cooldown boundary.
        let t_before = clock.now_ns();
        backend.step_policy_event(Event::AuditSample {
            ok: true,
            checked: ns_to_secs_f64(t_before),
            count: 1,
            recheck_ps: false,
            reason: None,
            channel_closed: false,
            santa_ok: None,
        });
        backend.step_policy_event(Event::TunUpdate {
            ok: true,
            device: "utun4".to_string(),
            reason: "ok".to_string(),
            managed_epoch: None,
        });
        assert!(!backend.try_begin_recheck_pool(true));
        // Exactly at +30.000s cooldown allows recheck!
        clock.advance_ms(1);
        assert!(backend.try_begin_recheck_pool(true));
        backend.finish_recheck_pool("rechecked 2".to_string());

        drop(console);
        service.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn helper_unexpected_eof_and_2_5s_silence_fail_closed_and_watchdog_survives_renewals() {
        let tmp = tempfile::Builder::new()
            .prefix("cm-eof-")
            .tempdir_in("/private/tmp")
            .expect("tempdir in /private/tmp");
        let clock = Arc::new(VirtualClock::from_secs(3_000));
        let cfg = ServiceConfig::for_tests(tmp.path())
            .expect("config")
            .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);

        let service = GatewayService::start(cfg.clone()).await.expect("start");

        // Helper to connect a mock cm-helper that sends an initial heartbeat, forwards
        // any additional heartbeats pushed on `hb_rx`, and drops the socket on `drop_rx`.
        let spawn_mock_helper = |rsock: PathBuf,
                                 clock: Arc<VirtualClock>,
                                 mut hb_rx: tokio::sync::mpsc::UnboundedReceiver<HelperHeartbeat>,
                                 mut drop_rx: tokio::sync::oneshot::Receiver<()>| {
            tokio::spawn(async move {
                let mut stream = UnixStream::connect(&rsock).await.expect("connect");
                let hello = HelperHello {
                    protocol: HELPER_IPC_PROTOCOL,
                    helper_pid: std::process::id(),
                    mode: HelperModeWire::External,
                    pf_baseline: ["a".repeat(64), "b".repeat(64)],
                    mihomo_sha256: None,
                };
                let hf = encode_helper_frame(TAG_HELLO, &serde_json::to_vec(&hello).unwrap())
                    .unwrap();
                write_helper_frame_async(&mut stream, &hf, Duration::from_secs(2))
                    .await
                    .unwrap();
                let (ack_kind, _) =
                    read_helper_frame_async(&mut stream, Some(Duration::from_secs(2)))
                        .await
                        .unwrap();
                assert_eq!(ack_kind, TAG_HELLO_ACK);

                let hb = HelperHeartbeat {
                    seq: 1,
                    checked_monotonic_ns: clock.now_ns(),
                    ok: true,
                    reason: None,
                    pf_ok: true,
                    process_count: 1,
                    recheck_ps: false,
                    santa: None,
                    updates: None,
                    mihomo: None,
                };
                let hbf =
                    encode_helper_frame(TAG_HEARTBEAT, &serde_json::to_vec(&hb).unwrap()).unwrap();
                write_helper_frame_async(&mut stream, &hbf, Duration::from_secs(2))
                    .await
                    .unwrap();

                loop {
                    tokio::select! {
                        biased;
                        _ = &mut drop_rx => break,
                        next = hb_rx.recv() => match next {
                            Some(next_hb) => {
                                let frame = encode_helper_frame(
                                    TAG_HEARTBEAT,
                                    &serde_json::to_vec(&next_hb).unwrap(),
                                )
                                .unwrap();
                                write_helper_frame_async(&mut stream, &frame, Duration::from_secs(2))
                                    .await
                                    .unwrap();
                            }
                            None => {
                                let _ = (&mut drop_rx).await;
                                break;
                            }
                        }
                    }
                }
                drop(stream);
            })
        };

        // --- Part 1: Unexpected helper EOF immediately transitions Permitted Gate -> Blocked ---
        let rdv1 = service.create_helper_rendezvous().expect("rdv1");
        let (hb1_tx, hb1_rx) = tokio::sync::mpsc::unbounded_channel();
        let (eof_tx, eof_rx) = tokio::sync::oneshot::channel();
        let h1_task = spawn_mock_helper(
            rdv1.socket_path().to_path_buf(),
            Arc::clone(&clock),
            hb1_rx,
            eof_rx,
        );
        let client1 = service
            .accept_helper_rendezvous(rdv1, Duration::from_secs(3))
            .await
            .expect("accept1");
        let hb1_wait = tokio::time::Instant::now() + Duration::from_secs(2);
        while !service.backend().status_snapshot().await.firewall
            && tokio::time::Instant::now() < hb1_wait
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(service.backend().status_snapshot().await.firewall);

        // Admit Gate fully (TUN + VPN + 2x proxy health probes).
        let backend = service.backend();
        backend.step_policy_event(Event::TunUpdate {
            ok: true,
            device: "utun5".to_string(),
            reason: "TUN ok".to_string(),
            managed_epoch: None,
        });
        let pgen = backend.state.read().unwrap().policy.generation();
        backend.step_policy_event(Event::VpnReport {
            ok: true,
            retryable: false,
            exit_unavailable: false,
            transport_failure: false,
            device: Some("utun5".to_string()),
            route_key: Some("rk1".to_string()),
            managed_epoch: None,
            generation: Some(pgen),
            exit_ip: Some("198.51.100.88".to_string()),
            exit_country: Some("JP".to_string()),
            reason: "VPN ok".to_string(),
        });
        for _ in 0..2 {
            backend.step_policy_event(Event::ProxyProbeStart {
                generation: Some(pgen),
                route_key: Some("rk1".to_string()),
                retry: false,
            });
            backend.step_policy_event(Event::ProxyProbeResult {
                ok: true,
                generation: Some(pgen),
                route_key: Some("rk1".to_string()),
                error_kind: None,
                timed_out: false,
                http_status: Some(200),
                elapsed_ms: Some(30),
                is_retry: false,
                cycle_timed_out: false,
                detail: None,
            });
        }
        assert_eq!(service.gate().phase(), FencePhase::Permitted);

        // Renew leases repeatedly over the live helper socket past > 3.5s (> initial 2.0s TUN
        // lease and > 2.5s AUDIT_LEASE) and verify Gate's deadline watchdog NEVER self-revokes!
        let gen_before_renewals = service.gate().generation();
        for step in 0..5u64 {
            clock.advance_ms(700);
            hb1_tx
                .send(HelperHeartbeat {
                    seq: 10 + step,
                    checked_monotonic_ns: clock.now_ns(),
                    ok: true,
                    reason: None,
                    pf_ok: true,
                    process_count: 1,
                    recheck_ps: false,
                    santa: None,
                    updates: None,
                    mihomo: None,
                })
                .unwrap();
            backend.step_policy_event(Event::TunUpdate {
                ok: true,
                device: "utun5".to_string(),
                reason: "TUN ok".to_string(),
                managed_epoch: None,
            });
            tokio::time::sleep(Duration::from_millis(25)).await;
            assert_eq!(
                service.gate().phase(),
                FencePhase::Permitted,
                "watchdog spuriously revoked renewed lease at step {step}"
            );
            assert_eq!(service.gate().generation(), gen_before_renewals);
        }

        // Now drop mock helper socket unexpectedly -> Gate MUST fail closed immediately!
        let _ = eof_tx.send(());
        h1_task.await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while service.gate().phase() != FencePhase::Blocked && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(service.gate().phase(), FencePhase::Blocked);
        assert!(!client1.is_connected());

        // --- Part 2: Silent/hung helper (no heartbeats for 2.5s AUDIT_LEASE_NS) fails closed ---
        // Advance monotonic clock past Part 1's last audit timestamp so PolicyEngine accepts
        // the new helper session's strictly monotonic heartbeat.
        clock.advance_ms(100);
        let rdv2 = service.create_helper_rendezvous().expect("rdv2");
        let (_hb2_tx, hb2_rx) = tokio::sync::mpsc::unbounded_channel();
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel();
        let h2_task = spawn_mock_helper(
            rdv2.socket_path().to_path_buf(),
            Arc::clone(&clock),
            hb2_rx,
            hold_rx,
        );
        let client2 = service
            .accept_helper_rendezvous(rdv2, Duration::from_secs(3))
            .await
            .expect("accept2");
        let hb2_wait = tokio::time::Instant::now() + Duration::from_secs(2);
        while !service.backend().status_snapshot().await.firewall
            && tokio::time::Instant::now() < hb2_wait
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(service.backend().status_snapshot().await.firewall);
        assert!(client2.is_connected());

        // Re-admit Gate on session 2.
        backend.step_policy_event(Event::TunUpdate {
            ok: true,
            device: "utun5".to_string(),
            reason: "TUN ok".to_string(),
            managed_epoch: None,
        });
        let pgen2 = backend.state.read().unwrap().policy.generation();
        backend.step_policy_event(Event::VpnReport {
            ok: true,
            retryable: false,
            exit_unavailable: false,
            transport_failure: false,
            device: Some("utun5".to_string()),
            route_key: Some("rk2".to_string()),
            managed_epoch: None,
            generation: Some(pgen2),
            exit_ip: Some("198.51.100.89".to_string()),
            exit_country: Some("JP".to_string()),
            reason: "VPN ok".to_string(),
        });
        for _ in 0..2 {
            backend.step_policy_event(Event::ProxyProbeStart {
                generation: Some(pgen2),
                route_key: Some("rk2".to_string()),
                retry: false,
            });
            backend.step_policy_event(Event::ProxyProbeResult {
                ok: true,
                generation: Some(pgen2),
                route_key: Some("rk2".to_string()),
                error_kind: None,
                timed_out: false,
                http_status: Some(200),
                elapsed_ms: Some(25),
                is_retry: false,
                cycle_timed_out: false,
                detail: None,
            });
        }
        assert_eq!(service.gate().phase(), FencePhase::Permitted);

        // Advance virtual monotonic clock by 2.5s (`AUDIT_LEASE_NS`) with ZERO heartbeats
        // arriving over the socket: reader silence timeout must disconnect helper & block Gate!
        clock.advance_ns(AUDIT_LEASE_NS);
        let silence_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while (client2.is_connected() || service.gate().phase() != FencePhase::Blocked)
            && tokio::time::Instant::now() < silence_deadline
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            !client2.is_connected(),
            "silent helper must be disconnected after 2.5s AUDIT_LEASE"
        );
        assert_eq!(
            service.gate().phase(),
            FencePhase::Blocked,
            "Gate must transition to Blocked within <= 2.5s of heartbeat silence"
        );

        let _ = hold_tx.send(());
        let _ = h2_task.await;
        service.shutdown().await.expect("shutdown");
    }

    #[test]
    fn checks_child_command_builders_emit_exact_authenticated_wire_contracts() {
        // 1. Health probe: external uses legacy plain lines; managed uses JSON with proxy_auth.
        assert_eq!(build_health_probe_command(false, None).unwrap(), b"probe\n");
        assert_eq!(build_health_probe_command(true, None).unwrap(), b"retry\n");

        let creds = ProxyCredentials::from_parts("layer2user", b"layer2pass".to_vec()).unwrap();
        let health_json: Value =
            serde_json::from_slice(&build_health_probe_command(true, Some(&creds)).unwrap())
                .unwrap();
        assert_eq!(health_json["op"], "retry");
        assert_eq!(health_json["proxy_auth"]["user"], "layer2user");
        assert_eq!(health_json["proxy_auth"]["pass"], "layer2pass");
        assert_eq!(health_json["proxy_auth"].as_object().unwrap().len(), 2);

        // 2. VPN probe: external omits proxy_auth; managed includes exact proxy_auth.{user,pass}.
        let cooldowns = BTreeMap::from([("ipapi".to_string(), 12u64)]);
        let ext_vpn: Value = serde_json::from_slice(
            &build_vpn_probe_request(55065, false, &cooldowns, None).unwrap(),
        )
        .unwrap();
        assert!(ext_vpn.get("proxy_auth").is_none());
        assert_eq!(ext_vpn["proxy_env"]["HTTPS_PROXY"], "http://127.0.0.1:55065");
        assert_eq!(ext_vpn["proxy_env"]["NO_PROXY"], "");

        let mgr_vpn: Value = serde_json::from_slice(
            &build_vpn_probe_request(55065, true, &cooldowns, Some(&creds)).unwrap(),
        )
        .unwrap();
        assert_eq!(mgr_vpn["retry_exit"], true);
        assert_eq!(mgr_vpn["proxy_auth"]["user"], "layer2user");
        assert_eq!(mgr_vpn["proxy_auth"]["pass"], "layer2pass");
        assert_eq!(mgr_vpn["proxy_auth"].as_object().unwrap().len(), 2);

        // 3. Resolver sample: routes via Listener 1B internal_port + `resolver` Basic Auth + managed flag.
        let tok = crate::ipc::SessionSecret::new(b"resolver-secret-token".to_vec()).unwrap();
        let res_bytes = build_resolver_sample_stdin(55123, &tok, true).unwrap();
        assert!(res_bytes.ends_with(b"\n"));
        let res_json: Value = serde_json::from_slice(&res_bytes).unwrap();
        assert_eq!(res_json["internal_port"], 55123);
        assert_eq!(res_json["proxy_auth"]["user"], "resolver");
        assert_eq!(res_json["proxy_auth"]["pass"], "resolver-secret-token");
        assert_eq!(res_json["managed"], true);
    }

    #[tokio::test]
    async fn wave2_console_v2_rpcs_slots_chains_egress_hygiene_shield_and_packs_end_to_end() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = ServiceConfig::for_tests(tmp.path()).expect("config");
        let support_dir = cfg.support_dir.clone();
        let service = GatewayService::start(cfg).await.expect("start service");
        let mut client = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

        // 1. Chain import (credentials on input ONLY; ZERO secrets in reply or chain.list!)
        let secret_pass = "SUPER_SECRET_RESIDENTIAL_PW_98765";
        let uri = format!("socks5h://resuser:{secret_pass}@198.51.100.10:1080#us-res-1");
        let imp = client
            .request(json!({
                "action": "chain.import",
                "content": uri,
                "merge": false,
            }))
            .await;
        assert_eq!(imp["ok"], true, "chain.import failed: {imp}");
        assert_eq!(imp["data"]["node_count"], 1);
        assert_eq!(imp["data"]["active_node"], "us-res-1");
        let imp_str = imp.to_string();
        assert!(
            !imp_str.contains(secret_pass),
            "chain.import must NEVER echo credentials"
        );

        let listed_chains = client.request(json!({"action": "chain.list"})).await;
        assert_eq!(listed_chains["ok"], true);
        assert_eq!(listed_chains["data"]["configured"], true);
        assert!(!listed_chains.to_string().contains(secret_pass));

        // 2. IP hygiene: probe_geo_drift without cfc-checks returns honest unavailable (never fakes clean!)
        let unavail = client
            .request(json!({
                "action": "ip_hygiene.probe_geo_drift",
                "expected_country": "US",
            }))
            .await;
        assert_eq!(unavail["ok"], true);
        assert_eq!(unavail["data"]["ok"], false);
        assert_eq!(unavail["data"]["available"], false);
        assert_eq!(unavail["data"]["status"], "unavailable");

        // Record a HK geo-drift observation for 198.51.100.10 -> state becomes geo_drifted.
        let drifted = client
            .request(json!({
                "action": "ip_hygiene.probe_geo_drift",
                "expected_country": "US",
                "observation": {
                    "ip": "198.51.100.10",
                    "country": "US",
                    "google_observed_country": "HK",
                    "google_domain_redirect": "www.google.com.hk",
                    "observed_at_unix_ms": 1700000000000u64,
                    "source": "test"
                }
            }))
            .await;
        assert_eq!(drifted["ok"], true, "drifted obs: {drifted}");
        assert_eq!(drifted["data"]["drift_detected"], true);
        assert_eq!(drifted["data"]["record"]["state"], "geo_drifted");

        // 3. Fail-closed HighRiskClean slot rejection for geo_drifted IP!
        let bad_slot = client
            .request(json!({
                "action": "slots.create",
                "config": {
                    "slot_id": "us-store-1",
                    "name": "US Store 1",
                    "tier": "high_risk_clean",
                    "listen_port": 0,
                    "node_or_chain_id": "us-res-1",
                    "policy_pack_id": "cross_border_ecommerce",
                    "egress_pin": {
                        "exact_ips": ["198.51.100.10"],
                        "allowed_countries": ["US"],
                        "fail_closed": true
                    }
                }
            }))
            .await;
        assert_eq!(
            bad_slot["ok"], false,
            "HighRiskClean slot MUST fail closed on geo_drifted IP: {bad_slot}"
        );

        // Quarantine + cooldown refusal on early release + correction dossier + submission tracking.
        let q = client
            .request(json!({
                "action": "ip_hygiene.quarantine",
                "ip": "198.51.100.10",
                "reason": "Google redirected to .com.hk",
                "cooldown_days": 14,
            }))
            .await;
        assert_eq!(q["ok"], true);
        assert_eq!(q["data"]["record"]["state"], "quarantined");

        let early_rel = client
            .request(json!({
                "action": "ip_hygiene.release_quarantine",
                "ip": "198.51.100.10",
            }))
            .await;
        assert_eq!(
            early_rel["ok"], false,
            "early release before 14d cooldown must fail closed"
        );

        let dossier = client
            .request(json!({
                "action": "ip_hygiene.correction_dossier",
                "ip": "198.51.100.10",
                "expected_country": "US",
                "expected_city": "Los Angeles",
            }))
            .await;
        assert_eq!(dossier["ok"], true, "dossier: {dossier}");
        assert!(dossier["data"]["dossier"]["official_links"]
            .as_array()
            .unwrap()
            .len()
            >= 4);

        let sub = client
            .request(json!({
                "action": "ip_hygiene.record_submission",
                "ip": "198.51.100.10",
                "provider": "Google IP Problem Report",
                "reference_note": "Ticket #A-42",
            }))
            .await;
        assert_eq!(sub["ok"], true);
        assert_eq!(
            sub["data"]["record"]["correction_submissions"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // 4. Verify clean Healthy IP (198.51.100.20) succeeds for HighRiskClean create/update/start/revoke/stop/delete!
        let clean_obs = client
            .request(json!({
                "action": "ip_hygiene.probe_geo_drift",
                "expected_country": "US",
                "observation": {
                    "ip": "198.51.100.20",
                    "country": "US",
                    "google_observed_country": "US",
                    "google_domain_redirect": "www.google.com",
                    "is_datacenter": false,
                    "observed_at_unix_ms": 1700000001000u64,
                    "source": "test"
                }
            }))
            .await;
        assert_eq!(clean_obs["ok"], true);
        assert_eq!(clean_obs["data"]["record"]["state"], "healthy");

        let clean_uri = "socks5h://cleanuser:CLEAN_PW_SECRET_123@198.51.100.20:1080#us-clean-1";
        let imp2 = client
            .request(json!({
                "action": "chain.import",
                "content": clean_uri,
                "merge": true,
            }))
            .await;
        assert_eq!(imp2["ok"], true);
        assert_eq!(imp2["data"]["node_count"], 2);
        assert!(!imp2.to_string().contains("CLEAN_PW_SECRET_123"));

        let created = client
            .request(json!({
                "action": "slots.create",
                "config": {
                    "slot_id": "us-clean-slot",
                    "name": "US Clean Store",
                    "tier": "high_risk_clean",
                    "listen_port": 0,
                    "node_or_chain_id": "us-clean-1",
                    "policy_pack_id": "cross_border_ecommerce",
                    "egress_pin": {
                        "exact_ips": ["198.51.100.20"],
                        "allowed_countries": ["US"],
                        "require_google_geo_match": true,
                        "fail_closed": true
                    }
                }
            }))
            .await;
        assert_eq!(created["ok"], true, "clean slot create: {created}");
        assert_eq!(created["data"]["slot"]["slot_id"], "us-clean-slot");
        assert_eq!(created["data"]["slot"]["password_configured"], true);

        let updated = client
            .request(json!({
                "action": "slots.update",
                "config": {
                    "slot_id": "us-clean-slot",
                    "name": "US Clean Store Renamed",
                    "tier": "high_risk_clean",
                    "listen_port": 0,
                    "node_or_chain_id": "us-clean-1",
                    "policy_pack_id": "cross_border_ecommerce",
                    "egress_pin": {
                        "exact_ips": ["198.51.100.20"],
                        "allowed_countries": ["US"],
                        "require_google_geo_match": true,
                        "fail_closed": true
                    }
                }
            }))
            .await;
        assert_eq!(updated["ok"], true);
        assert_eq!(updated["data"]["slot"]["name"], "US Clean Store Renamed");

        let started = client
            .request(json!({
                "action": "slots.start",
                "slot_id": "us-clean-slot",
            }))
            .await;
        assert_eq!(started["ok"], true, "slots.start: {started}");
        assert_eq!(started["data"]["slot"]["status"], "running");

        let bp = client
            .request(json!({
                "action": "slots.browser_policy",
                "slot_id": "us-clean-slot",
            }))
            .await;
        assert_eq!(bp["ok"], true);
        assert_eq!(bp["data"]["bundle"]["password_configured"], true);
        assert!(!bp["data"]["bundle"]["http_proxy_uri"]
            .as_str()
            .unwrap()
            .contains('@'));

        let revoked = client
            .request(json!({
                "action": "slots.revoke",
                "slot_id": "us-clean-slot",
                "reason": "test revoke",
            }))
            .await;
        assert_eq!(revoked["ok"], true);
        assert_eq!(revoked["data"]["slot"]["status"], "revoked");

        let stopped = client
            .request(json!({
                "action": "slots.stop",
                "slot_id": "us-clean-slot",
            }))
            .await;
        assert_eq!(stopped["ok"], true);
        assert_eq!(stopped["data"]["slot"]["status"], "stopped");

        // 5. Egress pin get/set/evaluate
        let pin_set = client
            .request(json!({
                "action": "egress.pin_set",
                "policy": {
                    "exact_ips": ["198.51.100.20"],
                    "allowed_countries": ["US"],
                    "require_google_geo_match": true,
                    "fail_closed": true
                }
            }))
            .await;
        assert_eq!(pin_set["ok"], true);

        let pin_get = client.request(json!({"action": "egress.pin_get"})).await;
        assert_eq!(pin_get["ok"], true);
        assert_eq!(pin_get["data"]["configured"], true);

        let eval_ok = client
            .request(json!({
                "action": "egress.evaluate",
                "observation": {
                    "ip": "198.51.100.20",
                    "country": "US",
                    "google_observed_country": "US",
                    "observed_at_unix_ms": 1700000002000u64,
                    "source": "test"
                }
            }))
            .await;
        assert_eq!(eval_ok["ok"], true);
        assert_eq!(eval_ok["data"]["allowed"], true);

        let eval_hk = client
            .request(json!({
                "action": "egress.evaluate",
                "observation": {
                    "ip": "198.51.100.20",
                    "country": "US",
                    "google_observed_country": "HK",
                    "observed_at_unix_ms": 1700000002000u64,
                    "source": "test"
                }
            }))
            .await;
        assert_eq!(eval_hk["ok"], true);
        assert_eq!(eval_hk["data"]["allowed"], false);

        // 6. Anti-Location Shield + TrafficSnapshot::location_telemetry_blocked_total + Policy Packs
        let _ = service
            .traffic_monitor()
            .evaluate_request(None, "locationreporting-pa.googleapis.com", 443);
        let snap = client.request(json!({"action": "traffic.snapshot"})).await;
        assert_eq!(snap["ok"], true);
        assert_eq!(snap["data"]["location_telemetry_blocked_total"], 1);

        let shield = client.request(json!({"action": "shield.status"})).await;
        assert_eq!(shield["ok"], true);
        assert_eq!(shield["data"]["status"]["blocked_total"], 1);
        assert_eq!(
            shield["data"]["status"]["blocked_by_category"]["google_gls"],
            1
        );
        assert_eq!(shield["data"]["status"]["zero_mitm_verified"], true);
        assert!(shield["data"]["status"]["mobile_gms_shared_domain_disclosure"]
            .as_str()
            .unwrap()
            .contains("www.googleapis.com"));

        let set_lvl = client
            .request(json!({
                "action": "shield.set_level",
                "level": "paranoid",
            }))
            .await;
        assert_eq!(set_lvl["ok"], true);
        assert_eq!(set_lvl["data"]["level"], "paranoid");

        let packs = client.request(json!({"action": "policy_packs.list"})).await;
        assert_eq!(packs["ok"], true);
        assert_eq!(packs["data"]["packs"].as_array().unwrap().len(), 5);

        let applied = client
            .request(json!({
                "action": "policy_packs.apply",
                "pack_id": "cross_border_ecommerce",
            }))
            .await;
        assert_eq!(applied["ok"], true);
        assert_eq!(applied["data"]["pack_id"], "cross_border_ecommerce");
        assert_eq!(applied["data"]["policy"]["anti_location_level"], "paranoid");

        // 7. Verify 0o600 permissions on all managed persistence files.
        for file in [
            "managed/slots.json",
            "managed/ip-hygiene.json",
            "managed/cm-profile.json",
            "managed/egress-pin.json",
        ] {
            let p = support_dir.join(file);
            assert!(p.is_file(), "{file} must exist on disk");
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{file} must have mode 0o600, got {mode:o}");
        }

        // 8. Delete slot & node cleanly.
        let del_slot = client
            .request(json!({
                "action": "slots.delete",
                "slot_id": "us-clean-slot",
            }))
            .await;
        assert_eq!(del_slot["ok"], true);
        assert_eq!(del_slot["data"]["deleted"], true);

        let del_node = client
            .request(json!({
                "action": "chain.delete",
                "name": "us-res-1",
            }))
            .await;
        assert_eq!(del_node["ok"], true);
        assert_eq!(del_node["data"]["remaining_nodes"], 1);

        let listed_hygiene = client.request(json!({"action": "ip_hygiene.list"})).await;
        assert_eq!(listed_hygiene["ok"], true);
        assert_eq!(listed_hygiene["data"]["records"].as_array().unwrap().len(), 2);

        let listed_slots = client.request(json!({"action": "slots.list"})).await;
        assert_eq!(listed_slots["ok"], true);
        assert_eq!(listed_slots["data"]["slots"].as_array().unwrap().len(), 0);

        // 9. Security audit P1 #4 & #5 regressions:
        // 9a. Unknown policy_pack_id MUST fail closed on slots.create (never fall back to Observe).
        let bad_pack_slot = client
            .request(json!({
                "action": "slots.create",
                "config": {
                    "slot_id": "bad-pack-slot",
                    "name": "Bad Pack Slot",
                    "tier": "standard",
                    "listen_port": 0,
                    "policy_pack_id": "cross_border_ecom_typo"
                }
            }))
            .await;
        assert_eq!(
            bad_pack_slot["ok"], false,
            "unknown policy_pack_id must fail closed"
        );

        // 9b. Custom AllowList pack applied to a stopped slot MUST NOT be wiped on slots.start!
        let custom_slot = client
            .request(json!({
                "action": "slots.create",
                "config": {
                    "slot_id": "custom-allow-slot",
                    "name": "Custom AllowList Slot",
                    "tier": "standard",
                    "listen_port": 0,
                    "node_or_chain_id": "us-clean-1",
                    "policy_pack_id": "custom"
                }
            }))
            .await;
        assert_eq!(custom_slot["ok"], true, "custom slot create: {custom_slot}");

        let apply_custom = client
            .request(json!({
                "action": "policy_packs.apply",
                "pack_id": "custom",
                "slot_id": "custom-allow-slot",
                "custom_pack": {
                    "id": "custom",
                    "display_name": "My Strict AllowList",
                    "description": "Only allow api.example.com",
                    "category": "custom",
                    "builtin": false,
                    "defaults": {
                        "traffic_mode": "allow_list",
                        "require_sni_match": true,
                        "strict_protected_inbound": false,
                        "anti_location_level": "paranoid",
                        "recommended_slot_tier": "standard",
                        "ip_pin": {
                            "require_exact_ip": false,
                            "forbid_datacenter": true,
                            "require_dns_country_match": true,
                            "require_google_geo_match": true,
                            "fail_closed": true,
                            "recommended_cooldown_days": 14
                        }
                    },
                    "rules": [
                        {
                            "id": "allow-example",
                            "pattern": "api.example.com",
                            "action": "allow",
                            "builtin": false,
                            "note": "allowed"
                        }
                    ]
                }
            }))
            .await;
        assert_eq!(apply_custom["ok"], true, "apply custom: {apply_custom}");

        let start_custom = client
            .request(json!({
                "action": "slots.start",
                "slot_id": "custom-allow-slot"
            }))
            .await;
        assert_eq!(start_custom["ok"], true, "start custom: {start_custom}");
        let custom_mon = service
            .slot_manager()
            .slot_traffic_monitor("custom-allow-slot")
            .expect("custom slot monitor");
        assert_eq!(
            custom_mon.policy().mode,
            crate::intercept::TrafficPolicyMode::AllowList,
            "slots.start must preserve custom AllowList policy (never wipe to Observe)"
        );
        assert_eq!(custom_mon.policy().rules.len(), 1);
        let _ = client
            .request(json!({
                "action": "slots.delete",
                "slot_id": "custom-allow-slot"
            }))
            .await;

        // 9c. Invalid proxy_port (0, <1024, 7893, 17893) MUST fail closed!
        for bad_port in [0u16, 80, 7893, 17893] {
            assert!(
                validate_probe_gateway_port(bad_port).is_err(),
                "port {bad_port} must be rejected"
            );
        }

        // 9d. `hygiene_observation_from_geo_drift_report` parses Object-shaped `sources`.
        let obj_report = json!({
            "ok": false,
            "status": "drifted",
            "egress_ip": "198.51.100.33",
            "consensus_country": "US",
            "google_observed_country": "HK",
            "google_domain_redirect": "www.google.com.hk",
            "sources": {
                "Cloudflare": {"state": "safe", "country": "US", "ip": "198.51.100.33"},
                "IPinfo": {"state": "safe", "country": "US", "ip": "198.51.100.33"},
                "Mullvad": {"state": "safe", "country": "US", "ip": "198.51.100.33"},
                "Google": {"state": "observed", "country": "HK"}
            }
        });
        let parsed_obs = hygiene_observation_from_geo_drift_report(&obj_report, 1700000009000);
        assert_eq!(parsed_obs.cloudflare_country.as_deref(), Some("US"));
        assert_eq!(parsed_obs.ipinfo_country.as_deref(), Some("US"));
        assert_eq!(parsed_obs.mullvad_country.as_deref(), Some("US"));
        assert_eq!(parsed_obs.google_observed_country.as_deref(), Some("HK"));

        service.shutdown().await.expect("shutdown");

        // 9e. Portable cm-core-serve disables proxy-panel.sock cleanly.
        let portable_tmp = TempDir::new().expect("portable tempdir");
        let portable_cfg =
            ServiceConfig::for_portable_cm_core(portable_tmp.path().join("cm-core"))
                .expect("portable cfg");
        assert!(!portable_cfg.enable_panel_server);
        let portable_svc = GatewayService::start_portable(portable_cfg)
            .await
            .expect("start portable");
        assert!(!portable_svc.panel_enabled());
        assert!(!portable_svc.panel_socket_path().exists());
        assert!(portable_svc.console_socket_path().exists());
        portable_svc.shutdown().await.expect("portable shutdown");
    }

    #[tokio::test]
    async fn chain_import_mihomo_yaml_console_rpc_zero_secret_and_fail_closed() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = ServiceConfig::for_portable_cm_core(tmp.path().join("mihomo-test"))
            .expect("portable cfg");
        let service = GatewayService::start_portable(cfg)
            .await
            .expect("start portable");
        let mut client = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

        let secret_uuid = "11111111-2222-3333-4444-555555555555";
        let secret_pass = "SuperSecretSocksPass99!";
        let yaml = format!(
            r#"proxies:
  - name: "Relay-VLESS"
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: {secret_uuid}
    tls: true
    servername: relay.example.com
    network: ws
    ws-opts:
      path: /ws
  - name: "Res-Exit"
    type: socks5
    server: 203.0.113.20
    port: 1080
    username: resuser
    password: {secret_pass}
    dialer-proxy: "Relay-VLESS"
  - name: "Bad-SkipVerify"
    type: vless
    server: 198.51.100.99
    port: 443
    uuid: 99999999-8888-7777-6666-555555555555
    tls: true
    skip-cert-verify: true
"#
        );

        let reply = client
            .request(json!({
                "action": "chain.import_mihomo_yaml",
                "content": yaml,
                "merge": false
            }))
            .await;
        assert_eq!(reply["ok"], true, "unexpected reply: {reply}");
        let raw = serde_json::to_string(&reply).expect("serialize reply");
        assert!(!raw.contains(secret_uuid), "UUID leaked in RPC response");
        assert!(!raw.contains(secret_pass), "password leaked in RPC response");
        assert!(
            !raw.contains("99999999-8888-7777-6666-555555555555"),
            "skipped node UUID leaked in RPC response"
        );
        let data = &reply["data"];
        assert_eq!(data["chain_count"], 1, "expected 1 dialer-proxy chain: {reply}");
        assert_eq!(data["skipped_count"], 1, "expected 1 skipped node: {reply}");
        assert_eq!(data["skipped"][0]["name"], "Bad-SkipVerify");
        assert!(data["node_count"].as_u64().unwrap_or(0) >= 2);

        service.shutdown().await.expect("shutdown");
    }
}

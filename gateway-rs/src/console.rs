//! Authenticated `console-v2.sock` NDJSON v2 control server, restricted
//! `proxy-panel.sock` server (5 browser-panel primitives + `claude-guard`
//! launcher channel), and shared `guard.lock` mutual-exclusion guard for
//! Claude Monitor 0.7 (`cfc-gateway`).
//!
//! Implements the architectural contracts in `docs/M-1-ARCHITECTURE-DECISIONS.md`
//! (§2.3, §10.1, §10.2, §10.3) and preserves protocol parity with 0.6.2
//! `Sources/resident.py`, `Sources/proxy_panel.py`, and `Sources/guard.py::handle_panel`:
//!
//! 1. **Exclusive Gateway Lock ([`GatewayLock`])**:
//!    - Acquires `guard.lock` (`O_CREAT | O_NOFOLLOW | O_RDWR`, `0o600`,
//!      `flock(LOCK_EX | LOCK_NB)`) inside the validated `0o700` support directory.
//!    - Shared directly with 0.6.2 (`console-v1.sock`) to prevent dual gateways.
//! 2. **`console-v2.sock` Server ([`ConsoleServer`])**:
//!    - Socket bound at `0o600` inside `0o700` support dir; never unlinks symlinks
//!      or foreign filesystem entries.
//!    - Darwin kernel peer authentication (`getpeereid` enforcing `uid == self`,
//!      `gid == self`, `gid != 60000 + uid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`,
//!      and `proc_pidpath` pinning sibling `ClashForClaude` in production, with
//!      configurable [`ConsolePeerPolicy`] for unit tests).
//!    - Hard backpressure bounds: max 4 concurrent clients, 256 KiB per-client
//!      write buffer drop-on-slow, 64-entry bounded command queue, optional 20s
//!      startup idle timeout.
//!    - Strict NDJSON v2 (`"v": 2`, `#[serde(deny_unknown_fields)]`, duplicate-key
//!      rejection), two-tier line caps (`<= 8 KiB` for all normal commands,
//!      `<= 768 KiB` ONLY for `proxy.import_preview` with `<= 512 KiB` decoded body).
//!    - `hello` handshake issuing a 32-hex CSPRNG `session_id`, strictly monotonic
//!      `id: u64` request correlation (`event: "reply"`), optimistic concurrency
//!      (`expected_generation`, `expected_digest`, `preview_token`, `snapshot_id`),
//!      all 16 standard error codes ([`ConsoleErrorCode`]), all `proxy.*` RPCs,
//!      and all standard console actions.
//!    - Lightweight 500ms `status` + `status.proxy` serializer with exact
//!      `"当前节点可用，暂无可确认的备用节点"` backup summary helper and ZERO
//!      secrets ever serialized.
//! 3. **Restricted `proxy-panel.sock` Server ([`ProxyPanelServer`])**:
//!    - Strictly enforces `uid == self && gid == 60000 + uid` (configurable via
//!      [`PanelPeerPolicy`] for unit tests) + sibling `cfc-cli` executable path
//!      check for the 5 allowed panel primitives (`status`, `block`, `resume`,
//!      `list`, `select`), rejecting `import`, `set_mode`, `rollback`,
//!      `trust_failover`, `revoke_failover_trust`, and raw controller commands.
//!    - Preserves the `claude-guard` launcher/session channel (`code-status`,
//!      `code-listen`, `code-start <pid>`) matching `Sources/guard.py::handle_panel`.
//! 4. **Pluggable Backend Trait ([`ConsoleBackend`])**:
//!    - Clean object-safe async trait so `service.rs` and unit tests plug in
//!      without coupling transport/auth/framing to gateway internals.

use crate::clock::{Clock, SystemMonotonicClock};
use crate::digest::{parse_strict_json_bytes, TEST_URLS};
use crate::ipc::{
    ct_eq_slices, is_valid_sha256_hex, protected_gid_for_uid, verify_console_peer, PeerCredentials,
};
use crate::mihomo::{
    BootstrapPolicy, DelayProbeResult, MihomoError, ProxyMode, SnapshotMetadata, SnapshotStatus,
};
use crate::types::MonotonicNs;
use crate::yaml_import::{
    BootstrapDnsChoice, ImportError, ImportSourceKind, RedactedPreviewSummary,
    MAX_IMPORT_INPUT_BYTES,
};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::ffi::{CStr, OsString};
use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::future::Future;
use std::hint::black_box;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{compiler_fence, AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

// ---------------------------------------------------------------------------
// Canonical Constants
// ---------------------------------------------------------------------------

/// Exclusive gateway lock filename shared with 0.6.2 (`guard.py` / `resident.py`).
pub const GUARD_LOCK_FILE: &str = "guard.lock";

/// Control socket filename for Claude Monitor 0.7 (`console-v2.sock`).
pub const CONSOLE_V2_SOCKET_NAME: &str = "console-v2.sock";

/// Restricted browser proxy-panel & `claude-guard` socket filename (`proxy-panel.sock`).
pub const PROXY_PANEL_SOCKET_NAME: &str = "proxy-panel.sock";

/// NDJSON protocol version for `console-v2.sock`.
pub const CONSOLE_PROTOCOL_VERSION: u32 = 2;

/// Gateway version reported during `hello` -> `attached` handshake.
pub const GATEWAY_VERSION: &str = "0.7.0";

/// Maximum concurrent connected console clients on `console-v2.sock` (§10.2).
pub const MAX_CONSOLE_CLIENTS: usize = 4;

/// Maximum queued outbound bytes per console client before drop-on-slow (256 KiB, §10.2).
pub const CONSOLE_WRITE_BUFFER_LIMIT: usize = 256 * 1024;

/// Maximum queued inbound console commands (bounded channel capacity 64, §10.2).
pub const CONSOLE_COMMAND_QUEUE_CAPACITY: usize = 64;

/// Strict maximum NDJSON line length for all normal console requests (8 KiB, §0 & §10.2).
pub const MAX_NORMAL_LINE_BYTES: usize = 8 * 1024;

/// Strict maximum NDJSON line length allowed ONLY for `proxy.import_preview` (768 KiB, §0 & §10.2).
pub const MAX_IMPORT_PREVIEW_LINE_BYTES: usize = 768 * 1024;

/// Strict maximum serialized server broadcast line length (256 KiB, §10.2).
pub const MAX_BROADCAST_LINE_BYTES: usize = 256 * 1024;

/// Default startup timeout if no console attaches to `console-v2.sock` (20s, §10.2).
pub const CONSOLE_STARTUP_IDLE_TIMEOUT: Duration = Duration::from_secs(20);

/// Default lightweight `status` + `status.proxy` broadcast cadence (500ms, §10.3).
pub const STATUS_BROADCAST_INTERVAL: Duration = Duration::from_millis(500);

/// Strict maximum NDJSON/plain request line length on `proxy-panel.sock` (8 KiB).
pub const MAX_PANEL_LINE_BYTES: usize = 8 * 1024;

/// Strict maximum response payload length on `proxy-panel.sock` (1 MiB, matching `proxy_panel.py`).
pub const MAX_PANEL_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum concurrent connections accepted on `proxy-panel.sock`.
pub const MAX_PANEL_CLIENTS: usize = 32;

/// Bounded pre-auth concurrency cap on `console-v2.sock` before peer auth + `hello`.
const MAX_CONSOLE_PREAUTH_CONNS: usize = 16;

/// Maximum time allowed for a newly accepted `console-v2.sock` peer to complete `hello`.
const CONSOLE_HELLO_TIMEOUT: Duration = Duration::from_secs(2);

/// Dedicated long-lived concurrency cap for `code-listen` launchers on `proxy-panel.sock`
/// (isolated from the short-lived panel RPC semaphore).
const MAX_PANEL_CODE_LAUNCHERS: usize = 4;

/// Dedicated long-lived concurrency cap for active `code-start` sessions on `proxy-panel.sock`
/// (isolated from the short-lived panel RPC semaphore).
const MAX_PANEL_CODE_SESSIONS: usize = 128;

/// Maximum reflected token length in sanitized console/panel error messages.
const MAX_ERROR_REFLECTION_CHARS: usize = 48;

/// Read timeout for initial command line on `proxy-panel.sock` (2s, matching `guard.py::handle_panel`).
pub const PANEL_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Raw CSPRNG entropy bytes for `session_id` (128-bit -> 32 lowercase hex characters).
const SESSION_ID_ENTROPY_BYTES: usize = 16;

/// Expected lowercase hex length of `session_id` (`32`).
pub const SESSION_ID_HEX_LEN: usize = SESSION_ID_ENTROPY_BYTES * 2;

/// Exact user-facing backup summary when the primary node is available with no confirmed backup (§10.1).
pub const BACKUP_SUMMARY_NO_CONFIRMED_BACKUP: &str = "当前节点可用，暂无可确认的备用节点";

/// Sibling macOS executable pinned for `console-v2.sock` in production.
pub const SIBLING_CONSOLE_BINARY: &str = "ClashForClaude";

/// Sibling macOS executable pinned for `proxy-panel.sock` panel primitives in production.
pub const SIBLING_CLI_BINARY: &str = "cfc-cli";

/// Sibling macOS executable also permitted for protected `code-listen`/`code-start` in production.
pub const SIBLING_HELPER_BINARY: &str = "cm-helper";

const REDACTED_TEXT: &str = "[REDACTED]";
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;
const MAX_NODE_OR_GROUP_NAME_BYTES: usize = 256;
const MAX_PREVIEW_TOKEN_BYTES: usize = 128;
const MAX_SNAPSHOT_ID_BYTES: usize = 128;

// ---------------------------------------------------------------------------
// Object-Safe Async Helper
// ---------------------------------------------------------------------------

/// Boxed `Send` future alias used by [`ConsoleBackend`] so the trait stays
/// object-safe with zero external macro dependencies.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---------------------------------------------------------------------------
// 1. Standard Error Codes (All 16 from §10.3) & Error Types
// ---------------------------------------------------------------------------

/// All 16 canonical `console-v2.sock` error codes (`docs/M-1-ARCHITECTURE-DECISIONS.md` §10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConsoleErrorCode {
    #[serde(rename = "E_UNAUTHORIZED")]
    Unauthorized,
    #[serde(rename = "E_FRAME_TOO_LARGE")]
    FrameTooLarge,
    #[serde(rename = "E_UNKNOWN_ACTION")]
    UnknownAction,
    #[serde(rename = "E_STALE_GENERATION")]
    StaleGeneration,
    #[serde(rename = "E_DIGEST_MISMATCH")]
    DigestMismatch,
    #[serde(rename = "E_PREVIEW_EXPIRED")]
    PreviewExpired,
    #[serde(rename = "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7")]
    SubscriptionUnsupportedIn07,
    #[serde(rename = "E_UNSUPPORTED_PROTOCOL")]
    UnsupportedProtocol,
    #[serde(rename = "E_DNS_BOOTSTRAP_REQUIRED")]
    DnsBootstrapRequired,
    #[serde(rename = "E_GROUP_UNSHARED")]
    GroupUnshared,
    #[serde(rename = "E_INVALID_NODE")]
    InvalidNode,
    #[serde(rename = "E_RATE_LIMITED")]
    RateLimited,
    #[serde(rename = "E_NO_BUILTIN_CONFIG")]
    NoBuiltinConfig,
    #[serde(rename = "E_BINARY_UNTRUSTED")]
    BinaryUntrusted,
    #[serde(rename = "E_NO_ROLLBACK_SNAPSHOT")]
    NoRollbackSnapshot,
    #[serde(rename = "E_HELPER_REJECTED")]
    HelperRejected,
}

/// Complete list of all 16 standard error codes for exhaustive verification.
pub const ALL_CONSOLE_ERROR_CODES: [ConsoleErrorCode; 16] = [
    ConsoleErrorCode::Unauthorized,
    ConsoleErrorCode::FrameTooLarge,
    ConsoleErrorCode::UnknownAction,
    ConsoleErrorCode::StaleGeneration,
    ConsoleErrorCode::DigestMismatch,
    ConsoleErrorCode::PreviewExpired,
    ConsoleErrorCode::SubscriptionUnsupportedIn07,
    ConsoleErrorCode::UnsupportedProtocol,
    ConsoleErrorCode::DnsBootstrapRequired,
    ConsoleErrorCode::GroupUnshared,
    ConsoleErrorCode::InvalidNode,
    ConsoleErrorCode::RateLimited,
    ConsoleErrorCode::NoBuiltinConfig,
    ConsoleErrorCode::BinaryUntrusted,
    ConsoleErrorCode::NoRollbackSnapshot,
    ConsoleErrorCode::HelperRejected,
];

impl ConsoleErrorCode {
    /// Canonical wire string representation (`"E_..."`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "E_UNAUTHORIZED",
            Self::FrameTooLarge => "E_FRAME_TOO_LARGE",
            Self::UnknownAction => "E_UNKNOWN_ACTION",
            Self::StaleGeneration => "E_STALE_GENERATION",
            Self::DigestMismatch => "E_DIGEST_MISMATCH",
            Self::PreviewExpired => "E_PREVIEW_EXPIRED",
            Self::SubscriptionUnsupportedIn07 => "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7",
            Self::UnsupportedProtocol => "E_UNSUPPORTED_PROTOCOL",
            Self::DnsBootstrapRequired => "E_DNS_BOOTSTRAP_REQUIRED",
            Self::GroupUnshared => "E_GROUP_UNSHARED",
            Self::InvalidNode => "E_INVALID_NODE",
            Self::RateLimited => "E_RATE_LIMITED",
            Self::NoBuiltinConfig => "E_NO_BUILTIN_CONFIG",
            Self::BinaryUntrusted => "E_BINARY_UNTRUSTED",
            Self::NoRollbackSnapshot => "E_NO_ROLLBACK_SNAPSHOT",
            Self::HelperRejected => "E_HELPER_REJECTED",
        }
    }
}

impl fmt::Display for ConsoleErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&ImportError> for ConsoleErrorCode {
    fn from(err: &ImportError) -> Self {
        match err {
            ImportError::InputTooLarge { .. } => Self::FrameTooLarge,
            ImportError::SubscriptionUnsupportedIn07 => Self::SubscriptionUnsupportedIn07,
            ImportError::UnsupportedProtocol { .. } => Self::UnsupportedProtocol,
            ImportError::DnsBootstrapRequired { .. } => Self::DnsBootstrapRequired,
            ImportError::PreviewExpired => Self::PreviewExpired,
            ImportError::DigestMismatch => Self::DigestMismatch,
            ImportError::SanitizeFailed(crate::digest::DigestError::InvalidBootstrapNameserver {
                ..
            }) => Self::DnsBootstrapRequired,
            _ => Self::InvalidNode,
        }
    }
}

impl From<&MihomoError> for ConsoleErrorCode {
    fn from(err: &MihomoError) -> Self {
        match err {
            MihomoError::InsecureDirectory(_)
            | MihomoError::InvalidSocketPath(_)
            | MihomoError::ExperimentalAckRequired => Self::Unauthorized,
            MihomoError::V1MigrationMismatch
            | MihomoError::DigestMismatch
            | MihomoError::SnapshotIdMismatch { .. } => Self::DigestMismatch,
            MihomoError::NoRollbackSnapshot => Self::NoRollbackSnapshot,
            MihomoError::ProbeBusy | MihomoError::NodeRateLimited { .. } => Self::RateLimited,
            MihomoError::InvalidNode(_) | MihomoError::DisallowedTestUrl => Self::InvalidNode,
            MihomoError::ControllerProtocol(_)
            | MihomoError::ProbeNoResponse { .. }
            | MihomoError::Timeout(_)
            | MihomoError::Io(_) => Self::HelperRejected,
            MihomoError::CorruptModeFile(_)
            | MihomoError::CorruptPinFile { .. }
            | MihomoError::InvalidDigestHex
            | MihomoError::MigrationCandidateRequired
            | MihomoError::Yaml11Ambiguity(_)
            | MihomoError::Digest(_)
            | MihomoError::HelperValidation(_)
            | MihomoError::CorruptSnapshot { .. } => Self::InvalidNode,
        }
    }
}

/// Structured RPC error returned by [`ConsoleBackend`] handlers and protocol
/// validators. NEVER interpolates secret proxy material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleRpcError {
    pub code: ConsoleErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
}

fn sanitize_token_for_error(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_ERROR_REFLECTION_CHARS + 3));
    let mut count = 0usize;
    let mut truncated = false;
    for ch in raw.chars() {
        if count >= MAX_ERROR_REFLECTION_CHARS {
            truncated = true;
            break;
        }
        if ch.is_ascii_graphic() || ch == ' ' {
            out.push(ch);
        } else {
            out.push('?');
        }
        count += 1;
    }
    if truncated {
        out.push_str("...");
    }
    out
}

impl ConsoleRpcError {
    pub fn new(code: ConsoleErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after_ms: None,
        }
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(ConsoleErrorCode::Unauthorized, message)
    }

    pub fn frame_too_large(message: impl Into<String>) -> Self {
        Self::new(ConsoleErrorCode::FrameTooLarge, message)
    }

    pub fn unknown_action(action: &str) -> Self {
        let safe = sanitize_token_for_error(action);
        Self::new(
            ConsoleErrorCode::UnknownAction,
            format!("unknown or disallowed action: {safe:?}"),
        )
    }

    pub fn stale_generation(expected: u64, actual: u64) -> Self {
        Self::new(
            ConsoleErrorCode::StaleGeneration,
            format!("stale generation: expected {expected}, current is {actual}"),
        )
    }

    pub fn digest_mismatch(message: impl Into<String>) -> Self {
        Self::new(ConsoleErrorCode::DigestMismatch, message)
    }

    pub fn preview_expired(message: impl Into<String>) -> Self {
        Self::new(ConsoleErrorCode::PreviewExpired, message)
    }

    pub fn subscription_unsupported() -> Self {
        Self::new(
            ConsoleErrorCode::SubscriptionUnsupportedIn07,
            "remote HTTP/HTTPS subscription URLs are not supported in 0.7.0",
        )
    }

    pub fn unsupported_protocol(message: impl Into<String>) -> Self {
        Self::new(ConsoleErrorCode::UnsupportedProtocol, message)
    }

    pub fn dns_bootstrap_required(message: impl Into<String>) -> Self {
        Self::new(ConsoleErrorCode::DnsBootstrapRequired, message)
    }

    pub fn group_unshared(message: impl Into<String>) -> Self {
        Self::new(ConsoleErrorCode::GroupUnshared, message)
    }

    pub fn invalid_node(message: impl Into<String>) -> Self {
        Self::new(ConsoleErrorCode::InvalidNode, message)
    }

    pub fn rate_limited(message: impl Into<String>, retry_after_ms: Option<u64>) -> Self {
        Self {
            code: ConsoleErrorCode::RateLimited,
            message: message.into(),
            retry_after_ms,
        }
    }

    pub fn no_builtin_config(message: impl Into<String>) -> Self {
        Self::new(ConsoleErrorCode::NoBuiltinConfig, message)
    }

    pub fn binary_untrusted(message: impl Into<String>) -> Self {
        Self::new(ConsoleErrorCode::BinaryUntrusted, message)
    }

    pub fn no_rollback_snapshot(message: impl Into<String>) -> Self {
        Self::new(ConsoleErrorCode::NoRollbackSnapshot, message)
    }

    pub fn helper_rejected(message: impl Into<String>) -> Self {
        Self::new(ConsoleErrorCode::HelperRejected, message)
    }
}

impl fmt::Display for ConsoleRpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ConsoleRpcError {}

impl From<ImportError> for ConsoleRpcError {
    fn from(err: ImportError) -> Self {
        Self::new(ConsoleErrorCode::from(&err), err.to_string())
    }
}

impl From<MihomoError> for ConsoleRpcError {
    fn from(err: MihomoError) -> Self {
        let code = ConsoleErrorCode::from(&err);
        let retry_after_ms = match err {
            MihomoError::NodeRateLimited { retry_after_ms } => Some(retry_after_ms),
            _ => None,
        };
        Self {
            code,
            message: err.to_string(),
            retry_after_ms,
        }
    }
}

/// Optimistic concurrency helper: verifies `expected_generation == actual_generation`.
pub fn validate_expected_generation(expected: u64, actual: u64) -> Result<(), ConsoleRpcError> {
    if expected == actual {
        Ok(())
    } else {
        Err(ConsoleRpcError::stale_generation(expected, actual))
    }
}

/// Optimistic concurrency helper: validates format and constant-time equality of
/// a 64-char lowercase SHA-256 hex Config Digest V2.
pub fn validate_expected_digest(expected: &str, actual: &str) -> Result<(), ConsoleRpcError> {
    if !is_valid_sha256_hex(expected) || !is_valid_sha256_hex(actual) {
        return Err(ConsoleRpcError::digest_mismatch(
            "expected Config Digest V2 must be a 64-character lowercase SHA-256 hex string",
        ));
    }
    if ct_eq_slices(expected.as_bytes(), actual.as_bytes()) {
        Ok(())
    } else {
        Err(ConsoleRpcError::digest_mismatch(
            "expected Config Digest V2 does not match current state",
        ))
    }
}

/// Infrastructure / transport error for lock acquisition, socket binding, peer
/// inspection, and event serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleError {
    /// Support directory failed ownership, `0o700` permission, or `O_NOFOLLOW` validation.
    InsecureSupportDir(String),
    /// Another 0.6.2 or 0.7.0 gateway already holds exclusive `flock` on `guard.lock`.
    LockHeld,
    /// `guard.lock` is a symlink, special file, or owned by another user.
    InvalidLockFile(String),
    /// Existing socket path is not a user-owned Unix socket (refuse to unlink foreign entry).
    InvalidSocketPath(String),
    /// Peer failed kernel credential (`getpeereid` / `LOCAL_PEERPID` / `LOCAL_PEERTOKEN` / `proc_pidpath`) verification.
    PeerUnauthorized(String),
    /// Broadcast or event payload exceeds [`MAX_BROADCAST_LINE_BYTES`].
    BroadcastTooLarge { len: usize, max: usize },
    /// CSPRNG failure while generating `session_id`.
    RandomFailed(String),
    /// Serialization or OS I/O error.
    Io(String),
}

impl fmt::Display for ConsoleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsecureSupportDir(d) => write!(f, "insecure support directory: {d}"),
            Self::LockHeld => f.write_str("统一网关已在运行，请使用已有窗口 (guard.lock held)"),
            Self::InvalidLockFile(d) => write!(f, "invalid guard.lock file: {d}"),
            Self::InvalidSocketPath(d) => write!(f, "invalid Unix socket path: {d}"),
            Self::PeerUnauthorized(d) => write!(f, "peer authentication rejected: {d}"),
            Self::BroadcastTooLarge { len, max } => {
                write!(f, "broadcast frame size {len} exceeds maximum {max} bytes")
            }
            Self::RandomFailed(d) => write!(f, "CSPRNG failure: {d}"),
            Self::Io(d) => write!(f, "I/O error: {d}"),
        }
    }
}

impl std::error::Error for ConsoleError {}

// ---------------------------------------------------------------------------
// 2. Exclusive Gateway Lock (`guard.lock`, shared with 0.6.2)
// ---------------------------------------------------------------------------

#[inline]
fn current_uid() -> u32 {
    // SAFETY: POSIX `getuid(2)` cannot fail and accesses no memory.
    unsafe { libc::getuid() }
}

#[inline]
fn current_gid() -> u32 {
    // SAFETY: POSIX `getgid(2)` cannot fail and accesses no memory.
    unsafe { libc::getgid() }
}

/// Validate (and create with `0o700` if absent) the gateway support directory.
///
/// Opens with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK` and checks
/// via `fstat` that it is a real directory owned by the current UID with zero
/// group/other permission bits (`mode & 0o077 == 0`).
pub fn ensure_private_support_dir(support_dir: &Path) -> Result<File, ConsoleError> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(support_dir)
    {
        Ok(file) => validate_open_dir_handle(file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(support_dir).map_err(|err| {
                ConsoleError::InsecureSupportDir(format!(
                    "failed to create support directory: {err}"
                ))
            })?;
            fs::set_permissions(support_dir, Permissions::from_mode(0o700)).map_err(|err| {
                ConsoleError::InsecureSupportDir(format!(
                    "failed to chmod 0o700 on support directory: {err}"
                ))
            })?;
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(support_dir)
                .map_err(|err| {
                    ConsoleError::InsecureSupportDir(format!(
                        "failed to reopen support directory safely: {err}"
                    ))
                })?;
            validate_open_dir_handle(file)
        }
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(ConsoleError::InsecureSupportDir(
            "support directory must not be a symlink".into(),
        )),
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => Err(ConsoleError::InsecureSupportDir(
            "support path is not a directory".into(),
        )),
        Err(e) => Err(ConsoleError::InsecureSupportDir(format!(
            "cannot open support directory safely: {e}"
        ))),
    }
}

fn validate_open_dir_handle(file: File) -> Result<File, ConsoleError> {
    let meta = file.metadata().map_err(|e| {
        ConsoleError::InsecureSupportDir(format!("fstat on support directory failed: {e}"))
    })?;
    if !meta.file_type().is_dir() {
        return Err(ConsoleError::InsecureSupportDir(
            "support path is not a directory".into(),
        ));
    }
    let uid = current_uid();
    if meta.uid() != uid {
        return Err(ConsoleError::InsecureSupportDir(format!(
            "support directory uid {} does not match current uid {uid}",
            meta.uid()
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(ConsoleError::InsecureSupportDir(format!(
            "support directory mode 0o{:03o} must be 0o700 (group/other bits must be zero)",
            meta.mode() & 0o777
        )));
    }
    Ok(file)
}

/// RAII exclusive gateway lock backed by `flock(LOCK_EX | LOCK_NB)` on
/// `<support_dir>/guard.lock` (`O_CREAT | O_NOFOLLOW | O_RDWR`, `0o600`).
///
/// Shared directly with Claude Monitor 0.6.2 (`Sources/guard.py` &
/// `Sources/resident.py`) so 0.6.2 (`console-v1.sock`) and 0.7.0
/// (`console-v2.sock`) can NEVER run concurrently.
///
/// The lock file is deliberately NOT unlinked on [`Drop`]; closing the file
/// descriptor releases the kernel `flock` without creating an inode race.
#[derive(Debug)]
pub struct GatewayLock {
    file: File,
    path: PathBuf,
}

impl GatewayLock {
    /// Acquire the exclusive `guard.lock` inside `support_dir`.
    ///
    /// Returns [`ConsoleError::LockHeld`] immediately if a 0.6.2 or 0.7.0
    /// gateway already holds the lock.
    pub fn acquire(support_dir: &Path) -> Result<Self, ConsoleError> {
        let _dir = ensure_private_support_dir(support_dir)?;
        let path = support_dir.join(GUARD_LOCK_FILE);

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    ConsoleError::InvalidLockFile("guard.lock symlink rejected by O_NOFOLLOW".into())
                } else {
                    ConsoleError::InvalidLockFile(format!("failed to open guard.lock: {e}"))
                }
            })?;

        let meta = file.metadata().map_err(|e| {
            ConsoleError::InvalidLockFile(format!("fstat on guard.lock failed: {e}"))
        })?;
        if !meta.file_type().is_file() {
            return Err(ConsoleError::InvalidLockFile(
                "guard.lock is not a regular file".into(),
            ));
        }
        let uid = current_uid();
        if meta.uid() != uid {
            return Err(ConsoleError::InvalidLockFile(format!(
                "guard.lock uid {} does not match current uid {uid}",
                meta.uid()
            )));
        }

        // SAFETY: `file.as_raw_fd()` is a valid open descriptor owned by `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            let raw = err.raw_os_error();
            if raw == Some(libc::EWOULDBLOCK) || raw == Some(libc::EAGAIN) {
                return Err(ConsoleError::LockHeld);
            }
            return Err(ConsoleError::InvalidLockFile(format!(
                "flock(LOCK_EX|LOCK_NB) failed on guard.lock: {err}"
            )));
        }

        // Tighten mode to 0o600 after acquiring the lock (cleanly upgrades any
        // legacy 0.6.2 guard.lock created under default umask inside 0o700 dir).
        if (meta.mode() & 0o077) != 0 {
            file.set_permissions(Permissions::from_mode(0o600))
                .map_err(|e| {
                    ConsoleError::InvalidLockFile(format!(
                        "failed to enforce 0o600 permissions on guard.lock: {e}"
                    ))
                })?;
        }

        Ok(Self { file, path })
    }

    /// Non-destructively probe whether another gateway currently holds `guard.lock`.
    ///
    /// Returns `Ok(true)` if locked by another process, `Ok(false)` if unlocked
    /// or absent.
    pub fn probe_held(support_dir: &Path) -> Result<bool, ConsoleError> {
        match Self::acquire(support_dir) {
            Ok(guard) => {
                drop(guard);
                Ok(false)
            }
            Err(ConsoleError::LockHeld) => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// Return the path to `guard.lock`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the underlying raw file descriptor holding the `flock`.
    pub fn raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

// ---------------------------------------------------------------------------
// 3. Darwin Peer Authentication (`getpeereid` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN` + `proc_pidpath`)
// ---------------------------------------------------------------------------

/// Verified kernel-reported peer identity for an accepted Unix domain socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub uid: u32,
    pub gid: u32,
    pub ruid: u32,
    pub rgid: u32,
    pub pid: u32,
    pub pid_version: Option<i32>,
    pub audit_token: Option<[u32; 8]>,
    pub executable_path: PathBuf,
}

impl PeerIdentity {
    /// Convert to [`PeerCredentials`] for shared `ipc.rs` verification predicates.
    pub const fn as_credentials(&self) -> PeerCredentials {
        PeerCredentials {
            uid: self.uid,
            gid: self.gid,
            pid: self.pid,
            pid_version: self.pid_version,
        }
    }
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct DarwinAuditToken {
    val: [u32; 8],
}

#[cfg(target_os = "macos")]
#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFAllocatorDefault: *const libc::c_void;
    static kCFTypeDictionaryKeyCallBacks: libc::c_void;
    static kCFTypeDictionaryValueCallBacks: libc::c_void;
    fn CFDataCreate(
        allocator: *const libc::c_void,
        bytes: *const u8,
        length: isize,
    ) -> *const libc::c_void;
    fn CFDictionaryCreate(
        allocator: *const libc::c_void,
        keys: *const *const libc::c_void,
        values: *const *const libc::c_void,
        num_values: isize,
        key_callbacks: *const libc::c_void,
        value_callbacks: *const libc::c_void,
    ) -> *const libc::c_void;
    fn CFRelease(cf: *const libc::c_void);
}

#[cfg(target_os = "macos")]
#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecGuestAttributeAudit: *const libc::c_void;
    fn SecCodeCopyGuestWithAttributes(
        host: *const libc::c_void,
        attributes: *const libc::c_void,
        flags: u32,
        guest: *mut *const libc::c_void,
    ) -> i32;
    fn SecCodeCheckValidity(
        code: *const libc::c_void,
        flags: u32,
        requirement: *const libc::c_void,
    ) -> i32;
}

#[cfg(target_os = "macos")]
struct CfGuard(*const libc::c_void);

#[cfg(target_os = "macos")]
impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was retained by a CoreFoundation/Security `Create`/`Copy` call.
            unsafe { CFRelease(self.0) };
        }
    }
}

/// Verify dynamic code-signing validity of a connected peer via
/// `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` + `SecCodeCheckValidity`
/// (§10.2). Fails closed on any non-zero `OSStatus` or null handle.
#[cfg(target_os = "macos")]
pub fn verify_peer_code_signature(audit_token: [u32; 8]) -> Result<(), ConsoleError> {
    let raw_token = DarwinAuditToken { val: audit_token };
    let token_ptr = &raw_token as *const DarwinAuditToken as *const u8;
    let token_len = std::mem::size_of::<DarwinAuditToken>() as isize;

    // SAFETY: `token_ptr` points to `token_len` initialized bytes for the duration of `CFDataCreate`.
    let cf_data = unsafe { CFDataCreate(kCFAllocatorDefault, token_ptr, token_len) };
    if cf_data.is_null() {
        return Err(ConsoleError::PeerUnauthorized(
            "CFDataCreate failed for peer audit token".into(),
        ));
    }
    let _data_guard = CfGuard(cf_data);

    // SAFETY: `kSecGuestAttributeAudit` is a static Security.framework `CFStringRef`, and
    // `kCFTypeDictionaryKeyCallBacks` / `kCFTypeDictionaryValueCallBacks` are CoreFoundation statics.
    let keys: [*const libc::c_void; 1] = [unsafe { kSecGuestAttributeAudit }];
    let vals: [*const libc::c_void; 1] = [cf_data];
    let cf_dict = unsafe {
        CFDictionaryCreate(
            kCFAllocatorDefault,
            keys.as_ptr(),
            vals.as_ptr(),
            1,
            &kCFTypeDictionaryKeyCallBacks as *const libc::c_void,
            &kCFTypeDictionaryValueCallBacks as *const libc::c_void,
        )
    };
    if cf_dict.is_null() {
        return Err(ConsoleError::PeerUnauthorized(
            "CFDictionaryCreate failed for peer code-signature query".into(),
        ));
    }
    let _dict_guard = CfGuard(cf_dict);

    let mut guest: *const libc::c_void = std::ptr::null();
    // SAFETY: `cf_dict` is a valid retained `CFDictionaryRef` and `guest` is a valid out-pointer.
    let copy_status = unsafe {
        SecCodeCopyGuestWithAttributes(std::ptr::null(), cf_dict, 0, &mut guest)
    };
    if copy_status != 0 || guest.is_null() {
        return Err(ConsoleError::PeerUnauthorized(format!(
            "SecCodeCopyGuestWithAttributes failed (OSStatus={copy_status})"
        )));
    }
    let _guest_guard = CfGuard(guest);

    // SAFETY: `guest` is a valid `SecCodeRef` retained by `SecCodeCopyGuestWithAttributes`.
    let valid_status = unsafe { SecCodeCheckValidity(guest, 0, std::ptr::null()) };
    if valid_status != 0 {
        return Err(ConsoleError::PeerUnauthorized(format!(
            "SecCodeCheckValidity rejected peer signature (OSStatus={valid_status})"
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn verify_peer_code_signature(_audit_token: [u32; 8]) -> Result<(), ConsoleError> {
    Err(ConsoleError::PeerUnauthorized(
        "SecCodeCopyGuestWithAttributes requires macOS".into(),
    ))
}

/// Resolve the kernel executable path of `pid` using `libc::proc_pidpath`.
#[cfg(target_os = "macos")]
pub fn proc_pidpath_for_pid(pid: u32) -> Result<PathBuf, ConsoleError> {
    let pid_i32 = i32::try_from(pid)
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| ConsoleError::PeerUnauthorized("invalid PID for proc_pidpath".into()))?;
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buf` is writable for `buf.len()` bytes and `proc_pidpath` writes
    // a NUL-terminated UTF-8 path bounded by `buffersize`.
    let rc = unsafe {
        libc::proc_pidpath(
            pid_i32,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len() as u32,
        )
    };
    if rc <= 0 || (rc as usize) >= buf.len() {
        return Err(ConsoleError::PeerUnauthorized(
            "proc_pidpath failed to resolve peer executable".into(),
        ));
    }
    let slice = &buf[..rc as usize];
    if slice.contains(&0) {
        return Err(ConsoleError::PeerUnauthorized(
            "proc_pidpath returned embedded NUL".into(),
        ));
    }
    Ok(PathBuf::from(OsString::from_vec(slice.to_vec())))
}

#[cfg(not(target_os = "macos"))]
pub fn proc_pidpath_for_pid(_pid: u32) -> Result<PathBuf, ConsoleError> {
    Err(ConsoleError::PeerUnauthorized(
        "proc_pidpath is only supported on macOS".into(),
    ))
}

/// Resolve the kernel executable path strictly via `proc_pidpath_audittoken`
/// (guaranteed on macOS 11.0+ / deployment target 13.0+).
///
/// NEVER falls back to PID-only `proc_pidpath`: any `dlsym` failure, kernel
/// rejection (`rc <= 0`, e.g. `ESRCH` on pidversion mismatch after PID reuse),
/// or embedded NUL fails closed immediately.
#[cfg(target_os = "macos")]
fn proc_pidpath_from_audit_token(token: &mut DarwinAuditToken) -> Result<PathBuf, ConsoleError> {
    type ProcPidpathAuditTokenFn =
        unsafe extern "C" fn(*mut DarwinAuditToken, *mut libc::c_void, u32) -> libc::c_int;
    let sym_name = CStr::from_bytes_with_nul(b"proc_pidpath_audittoken\0").map_err(|_| {
        ConsoleError::PeerUnauthorized("invalid symbol name for proc_pidpath_audittoken".into())
    })?;
    // SAFETY: `sym_name` is a static NUL-terminated C string passed to POSIX `dlsym`.
    let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, sym_name.as_ptr()) };
    if ptr.is_null() {
        return Err(ConsoleError::PeerUnauthorized(
            "proc_pidpath_audittoken symbol unavailable (refusing PID-only fallback)".into(),
        ));
    }
    // SAFETY: `proc_pidpath_audittoken` has exact Darwin `<libproc.h>` signature
    // `int proc_pidpath_audittoken(audit_token_t *, void *, uint32_t)`.
    let func: ProcPidpathAuditTokenFn = unsafe { std::mem::transmute(ptr) };
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let rc = unsafe { func(token, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if rc <= 0 || (rc as usize) >= buf.len() {
        return Err(ConsoleError::PeerUnauthorized(
            "proc_pidpath_audittoken failed (possible peer exit or pidversion mismatch)".into(),
        ));
    }
    let slice = &buf[..rc as usize];
    if slice.contains(&0) {
        return Err(ConsoleError::PeerUnauthorized(
            "proc_pidpath_audittoken returned embedded NUL".into(),
        ));
    }
    Ok(PathBuf::from(OsString::from_vec(slice.to_vec())))
}

#[cfg(target_os = "macos")]
fn decode_darwin_audit_token(token: DarwinAuditToken) -> (u32, u32, u32, u32, i32, i32) {
    type AuditToU32Fn = unsafe extern "C" fn(DarwinAuditToken) -> u32;
    type AuditToI32Fn = unsafe extern "C" fn(DarwinAuditToken) -> i32;

    // SAFETY: static NUL-terminated symbol names queried via `dlsym(RTLD_DEFAULT, ...)`.
    let (euid_p, egid_p, ruid_p, rgid_p, pid_p, ver_p) = unsafe {
        (
            libc::dlsym(
                libc::RTLD_DEFAULT,
                b"audit_token_to_euid\0".as_ptr() as *const libc::c_char,
            ),
            libc::dlsym(
                libc::RTLD_DEFAULT,
                b"audit_token_to_egid\0".as_ptr() as *const libc::c_char,
            ),
            libc::dlsym(
                libc::RTLD_DEFAULT,
                b"audit_token_to_ruid\0".as_ptr() as *const libc::c_char,
            ),
            libc::dlsym(
                libc::RTLD_DEFAULT,
                b"audit_token_to_rgid\0".as_ptr() as *const libc::c_char,
            ),
            libc::dlsym(
                libc::RTLD_DEFAULT,
                b"audit_token_to_pid\0".as_ptr() as *const libc::c_char,
            ),
            libc::dlsym(
                libc::RTLD_DEFAULT,
                b"audit_token_to_pidversion\0".as_ptr() as *const libc::c_char,
            ),
        )
    };
    if !euid_p.is_null()
        && !egid_p.is_null()
        && !ruid_p.is_null()
        && !rgid_p.is_null()
        && !pid_p.is_null()
        && !ver_p.is_null()
    {
        // SAFETY: All six symbols are standard macOS `libbsm` functions taking
        // `audit_token_t` by value and returning `uid_t`/`gid_t`/`pid_t`/`int`.
        unsafe {
            let to_euid: AuditToU32Fn = std::mem::transmute(euid_p);
            let to_egid: AuditToU32Fn = std::mem::transmute(egid_p);
            let to_ruid: AuditToU32Fn = std::mem::transmute(ruid_p);
            let to_rgid: AuditToU32Fn = std::mem::transmute(rgid_p);
            let to_pid: AuditToI32Fn = std::mem::transmute(pid_p);
            let to_ver: AuditToI32Fn = std::mem::transmute(ver_p);
            return (
                to_euid(token),
                to_egid(token),
                to_ruid(token),
                to_rgid(token),
                to_pid(token),
                to_ver(token),
            );
        }
    }
    // Canonical XNU `audit_token_t.val` layout:
    // [0]=auid, [1]=euid, [2]=egid, [3]=ruid, [4]=rgid, [5]=pid, [6]=asid, [7]=pidversion.
    (
        token.val[1],
        token.val[2],
        token.val[3],
        token.val[4],
        token.val[5] as i32,
        token.val[7] as i32,
    )
}

/// Inspect the kernel-authenticated peer identity of an accepted Unix socket
/// using `getpeereid` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN` + `proc_pidpath_audittoken`.
#[cfg(target_os = "macos")]
pub fn inspect_unix_peer(fd: RawFd) -> Result<PeerIdentity, ConsoleError> {
    if fd < 0 {
        return Err(ConsoleError::PeerUnauthorized("invalid socket fd".into()));
    }

    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: `euid` and `egid` are valid aligned pointers for `getpeereid`.
    if unsafe { libc::getpeereid(fd, &mut euid, &mut egid) } != 0 {
        return Err(ConsoleError::PeerUnauthorized(format!(
            "getpeereid failed: {}",
            io::Error::last_os_error()
        )));
    }

    let mut peer_pid: libc::pid_t = 0;
    let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `peer_pid` is writable for `pid_len` bytes.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            &mut peer_pid as *mut _ as *mut libc::c_void,
            &mut pid_len,
        )
    } != 0
        || pid_len as usize != std::mem::size_of::<libc::pid_t>()
        || peer_pid <= 1
    {
        return Err(ConsoleError::PeerUnauthorized(
            "LOCAL_PEERPID failed or returned invalid PID".into(),
        ));
    }

    let mut token = DarwinAuditToken { val: [0u32; 8] };
    let mut tok_len = std::mem::size_of::<DarwinAuditToken>() as libc::socklen_t;
    // SAFETY: `token` is writable for `tok_len` bytes.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            &mut token as *mut _ as *mut libc::c_void,
            &mut tok_len,
        )
    } != 0
        || tok_len as usize != std::mem::size_of::<DarwinAuditToken>()
    {
        return Err(ConsoleError::PeerUnauthorized(
            "LOCAL_PEERTOKEN failed".into(),
        ));
    }

    let (tok_euid, tok_egid, tok_ruid, tok_rgid, tok_pid, pid_version) =
        decode_darwin_audit_token(token);
    if tok_euid != euid || tok_egid != egid || tok_pid != peer_pid {
        return Err(ConsoleError::PeerUnauthorized(
            "LOCAL_PEERTOKEN credentials mismatch getpeereid/LOCAL_PEERPID".into(),
        ));
    }
    if tok_ruid != euid || tok_rgid != egid {
        return Err(ConsoleError::PeerUnauthorized(
            "LOCAL_PEERTOKEN real UID/GID mismatch effective UID/GID".into(),
        ));
    }

    let pid_u32 = peer_pid as u32;
    let executable_path = proc_pidpath_from_audit_token(&mut token)?;

    Ok(PeerIdentity {
        uid: euid,
        gid: egid,
        ruid: tok_ruid,
        rgid: tok_rgid,
        pid: pid_u32,
        pid_version: Some(pid_version),
        audit_token: Some(token.val),
        executable_path,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn inspect_unix_peer(_fd: RawFd) -> Result<PeerIdentity, ConsoleError> {
    Err(ConsoleError::PeerUnauthorized(
        "Darwin Unix peer inspection requires macOS".into(),
    ))
}

/// Resolve `<current_exe_parent>/<sibling_name>` using kernel `proc_pidpath`
/// for the current process so comparisons match `proc_pidpath` verbatim.
pub fn sibling_executable_path(sibling_name: &str) -> Result<PathBuf, ConsoleError> {
    if sibling_name.is_empty()
        || sibling_name.contains('/')
        || sibling_name.contains('\0')
        || sibling_name == "."
        || sibling_name == ".."
    {
        return Err(ConsoleError::PeerUnauthorized(
            "invalid sibling executable name".into(),
        ));
    }
    let self_path = proc_pidpath_for_pid(std::process::id()).or_else(|_| {
        std::env::current_exe().map_err(|e| {
            ConsoleError::PeerUnauthorized(format!("failed to determine current executable: {e}"))
        })
    })?;
    let parent = self_path.parent().ok_or_else(|| {
        ConsoleError::PeerUnauthorized("current executable has no parent directory".into())
    })?;
    Ok(parent.join(sibling_name))
}

fn normalized_compare_path(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn executable_matches_allowlist(actual: &Path, allowlist: &[PathBuf]) -> bool {
    if allowlist.is_empty() {
        return false;
    }
    let actual_norm = normalized_compare_path(actual);
    allowlist.iter().any(|allowed| {
        actual == allowed.as_path() || actual_norm == normalized_compare_path(allowed)
    })
}

fn canonicalize_allowlist(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths.iter().map(|p| normalized_compare_path(p)).collect()
}

fn executable_matches_precanonical(actual: &Path, raw: &[PathBuf], canonical: &[PathBuf]) -> bool {
    if raw.is_empty() {
        return false;
    }
    raw.iter()
        .zip(canonical.iter())
        .any(|(r, c)| actual == r.as_path() || actual == c.as_path())
}

/// Peer authentication policy for `console-v2.sock`.
///
/// Production mode ([`ConsolePeerPolicy::production`]) enforces:
/// - `uid == getuid()` and `ruid == uid`
/// - `gid == getgid()` and `rgid == gid`
/// - `gid != 60000 + uid` and `rgid != 60000 + uid` (protected app GID is unconditionally forbidden)
/// - `pid > 1` with consistent `LOCAL_PEERTOKEN`
/// - `proc_pidpath_audittoken == <bundle>/Contents/MacOS/ClashForClaude`
/// - `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` + `SecCodeCheckValidity` (§10.2)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsolePeerPolicy {
    pub expected_uid: u32,
    pub expected_gid: u32,
    pub allowed_executables: Vec<PathBuf>,
    pub verify_code_signature: bool,
}

impl ConsolePeerPolicy {
    /// Strict production policy pinning sibling `ClashForClaude` and dynamic code signature.
    pub fn production() -> Result<Self, ConsoleError> {
        Ok(Self {
            expected_uid: current_uid(),
            expected_gid: current_gid(),
            allowed_executables: vec![sibling_executable_path(SIBLING_CONSOLE_BINARY)?],
            verify_code_signature: true,
        })
    }

    /// Policy with explicit UID/GID and executable allowlist (useful for custom
    /// deployments and unit tests).
    pub fn with_allowlist(
        expected_uid: u32,
        expected_gid: u32,
        allowed_executables: Vec<PathBuf>,
    ) -> Self {
        Self {
            expected_uid,
            expected_gid,
            allowed_executables,
            verify_code_signature: false,
        }
    }

    /// Enable or disable `SecCodeCopyGuestWithAttributes` + `SecCodeCheckValidity`.
    pub fn with_verify_code_signature(mut self, enabled: bool) -> Self {
        self.verify_code_signature = enabled;
        self
    }

    /// Convenience policy for in-process integration tests: verifies real
    /// `getpeereid` (`uid == self`, `gid == self`, `gid != 60000 + uid`),
    /// `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`, and pins the current test binary's
    /// exact `proc_pidpath`.
    pub fn allow_current_process_for_tests() -> Result<Self, ConsoleError> {
        let self_path = proc_pidpath_for_pid(std::process::id())?;
        Ok(Self {
            expected_uid: current_uid(),
            expected_gid: current_gid(),
            allowed_executables: vec![self_path],
            verify_code_signature: false,
        })
    }

    /// Verify a peer identity against this policy (fail-closed).
    pub fn verify(&self, peer: &PeerIdentity) -> Result<(), ConsoleError> {
        verify_console_peer(&peer.as_credentials(), self.expected_uid, self.expected_gid)
            .map_err(|reason| ConsoleError::PeerUnauthorized(reason.to_string()))?;

        if peer.ruid != peer.uid || peer.rgid != peer.gid {
            return Err(ConsoleError::PeerUnauthorized(
                "console peer real UID/GID mismatch effective UID/GID".into(),
            ));
        }
        if Some(peer.rgid) == protected_gid_for_uid(self.expected_uid) {
            return Err(ConsoleError::PeerUnauthorized(
                "console peer real GID matches protected app GID".into(),
            ));
        }

        if !executable_matches_allowlist(&peer.executable_path, &self.allowed_executables) {
            return Err(ConsoleError::PeerUnauthorized(
                "console peer executable path is not in allowlist".into(),
            ));
        }

        if self.verify_code_signature {
            let token = peer.audit_token.ok_or_else(|| {
                ConsoleError::PeerUnauthorized(
                    "console peer missing LOCAL_PEERTOKEN for code-signature verification".into(),
                )
            })?;
            verify_peer_code_signature(token)?;
        }
        Ok(())
    }

    fn verify_precanonical(
        &self,
        peer: &PeerIdentity,
        canonical_allowed: &[PathBuf],
    ) -> Result<(), ConsoleError> {
        verify_console_peer(&peer.as_credentials(), self.expected_uid, self.expected_gid)
            .map_err(|reason| ConsoleError::PeerUnauthorized(reason.to_string()))?;

        if peer.ruid != peer.uid || peer.rgid != peer.gid {
            return Err(ConsoleError::PeerUnauthorized(
                "console peer real UID/GID mismatch effective UID/GID".into(),
            ));
        }
        if Some(peer.rgid) == protected_gid_for_uid(self.expected_uid) {
            return Err(ConsoleError::PeerUnauthorized(
                "console peer real GID matches protected app GID".into(),
            ));
        }
        if !executable_matches_precanonical(
            &peer.executable_path,
            &self.allowed_executables,
            canonical_allowed,
        ) && !executable_matches_allowlist(&peer.executable_path, &self.allowed_executables)
        {
            return Err(ConsoleError::PeerUnauthorized(
                "console peer executable path is not in allowlist".into(),
            ));
        }
        if self.verify_code_signature {
            let token = peer.audit_token.ok_or_else(|| {
                ConsoleError::PeerUnauthorized(
                    "console peer missing LOCAL_PEERTOKEN for code-signature verification".into(),
                )
            })?;
            verify_peer_code_signature(token)?;
        }
        Ok(())
    }
}

/// Peer authentication policy for restricted `proxy-panel.sock`.
///
/// Production mode ([`PanelPeerPolicy::production`]) enforces:
/// - For the 5 browser proxy-panel primitives (`status`, `block`, `resume`,
///   `list`, `select`): `uid == getuid()`, `gid == 60000 + uid`, and
///   `proc_pidpath == <bundle>/Contents/MacOS/cfc-cli`.
/// - For `code-listen` / `code-start <pid>`: `uid == getuid()`,
///   `gid == 60000 + uid`, and `proc_pidpath` in `{cfc-cli, cm-helper}`.
/// - For `code-status`: `uid == getuid()` (ordinary terminal `claude-guard`
///   discovery only — never returns logs, controls, or mutates admission state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelPeerPolicy {
    pub expected_uid: u32,
    pub expected_protected_gid: u32,
    pub allowed_panel_executables: Vec<PathBuf>,
    pub allowed_code_executables: Vec<PathBuf>,
    pub allow_ordinary_gid_code_status: bool,
}

impl PanelPeerPolicy {
    /// Strict production policy pinning `gid == 60000 + uid` and sibling `cfc-cli`.
    pub fn production() -> Result<Self, ConsoleError> {
        let uid = current_uid();
        let protected_gid = protected_gid_for_uid(uid).ok_or_else(|| {
            ConsoleError::PeerUnauthorized("UID overflow computing 60000 + uid".into())
        })?;
        let cfc_cli = sibling_executable_path(SIBLING_CLI_BINARY)?;
        let cm_helper = sibling_executable_path(SIBLING_HELPER_BINARY)?;
        Ok(Self {
            expected_uid: uid,
            expected_protected_gid: protected_gid,
            allowed_panel_executables: vec![cfc_cli.clone()],
            allowed_code_executables: vec![cfc_cli, cm_helper],
            allow_ordinary_gid_code_status: true,
        })
    }

    /// Convenience policy for unprivileged unit tests where the test process
    /// cannot `setgid(60000 + uid)`. Uses real `getpeereid` + `LOCAL_PEERPID` +
    /// `LOCAL_PEERTOKEN` + `proc_pidpath` pinning the current test binary.
    pub fn allow_current_process_for_tests() -> Result<Self, ConsoleError> {
        let self_path = proc_pidpath_for_pid(std::process::id())?;
        Ok(Self {
            expected_uid: current_uid(),
            expected_protected_gid: current_gid(),
            allowed_panel_executables: vec![self_path.clone()],
            allowed_code_executables: vec![self_path],
            allow_ordinary_gid_code_status: true,
        })
    }

    /// Override `expected_protected_gid` (e.g. to test rejecting ordinary GID on
    /// `block`/`status`/`list`/`select` while allowing `code-status`).
    pub fn with_protected_gid(mut self, gid: u32) -> Self {
        self.expected_protected_gid = gid;
        self
    }

    /// Override `allowed_panel_executables` (e.g. to test path mismatch rejection).
    pub fn with_allowed_panel_executables(mut self, paths: Vec<PathBuf>) -> Self {
        self.allowed_panel_executables = paths;
        self
    }

    /// Override `allowed_code_executables`.
    pub fn with_allowed_code_executables(mut self, paths: Vec<PathBuf>) -> Self {
        self.allowed_code_executables = paths;
        self
    }

    /// Verify peer for read-only `code-status` discovery (matches `guard.py::handle_panel`).
    pub fn verify_code_status(&self, peer: &PeerIdentity) -> Result<(), ConsoleError> {
        if peer.pid <= 1
            || peer.uid != self.expected_uid
            || peer.ruid != peer.uid
            || peer.rgid != peer.gid
        {
            return Err(ConsoleError::PeerUnauthorized(
                "code-status peer UID/PID mismatch".into(),
            ));
        }
        if !self.allow_ordinary_gid_code_status && peer.gid != self.expected_protected_gid {
            return Err(ConsoleError::PeerUnauthorized(
                "code-status peer GID mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Verify peer for the 5 restricted proxy-panel primitives (`status`, `block`,
    /// `resume`, `list`, `select`).
    pub fn verify_panel_primitive(&self, peer: &PeerIdentity) -> Result<(), ConsoleError> {
        if peer.pid <= 1
            || peer.uid != self.expected_uid
            || peer.gid != self.expected_protected_gid
            || peer.ruid != peer.uid
            || peer.rgid != peer.gid
        {
            return Err(ConsoleError::PeerUnauthorized(
                "proxy-panel peer must match uid == self and gid == 60000 + uid".into(),
            ));
        }
        if !executable_matches_allowlist(&peer.executable_path, &self.allowed_panel_executables) {
            return Err(ConsoleError::PeerUnauthorized(
                "proxy-panel peer executable is not sibling cfc-cli".into(),
            ));
        }
        Ok(())
    }

    /// Verify peer for `code-listen` / `code-start <pid>` protected launcher channel.
    pub fn verify_code_channel(&self, peer: &PeerIdentity) -> Result<(), ConsoleError> {
        if peer.pid <= 1
            || peer.uid != self.expected_uid
            || peer.gid != self.expected_protected_gid
            || peer.ruid != peer.uid
            || peer.rgid != peer.gid
        {
            return Err(ConsoleError::PeerUnauthorized(
                "code channel peer must match uid == self and gid == 60000 + uid".into(),
            ));
        }
        if !executable_matches_allowlist(&peer.executable_path, &self.allowed_code_executables) {
            return Err(ConsoleError::PeerUnauthorized(
                "code channel peer executable is not allowed".into(),
            ));
        }
        Ok(())
    }

    fn verify_panel_primitive_precanonical(
        &self,
        peer: &PeerIdentity,
        canonical_panel: &[PathBuf],
    ) -> Result<(), ConsoleError> {
        if peer.pid <= 1
            || peer.uid != self.expected_uid
            || peer.gid != self.expected_protected_gid
            || peer.ruid != peer.uid
            || peer.rgid != peer.gid
        {
            return Err(ConsoleError::PeerUnauthorized(
                "proxy-panel peer must match uid == self and gid == 60000 + uid".into(),
            ));
        }
        if !executable_matches_precanonical(
            &peer.executable_path,
            &self.allowed_panel_executables,
            canonical_panel,
        ) {
            return Err(ConsoleError::PeerUnauthorized(
                "proxy-panel peer executable is not sibling cfc-cli".into(),
            ));
        }
        Ok(())
    }

    fn verify_code_channel_precanonical(
        &self,
        peer: &PeerIdentity,
        canonical_code: &[PathBuf],
    ) -> Result<(), ConsoleError> {
        if peer.pid <= 1
            || peer.uid != self.expected_uid
            || peer.gid != self.expected_protected_gid
            || peer.ruid != peer.uid
            || peer.rgid != peer.gid
        {
            return Err(ConsoleError::PeerUnauthorized(
                "code channel peer must match uid == self and gid == 60000 + uid".into(),
            ));
        }
        if !executable_matches_precanonical(
            &peer.executable_path,
            &self.allowed_code_executables,
            canonical_code,
        ) {
            return Err(ConsoleError::PeerUnauthorized(
                "code channel peer executable is not allowed".into(),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 4. Safe Unix Socket Binding (`0o600` in `0o700` dir)
// ---------------------------------------------------------------------------

fn bind_private_unix_socket(
    support_dir: &Path,
    socket_name: &str,
) -> Result<(UnixListener, PathBuf), ConsoleError> {
    let _dir = ensure_private_support_dir(support_dir)?;
    let path = support_dir.join(socket_name);
    if path.as_os_str().len() >= MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(ConsoleError::InvalidSocketPath(format!(
            "Unix socket path length {} exceeds macOS sun_path safety limit {MAX_UNIX_SOCKET_PATH_BYTES}",
            path.as_os_str().len()
        )));
    }

    // Never unlink a foreign file, directory, or symlink.
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() || meta.uid() != current_uid() {
                return Err(ConsoleError::InvalidSocketPath(format!(
                    "existing entry at {socket_name} is not a user-owned Unix socket"
                )));
            }
            fs::remove_file(&path).map_err(|e| {
                ConsoleError::InvalidSocketPath(format!(
                    "failed to remove stale socket {socket_name}: {e}"
                ))
            })?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(ConsoleError::InvalidSocketPath(format!(
                "lstat failed on {socket_name}: {e}"
            )));
        }
    }

    let listener = UnixListener::bind(&path).map_err(|e| {
        ConsoleError::Io(format!("failed to bind Unix socket {socket_name}: {e}"))
    })?;

    if let Err(e) = fs::set_permissions(&path, Permissions::from_mode(0o600)) {
        drop(listener);
        let _ = fs::remove_file(&path);
        return Err(ConsoleError::InvalidSocketPath(format!(
            "failed to chmod 0o600 on {socket_name}: {e}"
        )));
    }

    // Re-verify post-bind socket metadata.
    let post = fs::symlink_metadata(&path).map_err(|e| {
        ConsoleError::InvalidSocketPath(format!("post-bind lstat failed on {socket_name}: {e}"))
    })?;
    if !post.file_type().is_socket() || post.uid() != current_uid() || (post.mode() & 0o077) != 0 {
        drop(listener);
        let _ = fs::remove_file(&path);
        return Err(ConsoleError::InvalidSocketPath(format!(
            "bound socket {socket_name} failed ownership/0o600 verification"
        )));
    }

    Ok((listener, path))
}

fn cleanup_owned_socket(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_socket() && meta.uid() == current_uid() {
            let _ = fs::remove_file(path);
        }
    }
}

fn generate_session_id_hex() -> Result<String, ConsoleError> {
    let mut raw = [0u8; SESSION_ID_ENTROPY_BYTES];
    let mut urandom = File::open("/dev/urandom")
        .map_err(|e| ConsoleError::RandomFailed(format!("open /dev/urandom failed: {e}")))?;
    urandom
        .read_exact(&mut raw)
        .map_err(|e| ConsoleError::RandomFailed(format!("read /dev/urandom failed: {e}")))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(SESSION_ID_HEX_LEN);
    for b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    raw.fill(0);
    black_box(&mut raw);
    compiler_fence(Ordering::SeqCst);
    Ok(out)
}

// ---------------------------------------------------------------------------
// 5. Status & `status.proxy` DTOs + Backup Summary Helper (ZERO SECRETS)
// ---------------------------------------------------------------------------

/// Compute the exact honest backup-node summary string (`§10.1`).
///
/// When the primary node is available and there are zero confirmed healthy
/// backups, ALWAYS returns the exact canonical string:
/// `"当前节点可用，暂无可确认的备用节点"`.
pub fn format_backup_summary(
    primary_available: bool,
    backup_healthy_count: usize,
    backup_total_count: usize,
) -> String {
    if primary_available {
        if backup_healthy_count == 0 {
            BACKUP_SUMMARY_NO_CONFIRMED_BACKUP.to_string()
        } else {
            let total = backup_total_count.max(backup_healthy_count);
            format!("当前节点可用，另有 {backup_healthy_count}/{total} 个已确认备用节点")
        }
    } else if backup_healthy_count > 0 {
        let total = backup_total_count.max(backup_healthy_count);
        format!("当前节点不可用，有 {backup_healthy_count}/{total} 个已确认备用节点可切换")
    } else {
        "当前节点与备用节点均未确认可用".to_string()
    }
}

/// Real-time remaining lease countdowns in milliseconds (`status.proxy.leases`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyLeasesSummary {
    pub tun_remaining_ms: u64,
    pub vpn_remaining_ms: u64,
    pub proxy_remaining_ms: u64,
    pub audit_remaining_ms: u64,
}

/// Five-state trusted failover status (`§10.1` & `§10.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailoverTrustState {
    Trusted,
    ChangedPendingReview,
    #[default]
    Unenrolled,
    SharedReadOnly,
    Unavailable,
}

/// Zero-secret summary of trusted automatic failover state (`status.proxy.failover`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyFailoverSummary {
    pub state: FailoverTrustState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_group: Option<String>,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_v2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled_digest_v2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_url: Option<String>,
    pub rechecking: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_recheck_ts: Option<u64>,
    pub next_recheck_in_ms: u64,
    #[serde(default)]
    pub note: String,
}

/// Zero-secret summary of built-in local config active + rollback snapshots (`status.proxy.config`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfigSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_digest_v2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_created_at: Option<u64>,
    pub active_node_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_entry_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_bootstrap_policy: Option<BootstrapPolicy>,
    pub rollback_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_digest_v2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_created_at: Option<u64>,
    pub previous_node_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_entry_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_bootstrap_policy: Option<BootstrapPolicy>,
}

impl From<&SnapshotStatus> for ProxyConfigSummary {
    fn from(status: &SnapshotStatus) -> Self {
        Self {
            active_snapshot_id: status.active.as_ref().map(|m| m.snapshot_id.clone()),
            active_digest_v2: status.active.as_ref().map(|m| m.digest_v2.clone()),
            active_created_at: status.active.as_ref().map(|m| m.created_at),
            active_node_count: status.active.as_ref().map(|m| m.node_count).unwrap_or(0),
            active_entry_group: status.active.as_ref().map(|m| m.entry_group.clone()),
            active_bootstrap_policy: status.active.as_ref().map(|m| m.bootstrap_policy),
            rollback_available: status.rollback_available,
            previous_snapshot_id: status.previous.as_ref().map(|m| m.snapshot_id.clone()),
            previous_digest_v2: status.previous.as_ref().map(|m| m.digest_v2.clone()),
            previous_created_at: status.previous.as_ref().map(|m| m.created_at),
            previous_node_count: status.previous.as_ref().map(|m| m.node_count).unwrap_or(0),
            previous_entry_group: status.previous.as_ref().map(|m| m.entry_group.clone()),
            previous_bootstrap_policy: status.previous.as_ref().map(|m| m.bootstrap_policy),
        }
    }
}

/// Active proxy selection mode (`automatic` failover vs user `manual` fixed node).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxySelectionMode {
    Automatic,
    Manual,
    #[default]
    Unknown,
}

/// Lightweight ~600B `status.proxy` summary broadcast every 500ms (§10.3).
///
/// Strictly omits full node lists (fetched on demand via `proxy.list`) and
/// contains ZERO proxy credentials (`uuid`, `password`, `reality-opts`, tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStatusSummary {
    pub mode: ProxyMode,
    pub mode_experimental: bool,
    pub builtin_available: bool,
    pub builtin_configured: bool,
    pub dns_capture_verified: bool,
    pub dns_boundary_note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_bootstrap_policy: Option<BootstrapPolicy>,
    pub generation: u64,
    pub groups_revision: u64,
    pub controller_ok: bool,
    pub upstream_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_leaf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_protocol: Option<String>,
    pub selection_mode: ProxySelectionMode,
    pub backup_summary: String,
    pub backup_healthy_count: usize,
    pub backup_total_count: usize,
    pub leases: ProxyLeasesSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
    #[serde(default)]
    pub pending_checks: Vec<String>,
    pub failover: ProxyFailoverSummary,
    pub config: ProxyConfigSummary,
}

impl Default for ProxyStatusSummary {
    fn default() -> Self {
        Self {
            mode: ProxyMode::ExternalTun,
            mode_experimental: false,
            builtin_available: false,
            builtin_configured: false,
            dns_capture_verified: false,
            dns_boundary_note: String::new(),
            dns_bootstrap_policy: None,
            generation: 0,
            groups_revision: 0,
            controller_ok: false,
            upstream_port: ProxyMode::ExternalTun.upstream_port(),
            entry_group: None,
            active_leaf: None,
            active_protocol: None,
            selection_mode: ProxySelectionMode::Unknown,
            backup_summary: format_backup_summary(false, 0, 0),
            backup_healthy_count: 0,
            backup_total_count: 0,
            leases: ProxyLeasesSummary::default(),
            block_reason: Some("启动时默认阻断".to_string()),
            pending_checks: Vec::new(),
            failover: ProxyFailoverSummary::default(),
            config: ProxyConfigSummary::default(),
        }
    }
}

/// Complete 500ms `status` broadcast snapshot preserving all 0.6.2 top-level
/// fields consumed by `Sources/App.swift` plus the 0.7.0 `proxy` summary.
///
/// Contains ZERO secrets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatewayStatusEvent {
    pub ready: bool,
    pub manual: bool,
    pub firewall: bool,
    pub audited_processes: u64,
    pub outside_claude: i64,
    pub santa: Value,
    #[serde(default)]
    pub claude_updates: Option<Value>,
    pub desktop_update: Value,
    pub monitor_update: Value,
    pub runtime: Value,
    pub check_schedule: Value,
    pub monitoring: Value,
    pub tun: bool,
    pub tun_device: String,
    pub tun_reason: String,
    pub managed: bool,
    pub reason: String,
    pub claude: bool,
    pub claude_pid: u32,
    pub chrome: bool,
    pub chrome_pid: u32,
    pub chromium: bool,
    pub chromium_pid: u32,
    pub code_available: bool,
    pub code_sessions: usize,
    pub code_entry: String,
    pub upstream: u16,
    pub route: HashMap<String, String>,
    pub route_note: String,
    pub latency: u64,
    pub connections: usize,
    pub pending: usize,
    pub port: u16,
    pub vpn: bool,
    pub vpn_result: Value,
    pub upload: u64,
    pub download: u64,
    pub proxy: ProxyStatusSummary,
}

impl Default for GatewayStatusEvent {
    fn default() -> Self {
        Self {
            ready: false,
            manual: false,
            firewall: false,
            audited_processes: 0,
            outside_claude: -1,
            santa: serde_json::json!({"ok": false, "enabled": false, "detail": "尚未接入 Santa"}),
            claude_updates: None,
            desktop_update: serde_json::json!({"phase": "idle"}),
            monitor_update: serde_json::json!({"phase": "idle"}),
            runtime: serde_json::json!({}),
            check_schedule: serde_json::json!({}),
            monitoring: serde_json::json!({}),
            tun: false,
            tun_device: String::new(),
            tun_reason: "等待确认 Clash TUN 状态".to_string(),
            managed: false,
            reason: "启动时默认阻断".to_string(),
            claude: false,
            claude_pid: 0,
            chrome: false,
            chrome_pid: 0,
            chromium: false,
            chromium_pid: 0,
            code_available: false,
            code_sessions: 0,
            code_entry: "guard".to_string(),
            upstream: ProxyMode::ExternalTun.upstream_port(),
            route: HashMap::new(),
            route_note: String::new(),
            latency: 0,
            connections: 0,
            pending: 0,
            port: 0,
            vpn: false,
            vpn_result: serde_json::json!({"ok": false, "reason": "等待 VPN 必检", "checks": []}),
            upload: 0,
            download: 0,
            proxy: ProxyStatusSummary::default(),
        }
    }
}

/// Handshake metadata published in the `attached` response to `hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeInfo {
    pub gateway_version: String,
    pub gateway_pid: u32,
    pub experimental_builtin_allowed: bool,
    pub dns_capture_verified: bool,
}

impl Default for HandshakeInfo {
    fn default() -> Self {
        Self {
            gateway_version: GATEWAY_VERSION.to_string(),
            gateway_pid: std::process::id(),
            experimental_builtin_allowed: true,
            dns_capture_verified: false,
        }
    }
}

// ---------------------------------------------------------------------------
// 6. Proxy RPC Request & Zero-Secret Response DTOs
// ---------------------------------------------------------------------------

/// Member kind in `proxy.list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMemberKind {
    Leaf,
    Group,
}

/// Last single-shot delay probe state for a leaf node in `proxy.list`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProxyNodeProbeView {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u64>,
    pub cooldown_remaining_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probed_at_unix_secs: Option<u64>,
}

/// Redacted proxy member in `proxy.list` (ZERO credentials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyListMember {
    pub name: String,
    pub kind: ProxyMemberKind,
    #[serde(rename = "type")]
    pub proxy_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<bool>,
    #[serde(default)]
    pub probe: ProxyNodeProbeView,
}

/// Redacted proxy group in `proxy.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyListGroup {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
    pub selectable: bool,
    pub members: Vec<ProxyListMember>,
}

/// Full redacted response to `proxy.list` (§10.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyListView {
    pub mode: ProxyMode,
    pub generation: u64,
    pub groups_revision: u64,
    pub editable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readonly_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_group: Option<String>,
    pub groups: Vec<ProxyListGroup>,
}

/// Validated request payload for `proxy.set_mode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySetModeRequest {
    pub expected_generation: u64,
    pub mode: ProxyMode,
    pub acknowledge_experimental: bool,
}

/// Zero-secret reply payload for `proxy.set_mode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySetModeResult {
    pub mode: ProxyMode,
    pub generation: u64,
    pub groups_revision: u64,
    pub restart_required: bool,
    pub message: String,
}

/// Validated request payload for `proxy.select`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySelectRequest {
    pub expected_generation: u64,
    pub group: String,
    pub node: String,
}

/// Zero-secret reply payload for `proxy.select`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySelectResult {
    pub group: String,
    pub node: String,
    pub generation: u64,
    pub groups_revision: u64,
    pub selection_mode: ProxySelectionMode,
}

/// Validated request payload for `proxy.probe_delay`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyProbeDelayRequest {
    pub node: String,
    pub test_url: Option<String>,
}

/// Zero-secret reply payload for `proxy.probe_delay`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProbeDelayResult {
    pub node: String,
    pub test_url: String,
    pub delay_ms: u64,
    pub probed_at_ns: MonotonicNs,
    pub cooldown_ms: u64,
}

impl From<DelayProbeResult> for ProxyProbeDelayResult {
    fn from(r: DelayProbeResult) -> Self {
        Self {
            node: r.node,
            test_url: r.test_url,
            delay_ms: r.delay_ms,
            probed_at_ns: r.probed_at_ns,
            cooldown_ms: 3_000,
        }
    }
}

/// Validated request payload for `proxy.trust_failover`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyTrustFailoverRequest {
    pub expected_generation: u64,
    pub expected_digest: String,
}

/// Validated request payload for `proxy.revoke_failover_trust`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRevokeFailoverRequest {
    pub expected_generation: u64,
}

/// Zero-secret reply payload for `proxy.trust_failover` and `proxy.revoke_failover_trust`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyFailoverMutationResult {
    pub generation: u64,
    pub failover: ProxyFailoverSummary,
}

/// Validated request payload for `proxy.import_preview`.
///
/// Redacts raw import bytes in [`fmt::Debug`] and zeroizes them on [`Drop`] so
/// user node credentials (`uuid`, `password`, `reality-opts`) cannot linger in
/// memory or logs.
pub struct ProxyImportPreviewRequest {
    pub source_kind: ImportSourceKind,
    raw_bytes: Option<Vec<u8>>,
    pub bootstrap_dns: Option<BootstrapDnsChoice>,
    pub entry_group: Option<String>,
}

impl ProxyImportPreviewRequest {
    pub fn new(
        source_kind: ImportSourceKind,
        raw_bytes: Option<Vec<u8>>,
        bootstrap_dns: Option<BootstrapDnsChoice>,
        entry_group: Option<String>,
    ) -> Self {
        Self {
            source_kind,
            raw_bytes,
            bootstrap_dns,
            entry_group,
        }
    }

    /// Borrow the decoded raw import bytes (guaranteed `<= 512 KiB`).
    pub fn raw_bytes(&self) -> Option<&[u8]> {
        self.raw_bytes.as_deref()
    }
}

impl fmt::Debug for ProxyImportPreviewRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyImportPreviewRequest")
            .field("source_kind", &self.source_kind)
            .field("raw_bytes_len", &self.raw_bytes.as_ref().map(Vec::len))
            .field("raw_bytes", &REDACTED_TEXT)
            .field("bootstrap_dns", &self.bootstrap_dns)
            .field("entry_group", &self.entry_group)
            .finish()
    }
}

impl Drop for ProxyImportPreviewRequest {
    fn drop(&mut self) {
        if let Some(ref mut buf) = self.raw_bytes {
            buf.fill(0);
            black_box(buf.as_mut_slice());
            compiler_fence(Ordering::SeqCst);
            buf.clear();
        }
    }
}

/// Validated request payload for `proxy.import_commit`.
///
/// Redacts `preview_token` in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyImportCommitRequest {
    pub expected_generation: u64,
    pub preview_token: String,
    pub expected_digest: String,
}

impl fmt::Debug for ProxyImportCommitRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyImportCommitRequest")
            .field("expected_generation", &self.expected_generation)
            .field("preview_token", &REDACTED_TEXT)
            .field("expected_digest", &self.expected_digest)
            .finish()
    }
}

/// Zero-secret reply payload for `proxy.import_commit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyImportCommitResult {
    pub generation: u64,
    pub groups_revision: u64,
    pub snapshot: SnapshotMetadata,
    pub reloaded_core: bool,
    pub failover_review_required: bool,
}

/// Zero-secret reply payload for `proxy.rollback_info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRollbackInfoResult {
    pub rollback_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<SnapshotMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<SnapshotMetadata>,
}

impl From<SnapshotStatus> for ProxyRollbackInfoResult {
    fn from(s: SnapshotStatus) -> Self {
        Self {
            rollback_available: s.rollback_available,
            active: s.active,
            previous: s.previous,
        }
    }
}

/// Result returned by `traffic.kill_flow` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficKillFlowResult {
    pub flow_id: u64,
    pub killed: bool,
}

/// Result returned by `proxy.cm_import` RPC (self-developed `cm-core` profile/URI import).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyCmImportResult {
    pub digest_v2: String,
    pub node_count: usize,
    pub active_node: String,
    pub active_protocol: String,
    pub generation: u64,
    pub groups_revision: u64,
}

/// Validated request payload for `proxy.cm_import`.
pub struct ProxyCmImportRequest {
    content: String,
    expected_generation: Option<u64>,
}

impl ProxyCmImportRequest {
    pub fn new(content: String) -> Self {
        Self {
            content,
            expected_generation: None,
        }
    }

    pub fn new_with_generation(content: String, expected_generation: Option<u64>) -> Self {
        Self {
            content,
            expected_generation,
        }
    }

    pub fn content(&self) -> &str {
        &self.content
    }

    pub fn expected_generation(&self) -> Option<u64> {
        self.expected_generation
    }
}

impl fmt::Debug for ProxyCmImportRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCmImportRequest")
            .field("len", &self.content.len())
            .field("expected_generation", &self.expected_generation)
            .field("content", &REDACTED_TEXT)
            .finish()
    }
}

impl Drop for ProxyCmImportRequest {
    fn drop(&mut self) {
        crate::layer2::volatile_zeroize_string(&mut self.content);
    }
}

/// Validated request payload for `proxy.cm_delete`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyCmDeleteRequest {
    pub expected_generation: u64,
}

/// Zero-secret reply payload for `proxy.cm_delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyCmDeleteResult {
    pub deleted: bool,
    pub generation: u64,
    pub groups_revision: u64,
}

/// Validated request payload for `proxy.rollback`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRollbackRequest {
    pub expected_generation: u64,
    pub snapshot_id: String,
    pub expected_digest: String,
}

/// Zero-secret reply payload for `proxy.rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRollbackResult {
    pub generation: u64,
    pub groups_revision: u64,
    pub snapshot: SnapshotMetadata,
    pub reloaded_core: bool,
    pub failover_review_required: bool,
}

// ---- Multi-Slot, Chain, Egress Pinning, IP Hygiene, Shield & Policy Pack RPCs ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotsListResult {
    pub slots: Vec<crate::slots::SlotSummary>,
    pub max_slots: usize,
    pub isolation_mode: String,
    pub isolation_capabilities: crate::os_isolation::OsIsolationCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotsCreateRequest {
    pub config: crate::slots::SlotConfig,
    pub egress_ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotsUpdateRequest {
    pub config: crate::slots::SlotConfig,
    pub egress_ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotSingleResult {
    pub slot: crate::slots::SlotSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotsDeleteResult {
    pub slot_id: String,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotsStartRequest {
    pub slot_id: String,
    pub egress_ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotsStopRequest {
    pub slot_id: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotsRevokeRequest {
    pub slot_id: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotsBrowserPolicyResult {
    pub bundle: crate::slots::BrowserIntegrationBundle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainListResult {
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node: Option<String>,
    pub failover_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_v2: Option<String>,
    pub nodes: Vec<crate::outbound::CoreNodeSummary>,
}

/// Validated request payload for `chain.import` (volatile-zeroized on Drop, redacted Debug).
pub struct ChainImportRequest {
    content: String,
    merge: bool,
}

impl ChainImportRequest {
    pub fn new(content: String, merge: bool) -> Self {
        Self { content, merge }
    }

    pub fn content(&self) -> &str {
        &self.content
    }

    pub fn merge(&self) -> bool {
        self.merge
    }
}

impl fmt::Debug for ChainImportRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainImportRequest")
            .field("len", &self.content.len())
            .field("merge", &self.merge)
            .field("content", &REDACTED_TEXT)
            .finish()
    }
}

impl Drop for ChainImportRequest {
    fn drop(&mut self) {
        crate::layer2::volatile_zeroize_string(&mut self.content);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainImportResult {
    pub digest_v2: String,
    pub node_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node: Option<String>,
    pub nodes: Vec<crate::outbound::CoreNodeSummary>,
}

/// Zero-secret reply for `chain.import_mihomo_yaml` (includes `dialer-proxy` chain
/// count and redacted diagnostics for any skipped unsupported/insecure nodes).
pub type ChainImportMihomoResult = crate::mihomo_compat::MihomoImportSummary;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainDeleteRequest {
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainDeleteResult {
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub remaining_nodes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_v2: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainProbeRequest {
    pub name: String,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainProbeResult {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPinGetRequest {
    pub slot_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPinGetResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    pub configured: bool,
    pub policy: crate::egress_guard::EgressPinPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPinSetRequest {
    pub slot_id: Option<String>,
    pub policy: crate::egress_guard::EgressPinPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPinSetResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    pub policy: crate::egress_guard::EgressPinPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressEvaluateRequest {
    pub slot_id: Option<String>,
    pub policy: Option<crate::egress_guard::EgressPinPolicy>,
    pub observation: crate::egress_guard::EgressObservation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressEvaluateResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    pub allowed: bool,
    pub verdict: crate::egress_guard::EgressVerdict,
    pub violations: Vec<crate::egress_guard::EgressViolation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpHygieneListRequest {
    pub ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpHygieneListResult {
    pub config: crate::ip_hygiene::HygieneConfig,
    pub records: Vec<crate::ip_hygiene::IpHygieneRecord>,
    pub honest_disclaimer: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpHygieneProbeGeoDriftRequest {
    pub slot_id: Option<String>,
    pub expected_country: Option<String>,
    pub proxy_port: Option<u16>,
    pub observation: Option<crate::ip_hygiene::HygieneObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpHygieneProbeGeoDriftResult {
    pub ok: bool,
    pub available: bool,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_detected: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<crate::ip_hygiene::IpHygieneRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpHygieneQuarantineRequest {
    pub ip: String,
    pub reason: String,
    pub cooldown_days: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpHygieneReleaseRequest {
    pub ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpHygieneRecordResult {
    pub record: crate::ip_hygiene::IpHygieneRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpHygieneCorrectionDossierRequest {
    pub ip: String,
    pub expected_country: String,
    pub expected_city: Option<String>,
    pub observation: Option<crate::ip_hygiene::HygieneObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpHygieneCorrectionDossierResult {
    pub dossier: crate::ip_hygiene::GeoCorrectionDossier,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpHygieneRecordSubmissionRequest {
    pub ip: String,
    pub provider: String,
    pub reference_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldStatusRequest {
    pub slot_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldStatusResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    pub status: Value,
    pub chromium_policy: Value,
    pub chromium_launch_flags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldSetLevelRequest {
    pub level: crate::intercept::AntiLocationLevel,
    pub slot_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldSetLevelResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    pub level: crate::intercept::AntiLocationLevel,
    pub status: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPacksListResult {
    pub packs: Vec<crate::policy_packs::PolicyPackDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPacksApplyRequest {
    pub pack_id: String,
    pub slot_id: Option<String>,
    pub custom_pack: Option<crate::policy_packs::PolicyPackDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPacksApplyResult {
    pub pack_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    pub policy: crate::intercept::TrafficPolicyConfig,
    pub pack: crate::policy_packs::PolicyPackDescriptor,
}

/// All standard non-`proxy.*` console actions supported on `console-v2.sock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandardAction {
    Authorize { target: Option<String> },
    AutoAuthorize { target: Option<String> },
    Block,
    Resume,
    Launch { target: String },
    Setup,
    Santa { target: Option<String> },
    CheckUpdates,
    DesktopCheck,
    DesktopPrepare,
    DesktopCancel,
    DesktopRollback,
    MonitorApply,
    SantaInstall,
    SampleDns,
    AutoUpgrade { enabled: bool },
    UpdateInterval { target: String },
    ConsoleReady { target: Option<String> },
    Quit,
    IssueChecksToken { scope: Option<String> },
}

impl StandardAction {
    /// Canonical wire action name.
    pub const fn action_name(&self) -> &'static str {
        match self {
            Self::Authorize { .. } => "authorize",
            Self::AutoAuthorize { .. } => "auto-authorize",
            Self::Block => "block",
            Self::Resume => "resume",
            Self::Launch { .. } => "launch",
            Self::Setup => "setup",
            Self::Santa { .. } => "santa",
            Self::CheckUpdates => "check-updates",
            Self::DesktopCheck => "desktop-check",
            Self::DesktopPrepare => "desktop-prepare",
            Self::DesktopCancel => "desktop-cancel",
            Self::DesktopRollback => "desktop-rollback",
            Self::MonitorApply => "monitor-apply",
            Self::SantaInstall => "santa-install",
            Self::SampleDns => "sample-dns",
            Self::AutoUpgrade { .. } => "auto-upgrade",
            Self::UpdateInterval { .. } => "update-interval",
            Self::ConsoleReady { .. } => "console-ready",
            Self::Quit => "quit",
            Self::IssueChecksToken { .. } => "issue-checks-token",
        }
    }
}

/// Result returned by [`ConsoleBackend::handle_standard_action`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StandardActionResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

// ---------------------------------------------------------------------------
// 7. Restricted `proxy-panel.sock` DTOs (5 Primitives + Claude Code Channel)
// ---------------------------------------------------------------------------

/// Response for `status`, `block`, and `resume` on `proxy-panel.sock`
/// (exact wire shape expected by `Sources/ProxyPanel/panel.js`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelStatusResponse {
    pub ok: bool,
    pub ready: bool,
    pub manual: bool,
    pub firewall: bool,
    pub reason: String,
    pub tun: bool,
    pub tun_reason: String,
    pub vpn: bool,
    pub vpn_reason: String,
    pub log: Vec<String>,
    pub managed: bool,
}

/// Redacted node entry inside `proxy-panel.sock` `list` / `select` responses
/// (exact shape expected by `Sources/ProxyPanel/panel.js`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelNodeView {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    #[serde(default)]
    pub delay: Option<u64>,
}

/// Redacted group entry inside `proxy-panel.sock` `list` / `select` responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelGroupView {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: String,
    #[serde(default)]
    pub current: Option<String>,
    pub selectable: bool,
    pub nodes: Vec<PanelNodeView>,
}

/// Response for `list` and `select` on `proxy-panel.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelGroupsResponse {
    pub ok: bool,
    pub groups: Vec<PanelGroupView>,
}

/// Response for `code-status` and accepted `code-start <pid>` on `proxy-panel.sock`
/// (exact wire shape expected by `Sources/claude_cli.py` and `tests/test_claude_cli.py`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeStatusResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl CodeStatusResponse {
    pub fn ready(pid: u32, port: u16) -> Self {
        Self {
            ok: true,
            pid: Some(pid),
            port: Some(port),
            error: None,
        }
    }

    pub fn unavailable(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            pid: None,
            port: None,
            error: Some(error.into()),
        }
    }
}

// ---------------------------------------------------------------------------
// 8. Pluggable `ConsoleBackend` Trait
// ---------------------------------------------------------------------------

/// Clean pluggable backend trait consumed by [`ConsoleServer`] and
/// [`ProxyPanelServer`] so `service.rs` and unit tests can wire policy, gate,
/// Mihomo, YAML importer, and `cm-helper` logic cleanly.
pub trait ConsoleBackend: Send + Sync + 'static {
    /// Static/runtime handshake metadata returned in the `attached` event.
    fn handshake_info(&self) -> HandshakeInfo;

    /// Build the lightweight 500ms `status` + `status.proxy` broadcast snapshot.
    /// Implementations MUST NOT serialize any credentials or full node lists.
    fn status_snapshot(&self) -> BoxFuture<'_, GatewayStatusEvent>;

    // ---- 10 `proxy.*` RPCs (covering all 8 rows in §10.3) ----

    fn proxy_list(&self) -> BoxFuture<'_, Result<ProxyListView, ConsoleRpcError>>;

    fn proxy_set_mode(
        &self,
        req: ProxySetModeRequest,
    ) -> BoxFuture<'_, Result<ProxySetModeResult, ConsoleRpcError>>;

    fn proxy_select(
        &self,
        req: ProxySelectRequest,
    ) -> BoxFuture<'_, Result<ProxySelectResult, ConsoleRpcError>>;

    fn proxy_probe_delay(
        &self,
        req: ProxyProbeDelayRequest,
    ) -> BoxFuture<'_, Result<ProxyProbeDelayResult, ConsoleRpcError>>;

    fn proxy_trust_failover(
        &self,
        req: ProxyTrustFailoverRequest,
    ) -> BoxFuture<'_, Result<ProxyFailoverMutationResult, ConsoleRpcError>>;

    fn proxy_revoke_failover_trust(
        &self,
        req: ProxyRevokeFailoverRequest,
    ) -> BoxFuture<'_, Result<ProxyFailoverMutationResult, ConsoleRpcError>>;

    fn proxy_import_preview(
        &self,
        req: ProxyImportPreviewRequest,
    ) -> BoxFuture<'_, Result<RedactedPreviewSummary, ConsoleRpcError>>;

    fn proxy_import_commit(
        &self,
        req: ProxyImportCommitRequest,
    ) -> BoxFuture<'_, Result<ProxyImportCommitResult, ConsoleRpcError>>;

    fn proxy_rollback_info(
        &self,
    ) -> BoxFuture<'_, Result<ProxyRollbackInfoResult, ConsoleRpcError>>;

    fn proxy_rollback(
        &self,
        req: ProxyRollbackRequest,
    ) -> BoxFuture<'_, Result<ProxyRollbackResult, ConsoleRpcError>>;

    // ---- Self-developed `cm-core` & Traffic Monitor/Intercept RPCs ----

    fn proxy_cm_import(
        &self,
        _req: ProxyCmImportRequest,
    ) -> BoxFuture<'_, Result<ProxyCmImportResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "cm-core import not supported by this backend",
            ))
        })
    }

    fn proxy_cm_delete(
        &self,
        _req: ProxyCmDeleteRequest,
    ) -> BoxFuture<'_, Result<ProxyCmDeleteResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "cm-core delete not supported by this backend",
            ))
        })
    }

    fn traffic_snapshot(
        &self,
        _limit: usize,
    ) -> BoxFuture<'_, Result<crate::intercept::TrafficSnapshot, ConsoleRpcError>> {
        Box::pin(async {
            Ok(crate::intercept::TrafficSnapshot {
                policy: crate::intercept::TrafficPolicyConfig::default(),
                active_count: 0,
                total_flows: 0,
                blocked_flows: 0,
                location_telemetry_blocked_total: 0,
                total_bytes_up: 0,
                total_bytes_down: 0,
                flows: Vec::new(),
            })
        })
    }

    fn traffic_set_policy(
        &self,
        policy: crate::intercept::TrafficPolicyConfig,
        _kill_matching_deny: bool,
    ) -> BoxFuture<'_, Result<crate::intercept::TrafficPolicyConfig, ConsoleRpcError>> {
        Box::pin(async move { Ok(policy) })
    }

    fn traffic_kill_flow(
        &self,
        flow_id: u64,
    ) -> BoxFuture<'_, Result<TrafficKillFlowResult, ConsoleRpcError>> {
        Box::pin(async move {
            Ok(TrafficKillFlowResult {
                flow_id,
                killed: false,
            })
        })
    }

    // ---- Multi-Slot RPCs (safe defaults so mock backends keep compiling) ----

    fn slots_list(&self) -> BoxFuture<'_, Result<SlotsListResult, ConsoleRpcError>> {
        Box::pin(async {
            let backend = crate::os_isolation::default_os_isolation_backend();
            Ok(SlotsListResult {
                slots: Vec::new(),
                max_slots: crate::slots::MAX_SLOTS,
                isolation_mode: backend.isolation_mode_label().to_string(),
                isolation_capabilities: backend.capabilities(),
            })
        })
    }

    fn slots_create(
        &self,
        _req: SlotsCreateRequest,
    ) -> BoxFuture<'_, Result<SlotSingleResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "slots.create not supported by this backend",
            ))
        })
    }

    fn slots_update(
        &self,
        _req: SlotsUpdateRequest,
    ) -> BoxFuture<'_, Result<SlotSingleResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "slots.update not supported by this backend",
            ))
        })
    }

    fn slots_delete(
        &self,
        _slot_id: String,
    ) -> BoxFuture<'_, Result<SlotsDeleteResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "slots.delete not supported by this backend",
            ))
        })
    }

    fn slots_start(
        &self,
        _req: SlotsStartRequest,
    ) -> BoxFuture<'_, Result<SlotSingleResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "slots.start not supported by this backend",
            ))
        })
    }

    fn slots_stop(
        &self,
        _req: SlotsStopRequest,
    ) -> BoxFuture<'_, Result<SlotSingleResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "slots.stop not supported by this backend",
            ))
        })
    }

    fn slots_revoke(
        &self,
        _req: SlotsRevokeRequest,
    ) -> BoxFuture<'_, Result<SlotSingleResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "slots.revoke not supported by this backend",
            ))
        })
    }

    fn slots_browser_policy(
        &self,
        _slot_id: String,
    ) -> BoxFuture<'_, Result<SlotsBrowserPolicyResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "slots.browser_policy not supported by this backend",
            ))
        })
    }

    // ---- Chains & Residential Nodes RPCs ----

    fn chain_list(&self) -> BoxFuture<'_, Result<ChainListResult, ConsoleRpcError>> {
        Box::pin(async {
            Ok(ChainListResult {
                configured: false,
                active_node: None,
                failover_enabled: true,
                digest_v2: None,
                nodes: Vec::new(),
            })
        })
    }

    fn chain_import(
        &self,
        _req: ChainImportRequest,
    ) -> BoxFuture<'_, Result<ChainImportResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "chain.import not supported by this backend",
            ))
        })
    }

    fn chain_import_mihomo_yaml(
        &self,
        _req: ChainImportRequest,
    ) -> BoxFuture<'_, Result<ChainImportMihomoResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "chain.import_mihomo_yaml not supported by this backend",
            ))
        })
    }

    fn chain_delete(
        &self,
        _req: ChainDeleteRequest,
    ) -> BoxFuture<'_, Result<ChainDeleteResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "chain.delete not supported by this backend",
            ))
        })
    }

    fn chain_probe(
        &self,
        _req: ChainProbeRequest,
    ) -> BoxFuture<'_, Result<ChainProbeResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "chain.probe not supported by this backend",
            ))
        })
    }

    // ---- Egress Pinning RPCs ----

    fn egress_pin_get(
        &self,
        req: EgressPinGetRequest,
    ) -> BoxFuture<'_, Result<EgressPinGetResult, ConsoleRpcError>> {
        Box::pin(async move {
            Ok(EgressPinGetResult {
                slot_id: req.slot_id,
                configured: false,
                policy: crate::egress_guard::EgressPinPolicy::default(),
            })
        })
    }

    fn egress_pin_set(
        &self,
        _req: EgressPinSetRequest,
    ) -> BoxFuture<'_, Result<EgressPinSetResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "egress.pin_set not supported by this backend",
            ))
        })
    }

    fn egress_evaluate(
        &self,
        req: EgressEvaluateRequest,
    ) -> BoxFuture<'_, Result<EgressEvaluateResult, ConsoleRpcError>> {
        Box::pin(async move {
            let policy = req.policy.unwrap_or_default();
            let verdict = crate::egress_guard::EgressGuard::evaluate(&policy, &req.observation);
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
        _req: IpHygieneListRequest,
    ) -> BoxFuture<'_, Result<IpHygieneListResult, ConsoleRpcError>> {
        Box::pin(async {
            Ok(IpHygieneListResult {
                config: crate::ip_hygiene::HygieneConfig::default(),
                records: Vec::new(),
                honest_disclaimer: crate::ip_hygiene::HONEST_CORRECTION_DISCLAIMER.to_string(),
            })
        })
    }

    fn ip_hygiene_probe_geo_drift(
        &self,
        _req: IpHygieneProbeGeoDriftRequest,
    ) -> BoxFuture<'_, Result<IpHygieneProbeGeoDriftResult, ConsoleRpcError>> {
        Box::pin(async {
            Ok(IpHygieneProbeGeoDriftResult {
                ok: false,
                available: false,
                status: "unavailable".to_string(),
                drift_detected: None,
                error: Some("ip_hygiene.probe_geo_drift not supported by this backend".to_string()),
                report: None,
                record: None,
            })
        })
    }

    fn ip_hygiene_quarantine(
        &self,
        _req: IpHygieneQuarantineRequest,
    ) -> BoxFuture<'_, Result<IpHygieneRecordResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "ip_hygiene.quarantine not supported by this backend",
            ))
        })
    }

    fn ip_hygiene_release_quarantine(
        &self,
        _req: IpHygieneReleaseRequest,
    ) -> BoxFuture<'_, Result<IpHygieneRecordResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "ip_hygiene.release_quarantine not supported by this backend",
            ))
        })
    }

    fn ip_hygiene_correction_dossier(
        &self,
        req: IpHygieneCorrectionDossierRequest,
    ) -> BoxFuture<'_, Result<IpHygieneCorrectionDossierResult, ConsoleRpcError>> {
        Box::pin(async move {
            let obs = req.observation.unwrap_or_default();
            let dossier = crate::ip_hygiene::generate_correction_dossier(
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
        _req: IpHygieneRecordSubmissionRequest,
    ) -> BoxFuture<'_, Result<IpHygieneRecordResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "ip_hygiene.record_submission not supported by this backend",
            ))
        })
    }

    // ---- Shield & Policy Packs RPCs ----

    fn shield_status(
        &self,
        req: ShieldStatusRequest,
    ) -> BoxFuture<'_, Result<ShieldStatusResult, ConsoleRpcError>> {
        Box::pin(async move {
            let shield = crate::anti_location::AntiLocationShield::default();
            let status = serde_json::to_value(shield.status_snapshot())
                .map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))?;
            Ok(ShieldStatusResult {
                slot_id: req.slot_id,
                status,
                chromium_policy: shield.chromium_anti_location_policy(),
                chromium_launch_flags: shield.chromium_launch_flags(),
            })
        })
    }

    fn shield_set_level(
        &self,
        _req: ShieldSetLevelRequest,
    ) -> BoxFuture<'_, Result<ShieldSetLevelResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "shield.set_level not supported by this backend",
            ))
        })
    }

    fn policy_packs_list(
        &self,
    ) -> BoxFuture<'_, Result<PolicyPacksListResult, ConsoleRpcError>> {
        Box::pin(async {
            Ok(PolicyPacksListResult {
                packs: crate::policy_packs::list_policy_packs(),
            })
        })
    }

    fn policy_packs_apply(
        &self,
        _req: PolicyPacksApplyRequest,
    ) -> BoxFuture<'_, Result<PolicyPacksApplyResult, ConsoleRpcError>> {
        Box::pin(async {
            Err(ConsoleRpcError::helper_rejected(
                "policy_packs.apply not supported by this backend",
            ))
        })
    }

    // ---- Standard console actions ----

    fn handle_standard_action(
        &self,
        session_id: &str,
        action: StandardAction,
    ) -> BoxFuture<'_, Result<StandardActionResult, ConsoleRpcError>>;

    // ---- Restricted `proxy-panel.sock` (ONLY 5 primitives + `claude-guard`) ----

    fn panel_status(&self) -> BoxFuture<'_, PanelStatusResponse>;

    fn panel_set_manual(&self, blocked: bool) -> BoxFuture<'_, PanelStatusResponse>;

    fn panel_list(&self) -> BoxFuture<'_, Result<PanelGroupsResponse, ConsoleRpcError>>;

    fn panel_select(
        &self,
        group: String,
        node: String,
    ) -> BoxFuture<'_, Result<PanelGroupsResponse, ConsoleRpcError>>;

    /// Return current `claude-guard` launcher readiness (`code-status`).
    fn code_status(&self) -> BoxFuture<'_, CodeStatusResponse>;

    /// Called when a protected launcher connects with `code-listen`.
    /// Returning `false` rejects registration (e.g., duplicate PID).
    fn on_code_launcher_connected(&self, pid: u32) -> BoxFuture<'_, bool>;

    /// Called when a `code-listen` launcher disconnects.
    fn on_code_launcher_disconnected(&self, pid: u32) -> BoxFuture<'_, ()>;

    /// Validate a `code-start <launcher_pid>` request from protected worker `peer_pid`.
    /// Returning `Some(status)` (with `status.ok == true`) admits the session and
    /// increments session count; returning `None` refuses and closes silently
    /// (matching `Sources/guard.py::code_channel`).
    fn code_start_check(
        &self,
        peer_pid: u32,
        launcher_pid: u32,
    ) -> BoxFuture<'_, Option<CodeStatusResponse>>;

    /// Called when an admitted `code-start` session closes.
    fn on_code_session_ended(&self, peer_pid: u32) -> BoxFuture<'_, ()>;
}

// ---------------------------------------------------------------------------
// 9. Strict NDJSON v2 Request Parsing (`"v": 2`, `#[serde(deny_unknown_fields)]`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(tag = "action", deny_unknown_fields)]
enum WireConsoleRequest {
    #[serde(rename = "hello")]
    Hello {
        v: u32,
        id: u64,
        #[serde(default)]
        console_version: String,
        #[serde(default)]
        capabilities: Vec<String>,
    },

    // ---- 10 `proxy.*` RPCs ----
    #[serde(rename = "proxy.list")]
    ProxyList {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
    },
    #[serde(rename = "proxy.set_mode")]
    ProxySetMode {
        v: u32,
        id: u64,
        session_id: String,
        expected_generation: u64,
        mode: ProxyMode,
        #[serde(default)]
        acknowledge_experimental: bool,
    },
    #[serde(rename = "proxy.select")]
    ProxySelect {
        v: u32,
        id: u64,
        session_id: String,
        expected_generation: u64,
        group: String,
        node: String,
    },
    #[serde(rename = "proxy.probe_delay")]
    ProxyProbeDelay {
        v: u32,
        id: u64,
        session_id: String,
        node: String,
        #[serde(default)]
        test_url: Option<String>,
    },
    #[serde(rename = "proxy.trust_failover")]
    ProxyTrustFailover {
        v: u32,
        id: u64,
        session_id: String,
        expected_generation: u64,
        expected_digest: String,
    },
    #[serde(rename = "proxy.revoke_failover_trust")]
    ProxyRevokeFailoverTrust {
        v: u32,
        id: u64,
        session_id: String,
        expected_generation: u64,
    },
    #[serde(rename = "proxy.import_preview")]
    ProxyImportPreview {
        v: u32,
        id: u64,
        session_id: String,
        source_kind: ImportSourceKind,
        #[serde(default)]
        content: Option<String>,
        #[serde(default)]
        content_base64: Option<String>,
        #[serde(default)]
        bootstrap_dns: Option<BootstrapDnsChoice>,
        #[serde(default)]
        entry_group: Option<String>,
    },
    #[serde(rename = "proxy.import_commit")]
    ProxyImportCommit {
        v: u32,
        id: u64,
        session_id: String,
        expected_generation: u64,
        preview_token: String,
        expected_digest: String,
    },
    #[serde(rename = "proxy.rollback_info")]
    ProxyRollbackInfo {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
    },
    #[serde(rename = "proxy.rollback")]
    ProxyRollback {
        v: u32,
        id: u64,
        session_id: String,
        expected_generation: u64,
        snapshot_id: String,
        expected_digest: String,
    },
    #[serde(rename = "proxy.cm_import")]
    ProxyCmImport {
        v: u32,
        id: u64,
        session_id: String,
        content: String,
        #[serde(default)]
        expected_generation: Option<u64>,
    },
    #[serde(rename = "proxy.cm_delete")]
    ProxyCmDelete {
        v: u32,
        id: u64,
        session_id: String,
        expected_generation: u64,
    },
    #[serde(rename = "traffic.snapshot")]
    TrafficSnapshot {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        limit: Option<usize>,
    },
    #[serde(rename = "traffic.set_policy")]
    TrafficSetPolicy {
        v: u32,
        id: u64,
        session_id: String,
        policy: crate::intercept::TrafficPolicyConfig,
        #[serde(default)]
        kill_matching_deny: bool,
    },
    #[serde(rename = "traffic.kill_flow")]
    TrafficKillFlow {
        v: u32,
        id: u64,
        session_id: String,
        flow_id: u64,
    },

    // ---- Multi-Slot RPCs ----
    #[serde(rename = "slots.list")]
    SlotsList {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
    },
    #[serde(rename = "slots.create")]
    SlotsCreate {
        v: u32,
        id: u64,
        session_id: String,
        config: crate::slots::SlotConfig,
        #[serde(default)]
        egress_ip: Option<String>,
    },
    #[serde(rename = "slots.update")]
    SlotsUpdate {
        v: u32,
        id: u64,
        session_id: String,
        config: crate::slots::SlotConfig,
        #[serde(default)]
        egress_ip: Option<String>,
    },
    #[serde(rename = "slots.delete")]
    SlotsDelete {
        v: u32,
        id: u64,
        session_id: String,
        slot_id: String,
    },
    #[serde(rename = "slots.start")]
    SlotsStart {
        v: u32,
        id: u64,
        session_id: String,
        slot_id: String,
        #[serde(default)]
        egress_ip: Option<String>,
    },
    #[serde(rename = "slots.stop")]
    SlotsStop {
        v: u32,
        id: u64,
        session_id: String,
        slot_id: String,
        #[serde(default)]
        reason: Option<String>,
    },
    #[serde(rename = "slots.revoke")]
    SlotsRevoke {
        v: u32,
        id: u64,
        session_id: String,
        slot_id: String,
        #[serde(default)]
        reason: Option<String>,
    },
    #[serde(rename = "slots.browser_policy")]
    SlotsBrowserPolicy {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
        slot_id: String,
    },

    // ---- Chains & Residential Nodes RPCs ----
    #[serde(rename = "chain.list")]
    ChainList {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
    },
    #[serde(rename = "chain.import")]
    ChainImport {
        v: u32,
        id: u64,
        session_id: String,
        content: String,
        #[serde(default)]
        merge: bool,
    },
    #[serde(rename = "chain.import_mihomo_yaml")]
    ChainImportMihomoYaml {
        v: u32,
        id: u64,
        session_id: String,
        content: String,
        #[serde(default)]
        merge: bool,
    },
    #[serde(rename = "chain.delete")]
    ChainDelete {
        v: u32,
        id: u64,
        session_id: String,
        #[serde(default)]
        name: Option<String>,
    },
    #[serde(rename = "chain.probe")]
    ChainProbe {
        v: u32,
        id: u64,
        session_id: String,
        name: String,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },

    // ---- Egress Pinning RPCs ----
    #[serde(rename = "egress.pin_get")]
    EgressPinGet {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        slot_id: Option<String>,
    },
    #[serde(rename = "egress.pin_set")]
    EgressPinSet {
        v: u32,
        id: u64,
        session_id: String,
        #[serde(default)]
        slot_id: Option<String>,
        policy: crate::egress_guard::EgressPinPolicy,
    },
    #[serde(rename = "egress.evaluate")]
    EgressEvaluate {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        slot_id: Option<String>,
        #[serde(default)]
        policy: Option<crate::egress_guard::EgressPinPolicy>,
        observation: crate::egress_guard::EgressObservation,
    },

    // ---- IP Hygiene & Geo-Recovery RPCs ----
    #[serde(rename = "ip_hygiene.list")]
    IpHygieneList {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        ip: Option<String>,
    },
    #[serde(rename = "ip_hygiene.probe_geo_drift")]
    IpHygieneProbeGeoDrift {
        v: u32,
        id: u64,
        session_id: String,
        #[serde(default)]
        slot_id: Option<String>,
        #[serde(default)]
        expected_country: Option<String>,
        #[serde(default)]
        proxy_port: Option<u16>,
        #[serde(default)]
        observation: Option<crate::ip_hygiene::HygieneObservation>,
    },
    #[serde(rename = "ip_hygiene.quarantine")]
    IpHygieneQuarantine {
        v: u32,
        id: u64,
        session_id: String,
        ip: String,
        reason: String,
        #[serde(default)]
        cooldown_days: Option<u32>,
    },
    #[serde(rename = "ip_hygiene.release_quarantine")]
    IpHygieneReleaseQuarantine {
        v: u32,
        id: u64,
        session_id: String,
        ip: String,
    },
    #[serde(rename = "ip_hygiene.correction_dossier")]
    IpHygieneCorrectionDossier {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
        ip: String,
        expected_country: String,
        #[serde(default)]
        expected_city: Option<String>,
        #[serde(default)]
        observation: Option<crate::ip_hygiene::HygieneObservation>,
    },
    #[serde(rename = "ip_hygiene.record_submission")]
    IpHygieneRecordSubmission {
        v: u32,
        id: u64,
        session_id: String,
        ip: String,
        provider: String,
        reference_note: String,
    },

    // ---- Shield & Policy Packs RPCs ----
    #[serde(rename = "shield.status")]
    ShieldStatus {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        slot_id: Option<String>,
    },
    #[serde(rename = "shield.set_level")]
    ShieldSetLevel {
        v: u32,
        id: u64,
        session_id: String,
        level: crate::intercept::AntiLocationLevel,
        #[serde(default)]
        slot_id: Option<String>,
    },
    #[serde(rename = "policy_packs.list")]
    PolicyPacksList {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
    },
    #[serde(rename = "policy_packs.apply")]
    PolicyPacksApply {
        v: u32,
        id: u64,
        session_id: String,
        pack_id: String,
        #[serde(default)]
        slot_id: Option<String>,
        #[serde(default)]
        custom_pack: Option<crate::policy_packs::PolicyPackDescriptor>,
    },

    // ---- Standard Console Actions (all mutating actions require `session_id`, §10.2) ----
    #[serde(rename = "authorize")]
    Authorize {
        v: u32,
        id: u64,
        session_id: String,
        #[serde(default)]
        target: Option<String>,
    },
    #[serde(rename = "auto-authorize")]
    AutoAuthorize {
        v: u32,
        id: u64,
        session_id: String,
        #[serde(default)]
        target: Option<String>,
    },
    #[serde(rename = "block")]
    Block {
        v: u32,
        id: u64,
        session_id: String,
    },
    #[serde(rename = "resume")]
    Resume {
        v: u32,
        id: u64,
        session_id: String,
    },
    #[serde(rename = "launch")]
    Launch {
        v: u32,
        id: u64,
        session_id: String,
        target: String,
    },
    #[serde(rename = "setup")]
    Setup {
        v: u32,
        id: u64,
        session_id: String,
    },
    #[serde(rename = "santa")]
    Santa {
        v: u32,
        id: u64,
        session_id: String,
        #[serde(default)]
        target: Option<String>,
    },
    #[serde(rename = "check-updates")]
    CheckUpdates {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
    },
    #[serde(rename = "desktop-check")]
    DesktopCheck {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
    },
    #[serde(rename = "desktop-prepare")]
    DesktopPrepare {
        v: u32,
        id: u64,
        session_id: String,
    },
    #[serde(rename = "desktop-cancel")]
    DesktopCancel {
        v: u32,
        id: u64,
        session_id: String,
    },
    #[serde(rename = "desktop-rollback")]
    DesktopRollback {
        v: u32,
        id: u64,
        session_id: String,
    },
    #[serde(rename = "monitor-apply")]
    MonitorApply {
        v: u32,
        id: u64,
        session_id: String,
    },
    #[serde(rename = "santa-install")]
    SantaInstall {
        v: u32,
        id: u64,
        session_id: String,
    },
    #[serde(rename = "sample-dns")]
    SampleDns {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
    },
    #[serde(rename = "auto-upgrade")]
    AutoUpgrade {
        v: u32,
        id: u64,
        session_id: String,
        target: String,
    },
    #[serde(rename = "update-interval")]
    UpdateInterval {
        v: u32,
        id: u64,
        session_id: String,
        target: String,
    },
    #[serde(rename = "console-ready")]
    ConsoleReady {
        v: u32,
        id: u64,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        target: Option<String>,
    },
    #[serde(rename = "quit")]
    Quit {
        v: u32,
        id: u64,
        session_id: String,
    },
    #[serde(rename = "issue-checks-token")]
    IssueChecksToken {
        v: u32,
        id: u64,
        session_id: String,
        #[serde(default)]
        scope: Option<String>,
    },
}

const KNOWN_CONSOLE_ACTIONS: &[&str] = &[
    "hello",
    "proxy.list",
    "proxy.set_mode",
    "proxy.select",
    "proxy.probe_delay",
    "proxy.trust_failover",
    "proxy.revoke_failover_trust",
    "proxy.import_preview",
    "proxy.import_commit",
    "proxy.rollback_info",
    "proxy.rollback",
    "proxy.cm_import",
    "proxy.cm_delete",
    "traffic.snapshot",
    "traffic.set_policy",
    "traffic.kill_flow",
    "slots.list",
    "slots.create",
    "slots.update",
    "slots.delete",
    "slots.start",
    "slots.stop",
    "slots.revoke",
    "slots.browser_policy",
    "chain.list",
    "chain.import",
    "chain.import_mihomo_yaml",
    "chain.delete",
    "chain.probe",
    "egress.pin_get",
    "egress.pin_set",
    "egress.evaluate",
    "ip_hygiene.list",
    "ip_hygiene.probe_geo_drift",
    "ip_hygiene.quarantine",
    "ip_hygiene.release_quarantine",
    "ip_hygiene.correction_dossier",
    "ip_hygiene.record_submission",
    "shield.status",
    "shield.set_level",
    "policy_packs.list",
    "policy_packs.apply",
    "authorize",
    "auto-authorize",
    "block",
    "resume",
    "launch",
    "setup",
    "santa",
    "check-updates",
    "desktop-check",
    "desktop-prepare",
    "desktop-cancel",
    "desktop-rollback",
    "monitor-apply",
    "santa-install",
    "sample-dns",
    "auto-upgrade",
    "update-interval",
    "console-ready",
    "quit",
    "issue-checks-token",
];

enum ParsedConsoleAction {
    Hello {
        #[allow(dead_code)]
        console_version: String,
        #[allow(dead_code)]
        capabilities: Vec<String>,
    },
    ProxyList,
    ProxySetMode(ProxySetModeRequest),
    ProxySelect(ProxySelectRequest),
    ProxyProbeDelay(ProxyProbeDelayRequest),
    ProxyTrustFailover(ProxyTrustFailoverRequest),
    ProxyRevokeFailoverTrust(ProxyRevokeFailoverRequest),
    ProxyImportPreview(ProxyImportPreviewRequest),
    ProxyImportCommit(ProxyImportCommitRequest),
    ProxyRollbackInfo,
    ProxyRollback(ProxyRollbackRequest),
    ProxyCmImport(ProxyCmImportRequest),
    ProxyCmDelete(ProxyCmDeleteRequest),
    TrafficSnapshot { limit: usize },
    TrafficSetPolicy {
        policy: crate::intercept::TrafficPolicyConfig,
        kill_matching_deny: bool,
    },
    TrafficKillFlow { flow_id: u64 },
    SlotsList,
    SlotsCreate(SlotsCreateRequest),
    SlotsUpdate(SlotsUpdateRequest),
    SlotsDelete { slot_id: String },
    SlotsStart(SlotsStartRequest),
    SlotsStop(SlotsStopRequest),
    SlotsRevoke(SlotsRevokeRequest),
    SlotsBrowserPolicy { slot_id: String },
    ChainList,
    ChainImport(ChainImportRequest),
    ChainImportMihomoYaml(ChainImportRequest),
    ChainDelete(ChainDeleteRequest),
    ChainProbe(ChainProbeRequest),
    EgressPinGet(EgressPinGetRequest),
    EgressPinSet(EgressPinSetRequest),
    EgressEvaluate(EgressEvaluateRequest),
    IpHygieneList(IpHygieneListRequest),
    IpHygieneProbeGeoDrift(IpHygieneProbeGeoDriftRequest),
    IpHygieneQuarantine(IpHygieneQuarantineRequest),
    IpHygieneReleaseQuarantine(IpHygieneReleaseRequest),
    IpHygieneCorrectionDossier(IpHygieneCorrectionDossierRequest),
    IpHygieneRecordSubmission(IpHygieneRecordSubmissionRequest),
    ShieldStatus(ShieldStatusRequest),
    ShieldSetLevel(ShieldSetLevelRequest),
    PolicyPacksList,
    PolicyPacksApply(PolicyPacksApplyRequest),
    Standard(StandardAction),
}

impl ParsedConsoleAction {
    const fn action_name(&self) -> &'static str {
        match self {
            Self::Hello { .. } => "hello",
            Self::ProxyList => "proxy.list",
            Self::ProxySetMode(_) => "proxy.set_mode",
            Self::ProxySelect(_) => "proxy.select",
            Self::ProxyProbeDelay(_) => "proxy.probe_delay",
            Self::ProxyTrustFailover(_) => "proxy.trust_failover",
            Self::ProxyRevokeFailoverTrust(_) => "proxy.revoke_failover_trust",
            Self::ProxyImportPreview(_) => "proxy.import_preview",
            Self::ProxyImportCommit(_) => "proxy.import_commit",
            Self::ProxyRollbackInfo => "proxy.rollback_info",
            Self::ProxyRollback(_) => "proxy.rollback",
            Self::ProxyCmImport(_) => "proxy.cm_import",
            Self::ProxyCmDelete(_) => "proxy.cm_delete",
            Self::TrafficSnapshot { .. } => "traffic.snapshot",
            Self::TrafficSetPolicy { .. } => "traffic.set_policy",
            Self::TrafficKillFlow { .. } => "traffic.kill_flow",
            Self::SlotsList => "slots.list",
            Self::SlotsCreate(_) => "slots.create",
            Self::SlotsUpdate(_) => "slots.update",
            Self::SlotsDelete { .. } => "slots.delete",
            Self::SlotsStart(_) => "slots.start",
            Self::SlotsStop(_) => "slots.stop",
            Self::SlotsRevoke(_) => "slots.revoke",
            Self::SlotsBrowserPolicy { .. } => "slots.browser_policy",
            Self::ChainList => "chain.list",
            Self::ChainImport(_) => "chain.import",
            Self::ChainImportMihomoYaml(_) => "chain.import_mihomo_yaml",
            Self::ChainDelete(_) => "chain.delete",
            Self::ChainProbe(_) => "chain.probe",
            Self::EgressPinGet(_) => "egress.pin_get",
            Self::EgressPinSet(_) => "egress.pin_set",
            Self::EgressEvaluate(_) => "egress.evaluate",
            Self::IpHygieneList(_) => "ip_hygiene.list",
            Self::IpHygieneProbeGeoDrift(_) => "ip_hygiene.probe_geo_drift",
            Self::IpHygieneQuarantine(_) => "ip_hygiene.quarantine",
            Self::IpHygieneReleaseQuarantine(_) => "ip_hygiene.release_quarantine",
            Self::IpHygieneCorrectionDossier(_) => "ip_hygiene.correction_dossier",
            Self::IpHygieneRecordSubmission(_) => "ip_hygiene.record_submission",
            Self::ShieldStatus(_) => "shield.status",
            Self::ShieldSetLevel(_) => "shield.set_level",
            Self::PolicyPacksList => "policy_packs.list",
            Self::PolicyPacksApply(_) => "policy_packs.apply",
            Self::Standard(std_act) => std_act.action_name(),
        }
    }
}

struct ParsedConsoleEnvelope {
    id: u64,
    session_id: Option<String>,
    session_id_required: bool,
    action: ParsedConsoleAction,
}

fn validate_non_empty_identifier(
    label: &str,
    s: &str,
    max_len: usize,
) -> Result<(), ConsoleRpcError> {
    if s.is_empty()
        || s.len() > max_len
        || s.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ConsoleRpcError::invalid_node(format!(
            "invalid {label}: must be non-empty, <= {max_len} bytes, without control chars"
        )));
    }
    Ok(())
}

/// Zero-AST, O(N) top-level JSON envelope prescanner for frames exceeding
/// `MAX_NORMAL_LINE_BYTES` (8 KiB).
///
/// Inspects ONLY depth-1 `"action"` and `"id"` fields without building a
/// `CanonicalValue` or `serde_json::Value` AST, so oversized non-`proxy.import_preview`
/// frames (up to 768 KiB) are rejected immediately with zero large allocations.
fn prescan_oversized_console_envelope(
    bytes: &[u8],
) -> Result<(Option<u64>, Option<String>), ConsoleRpcError> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(ConsoleRpcError::unauthorized("UTF-8 BOM forbidden in NDJSON frame"));
    }
    let len = bytes.len();
    let skip_ws = |mut i: usize| -> usize {
        while i < len && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        i
    };
    let scan_json_string = |start: usize| -> Option<usize> {
        if start >= len || bytes[start] != b'"' {
            return None;
        }
        let mut i = start + 1;
        while i < len {
            match bytes[i] {
                b'\\' => {
                    i += 2;
                }
                b'"' => return Some(i + 1),
                0x00..=0x1f => return None,
                _ => i += 1,
            }
        }
        None
    };

    let mut i = skip_ws(0);
    if i >= len || bytes[i] != b'{' {
        return Err(ConsoleRpcError::frame_too_large(format!(
            "oversized frame ({len} bytes > {MAX_NORMAL_LINE_BYTES} bytes) rejected"
        )));
    }
    i += 1;

    let mut req_id: Option<u64> = None;
    let mut action: Option<String> = None;
    let mut saw_id = false;
    let mut saw_action = false;

    loop {
        i = skip_ws(i);
        if i >= len {
            break;
        }
        if bytes[i] == b'}' {
            break;
        }
        let Some(key_end) = scan_json_string(i) else {
            break;
        };
        let key_slice = &bytes[i + 1..key_end - 1];
        i = skip_ws(key_end);
        if i >= len || bytes[i] != b':' {
            break;
        }
        i = skip_ws(i + 1);
        if i >= len {
            break;
        }

        let val_start = i;
        let val_end = match bytes[i] {
            b'"' => match scan_json_string(i) {
                Some(end) => end,
                None => break,
            },
            b'{' | b'[' => {
                let mut depth = 0usize;
                let mut j = i;
                while j < len {
                    match bytes[j] {
                        b'"' => {
                            let Some(end) = scan_json_string(j) else {
                                return Ok((req_id, action));
                            };
                            j = end;
                            continue;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                j += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                if depth != 0 {
                    break;
                }
                j
            }
            _ => {
                let mut j = i;
                while j < len
                    && !matches!(bytes[j], b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n')
                {
                    j += 1;
                }
                j
            }
        };

        if key_slice == b"id" {
            if saw_id {
                return Err(ConsoleRpcError::unauthorized(
                    "duplicate top-level id field in NDJSON frame",
                ));
            }
            saw_id = true;
            let raw_id = &bytes[val_start..val_end];
            if !raw_id.is_empty() && raw_id.len() <= 20 && raw_id.iter().all(|b| b.is_ascii_digit())
            {
                if let Ok(s) = std::str::from_utf8(raw_id) {
                    req_id = s.parse::<u64>().ok();
                }
            }
        } else if key_slice == b"action" {
            if saw_action {
                return Err(ConsoleRpcError::unauthorized(
                    "duplicate top-level action field in NDJSON frame",
                ));
            }
            saw_action = true;
            if val_end >= val_start + 2
                && bytes[val_start] == b'"'
                && bytes[val_end - 1] == b'"'
            {
                let inner = &bytes[val_start + 1..val_end - 1];
                if !inner.contains(&b'\\') {
                    if let Ok(s) = std::str::from_utf8(inner) {
                        action = Some(sanitize_token_for_error(s));
                    }
                } else if inner.len() <= 128 {
                    if let Ok(decoded) = serde_json::from_slice::<String>(&bytes[val_start..val_end])
                    {
                        action = Some(sanitize_token_for_error(&decoded));
                    }
                }
            }
        }

        i = skip_ws(val_end);
        if i < len && bytes[i] == b',' {
            i += 1;
            continue;
        }
        break;
    }

    Ok((req_id, action))
}

fn sanitize_serde_schema_error(action_str: &str, err: &serde_json::Error, is_proxy_action: bool) -> ConsoleRpcError {
    let raw = err.to_string();
    if raw.contains("missing field `session_id`") {
        return ConsoleRpcError::unauthorized("session_id is required for this command");
    }
    let msg = if raw.contains("unknown field") {
        format!("unknown field rejected in {action_str} payload")
    } else if raw.contains("missing field") {
        format!("missing required field in {action_str} payload")
    } else {
        format!("invalid {action_str} payload schema")
    };
    if is_proxy_action {
        ConsoleRpcError::invalid_node(msg)
    } else {
        ConsoleRpcError::unauthorized(msg)
    }
}

/// Strictly parse and validate a single NDJSON v2 request line, enforcing:
/// - Line cap `<= 8 KiB` for all normal commands and `<= 768 KiB` ONLY for `proxy.import_preview`
///   (checked BEFORE building a full JSON AST on oversized frames).
/// - Zero duplicate JSON keys, zero BOMs, bounded nesting (`parse_strict_json_bytes`).
/// - Strict `"v": 2` and `#[serde(deny_unknown_fields)]`.
/// - Decoded `proxy.import_preview` body `<= 512 KiB`.
fn parse_console_request_line(
    line_bytes: &[u8],
) -> Result<ParsedConsoleEnvelope, (Option<u64>, Option<String>, ConsoleRpcError)> {
    if line_bytes.len() > MAX_IMPORT_PREVIEW_LINE_BYTES {
        return Err((
            None,
            None,
            ConsoleRpcError::frame_too_large(format!(
                "request line {} bytes exceeds maximum {} bytes",
                line_bytes.len(),
                MAX_IMPORT_PREVIEW_LINE_BYTES
            )),
        ));
    }
    if line_bytes.contains(&0) {
        return Err((
            None,
            None,
            ConsoleRpcError::unauthorized("embedded NUL byte forbidden in NDJSON frame"),
        ));
    }

    // Enforce the 8 KiB cap BEFORE building CanonicalValue / serde_json::Value ASTs
    // unless the top-level envelope explicitly targets `proxy.import_preview`.
    if line_bytes.len() > MAX_NORMAL_LINE_BYTES {
        let (pre_id, pre_action) =
            prescan_oversized_console_envelope(line_bytes).map_err(|err| (None, None, err))?;
        if !matches!(
            pre_action.as_deref(),
            Some(
                "proxy.import_preview"
                    | "proxy.cm_import"
                    | "traffic.set_policy"
                    | "chain.import"
                    | "chain.import_mihomo_yaml"
                    | "policy_packs.apply"
            )
        ) {
            return Err((
                pre_id,
                pre_action,
                ConsoleRpcError::frame_too_large(format!(
                    "request line {} bytes exceeds normal limit of {} bytes (768 KiB allowed only for proxy.import_preview)",
                    line_bytes.len(),
                    MAX_NORMAL_LINE_BYTES
                )),
            ));
        }
    }

    // Strict parse rejects BOM, duplicate keys, deep nesting, and trailing tokens.
    let canonical = match parse_strict_json_bytes(line_bytes) {
        Ok(c) => c,
        Err(_) => {
            if line_bytes.len() > MAX_NORMAL_LINE_BYTES {
                return Err((
                    None,
                    None,
                    ConsoleRpcError::frame_too_large(format!(
                        "oversized frame ({} bytes > {} bytes) rejected",
                        line_bytes.len(),
                        MAX_NORMAL_LINE_BYTES
                    )),
                ));
            }
            return Err((
                None,
                None,
                ConsoleRpcError::unauthorized("invalid NDJSON v2 request syntax"),
            ));
        }
    };

    let val = canonical.to_json_value().map_err(|_| {
        (
            None,
            None,
            ConsoleRpcError::unauthorized("invalid JSON value in NDJSON v2 request"),
        )
    })?;

    let obj = val.as_object().ok_or_else(|| {
        (
            None,
            None,
            ConsoleRpcError::unauthorized("NDJSON v2 request must be a JSON object"),
        )
    })?;

    let req_id = obj.get("id").and_then(Value::as_u64);
    let raw_action_name = obj.get("action").and_then(Value::as_str);
    let safe_action_name = raw_action_name.map(sanitize_token_for_error);

    // Enforce two-tier line cap BEFORE accepting any non-import_preview command.
    if line_bytes.len() > MAX_NORMAL_LINE_BYTES
        && !matches!(
            raw_action_name,
            Some(
                "proxy.import_preview"
                    | "proxy.cm_import"
                    | "traffic.set_policy"
                    | "chain.import"
                    | "chain.import_mihomo_yaml"
                    | "policy_packs.apply"
            )
        )
    {
        return Err((
            req_id,
            safe_action_name,
            ConsoleRpcError::frame_too_large(format!(
                "request line {} bytes exceeds normal limit of {} bytes (768 KiB allowed only for proxy.import_preview)",
                line_bytes.len(),
                MAX_NORMAL_LINE_BYTES
            )),
        ));
    }

    // Enforce strict `"v": 2`.
    match obj.get("v").and_then(Value::as_u64) {
        Some(v) if v == CONSOLE_PROTOCOL_VERSION as u64 => {}
        _ => {
            return Err((
                req_id,
                safe_action_name,
                ConsoleRpcError::unauthorized("protocol version must be v=2"),
            ));
        }
    }

    // Enforce explicit known action before strict struct deserialization so
    // unknown actions always map cleanly to `E_UNKNOWN_ACTION`.
    let action_str: &'static str = match raw_action_name {
        Some(a) => match KNOWN_CONSOLE_ACTIONS.iter().copied().find(|&k| k == a) {
            Some(known) => known,
            None => {
                let safe = sanitize_token_for_error(a);
                return Err((req_id, Some(safe.clone()), ConsoleRpcError::unknown_action(&safe)));
            }
        },
        None => {
            return Err((
                req_id,
                None,
                ConsoleRpcError::unknown_action("<missing>"),
            ));
        }
    };

    let is_proxy_action = matches!(
        action_str,
        "proxy.set_mode"
            | "proxy.select"
            | "proxy.probe_delay"
            | "proxy.trust_failover"
            | "proxy.revoke_failover_trust"
            | "proxy.import_preview"
            | "proxy.import_commit"
            | "proxy.rollback"
            | "proxy.cm_import"
            | "proxy.cm_delete"
            | "traffic.set_policy"
            | "traffic.kill_flow"
            | "slots.create"
            | "slots.update"
            | "slots.delete"
            | "slots.start"
            | "slots.stop"
            | "slots.revoke"
            | "slots.browser_policy"
            | "chain.import"
            | "chain.import_mihomo_yaml"
            | "chain.delete"
            | "chain.probe"
            | "egress.pin_get"
            | "egress.pin_set"
            | "egress.evaluate"
            | "ip_hygiene.list"
            | "ip_hygiene.probe_geo_drift"
            | "ip_hygiene.quarantine"
            | "ip_hygiene.release_quarantine"
            | "ip_hygiene.correction_dossier"
            | "ip_hygiene.record_submission"
            | "shield.status"
            | "shield.set_level"
            | "policy_packs.apply"
    );
    let wire: WireConsoleRequest = serde_json::from_value(val).map_err(|e| {
        let err = sanitize_serde_schema_error(action_str, &e, is_proxy_action);
        (req_id, safe_action_name.clone(), err)
    })?;

    convert_wire_request(wire).map_err(|err| (req_id, safe_action_name, err))
}

fn convert_wire_request(wire: WireConsoleRequest) -> Result<ParsedConsoleEnvelope, ConsoleRpcError> {
    match wire {
        WireConsoleRequest::Hello {
            v,
            id,
            console_version,
            capabilities,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: None,
                session_id_required: false,
                action: ParsedConsoleAction::Hello {
                    console_version,
                    capabilities,
                },
            })
        }
        WireConsoleRequest::ProxyList { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::ProxyList,
            })
        }
        WireConsoleRequest::ProxySetMode {
            v,
            id,
            session_id,
            expected_generation,
            mode,
            acknowledge_experimental,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if mode == ProxyMode::BuiltinAppOnly && !acknowledge_experimental {
                return Err(ConsoleRpcError::unauthorized(
                    "switching to builtin_app_only requires acknowledge_experimental=true",
                ));
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ProxySetMode(ProxySetModeRequest {
                    expected_generation,
                    mode,
                    acknowledge_experimental,
                }),
            })
        }
        WireConsoleRequest::ProxySelect {
            v,
            id,
            session_id,
            expected_generation,
            group,
            node,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            validate_non_empty_identifier("group", &group, MAX_NODE_OR_GROUP_NAME_BYTES)?;
            validate_non_empty_identifier("node", &node, MAX_NODE_OR_GROUP_NAME_BYTES)?;
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ProxySelect(ProxySelectRequest {
                    expected_generation,
                    group,
                    node,
                }),
            })
        }
        WireConsoleRequest::ProxyProbeDelay {
            v,
            id,
            session_id,
            node,
            test_url,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            validate_non_empty_identifier("node", &node, MAX_NODE_OR_GROUP_NAME_BYTES)?;
            if let Some(ref url) = test_url {
                if !TEST_URLS.contains(&url.as_str()) {
                    return Err(ConsoleRpcError::invalid_node(
                        "delay probe test_url is not in the fixed server TEST_URLS allowlist",
                    ));
                }
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ProxyProbeDelay(ProxyProbeDelayRequest {
                    node,
                    test_url,
                }),
            })
        }
        WireConsoleRequest::ProxyTrustFailover {
            v,
            id,
            session_id,
            expected_generation,
            expected_digest,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if !is_valid_sha256_hex(&expected_digest) {
                return Err(ConsoleRpcError::digest_mismatch(
                    "expected_digest must be a 64-character lowercase SHA-256 hex string",
                ));
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ProxyTrustFailover(ProxyTrustFailoverRequest {
                    expected_generation,
                    expected_digest,
                }),
            })
        }
        WireConsoleRequest::ProxyRevokeFailoverTrust {
            v,
            id,
            session_id,
            expected_generation,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ProxyRevokeFailoverTrust(
                    ProxyRevokeFailoverRequest {
                        expected_generation,
                    },
                ),
            })
        }
        WireConsoleRequest::ProxyImportPreview {
            v,
            id,
            session_id,
            source_kind,
            content,
            content_base64,
            bootstrap_dns,
            entry_group,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if content.is_some() && content_base64.is_some() {
                return Err(ConsoleRpcError::invalid_node(
                    "specify at most one of 'content' or 'content_base64'",
                ));
            }
            let raw_bytes = if let Some(text) = content {
                let bytes = text.into_bytes();
                if bytes.len() > MAX_IMPORT_INPUT_BYTES {
                    return Err(ConsoleRpcError::frame_too_large(format!(
                        "decoded import payload {} bytes exceeds {} byte limit",
                        bytes.len(),
                        MAX_IMPORT_INPUT_BYTES
                    )));
                }
                Some(bytes)
            } else if let Some(mut b64) = content_base64 {
                // Reject obviously oversized base64 before decoding.
                if b64.len() > ((MAX_IMPORT_INPUT_BYTES + 2) / 3) * 4 + 4 {
                    crate::layer2::volatile_zeroize_string(&mut b64);
                    return Err(ConsoleRpcError::frame_too_large(
                        "base64 import payload exceeds 512 KiB decoded limit",
                    ));
                }
                let decoded_res = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes());
                crate::layer2::volatile_zeroize_string(&mut b64);
                let mut decoded = decoded_res.map_err(|_| {
                    ConsoleRpcError::invalid_node("invalid base64 in content_base64")
                })?;
                if decoded.len() > MAX_IMPORT_INPUT_BYTES {
                    let len = decoded.len();
                    crate::layer2::volatile_zeroize_vec(&mut decoded);
                    return Err(ConsoleRpcError::frame_too_large(format!(
                        "decoded import payload {} bytes exceeds {} byte limit",
                        len, MAX_IMPORT_INPUT_BYTES
                    )));
                }
                Some(decoded)
            } else {
                if source_kind != ImportSourceKind::VergeOneShot {
                    return Err(ConsoleRpcError::invalid_node(
                        "content or content_base64 is required for local_yaml and node_uris imports",
                    ));
                }
                None
            };

            if let Some(ref eg) = entry_group {
                validate_non_empty_identifier("entry_group", eg, MAX_NODE_OR_GROUP_NAME_BYTES)?;
            }

            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ProxyImportPreview(ProxyImportPreviewRequest::new(
                    source_kind,
                    raw_bytes,
                    bootstrap_dns,
                    entry_group,
                )),
            })
        }
        WireConsoleRequest::ProxyImportCommit {
            v,
            id,
            session_id,
            expected_generation,
            preview_token,
            expected_digest,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if preview_token.is_empty()
                || preview_token.len() > MAX_PREVIEW_TOKEN_BYTES
                || preview_token.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            {
                return Err(ConsoleRpcError::preview_expired(
                    "invalid or empty preview_token",
                ));
            }
            if !is_valid_sha256_hex(&expected_digest) {
                return Err(ConsoleRpcError::digest_mismatch(
                    "expected_digest must be a 64-character lowercase SHA-256 hex string",
                ));
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ProxyImportCommit(ProxyImportCommitRequest {
                    expected_generation,
                    preview_token,
                    expected_digest,
                }),
            })
        }
        WireConsoleRequest::ProxyRollbackInfo { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::ProxyRollbackInfo,
            })
        }
        WireConsoleRequest::ProxyRollback {
            v,
            id,
            session_id,
            expected_generation,
            snapshot_id,
            expected_digest,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            validate_non_empty_identifier("snapshot_id", &snapshot_id, MAX_SNAPSHOT_ID_BYTES)?;
            if !is_valid_sha256_hex(&expected_digest) {
                return Err(ConsoleRpcError::digest_mismatch(
                    "expected_digest must be a 64-character lowercase SHA-256 hex string",
                ));
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ProxyRollback(ProxyRollbackRequest {
                    expected_generation,
                    snapshot_id,
                    expected_digest,
                }),
            })
        }
        WireConsoleRequest::ProxyCmImport {
            v,
            id,
            session_id,
            content,
            expected_generation,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if content.len() > MAX_IMPORT_INPUT_BYTES {
                return Err(ConsoleRpcError::frame_too_large(format!(
                    "cm_import payload {} bytes exceeds {} byte limit",
                    content.len(),
                    MAX_IMPORT_INPUT_BYTES
                )));
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ProxyCmImport(
                    ProxyCmImportRequest::new_with_generation(content, expected_generation),
                ),
            })
        }
        WireConsoleRequest::ProxyCmDelete {
            v,
            id,
            session_id,
            expected_generation,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ProxyCmDelete(ProxyCmDeleteRequest {
                    expected_generation,
                }),
            })
        }
        WireConsoleRequest::TrafficSnapshot {
            v,
            id,
            session_id,
            limit,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::TrafficSnapshot {
                    limit: limit.unwrap_or(crate::intercept::DEFAULT_SNAPSHOT_LIMIT),
                },
            })
        }
        WireConsoleRequest::TrafficSetPolicy {
            v,
            id,
            session_id,
            policy,
            kill_matching_deny,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if let Err(err) = policy.validate() {
                return Err(ConsoleRpcError::invalid_node(err));
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::TrafficSetPolicy {
                    policy,
                    kill_matching_deny,
                },
            })
        }
        WireConsoleRequest::TrafficKillFlow {
            v,
            id,
            session_id,
            flow_id,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::TrafficKillFlow { flow_id },
            })
        }

        // ---- Multi-Slot RPCs ----
        WireConsoleRequest::SlotsList { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::SlotsList,
            })
        }
        WireConsoleRequest::SlotsCreate {
            v,
            id,
            session_id,
            config,
            egress_ip,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            config.validate().map_err(ConsoleRpcError::invalid_node)?;
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::SlotsCreate(SlotsCreateRequest { config, egress_ip }),
            })
        }
        WireConsoleRequest::SlotsUpdate {
            v,
            id,
            session_id,
            config,
            egress_ip,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            config.validate().map_err(ConsoleRpcError::invalid_node)?;
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::SlotsUpdate(SlotsUpdateRequest { config, egress_ip }),
            })
        }
        WireConsoleRequest::SlotsDelete {
            v,
            id,
            session_id,
            slot_id,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            crate::os_isolation::validate_slot_id_slug(&slot_id)
                .map_err(ConsoleRpcError::invalid_node)?;
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::SlotsDelete { slot_id },
            })
        }
        WireConsoleRequest::SlotsStart {
            v,
            id,
            session_id,
            slot_id,
            egress_ip,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            crate::os_isolation::validate_slot_id_slug(&slot_id)
                .map_err(ConsoleRpcError::invalid_node)?;
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::SlotsStart(SlotsStartRequest { slot_id, egress_ip }),
            })
        }
        WireConsoleRequest::SlotsStop {
            v,
            id,
            session_id,
            slot_id,
            reason,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            crate::os_isolation::validate_slot_id_slug(&slot_id)
                .map_err(ConsoleRpcError::invalid_node)?;
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::SlotsStop(SlotsStopRequest { slot_id, reason }),
            })
        }
        WireConsoleRequest::SlotsRevoke {
            v,
            id,
            session_id,
            slot_id,
            reason,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            crate::os_isolation::validate_slot_id_slug(&slot_id)
                .map_err(ConsoleRpcError::invalid_node)?;
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::SlotsRevoke(SlotsRevokeRequest { slot_id, reason }),
            })
        }
        WireConsoleRequest::SlotsBrowserPolicy {
            v,
            id,
            session_id,
            slot_id,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            crate::os_isolation::validate_slot_id_slug(&slot_id)
                .map_err(ConsoleRpcError::invalid_node)?;
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::SlotsBrowserPolicy { slot_id },
            })
        }

        // ---- Chains & Residential Nodes RPCs ----
        WireConsoleRequest::ChainList { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::ChainList,
            })
        }
        WireConsoleRequest::ChainImport {
            v,
            id,
            session_id,
            content,
            merge,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            let req = ChainImportRequest::new(content, merge);
            if req.content().len() > MAX_IMPORT_INPUT_BYTES {
                return Err(ConsoleRpcError::frame_too_large(format!(
                    "chain.import payload {} bytes exceeds {} byte limit",
                    req.content().len(),
                    MAX_IMPORT_INPUT_BYTES
                )));
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ChainImport(req),
            })
        }
        WireConsoleRequest::ChainImportMihomoYaml {
            v,
            id,
            session_id,
            content,
            merge,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            let req = ChainImportRequest::new(content, merge);
            if req.content().len() > MAX_IMPORT_INPUT_BYTES {
                return Err(ConsoleRpcError::frame_too_large(format!(
                    "chain.import_mihomo_yaml payload {} bytes exceeds {} byte limit",
                    req.content().len(),
                    MAX_IMPORT_INPUT_BYTES
                )));
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ChainImportMihomoYaml(req),
            })
        }
        WireConsoleRequest::ChainDelete {
            v,
            id,
            session_id,
            name,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if let Some(ref n) = name {
                validate_non_empty_identifier("name", n, 128)?;
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ChainDelete(ChainDeleteRequest { name }),
            })
        }
        WireConsoleRequest::ChainProbe {
            v,
            id,
            session_id,
            name,
            timeout_ms,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            validate_non_empty_identifier("name", &name, 128)?;
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ChainProbe(ChainProbeRequest { name, timeout_ms }),
            })
        }

        // ---- Egress Pinning RPCs ----
        WireConsoleRequest::EgressPinGet {
            v,
            id,
            session_id,
            slot_id,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if let Some(ref s) = slot_id {
                crate::os_isolation::validate_slot_id_slug(s)
                    .map_err(ConsoleRpcError::invalid_node)?;
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::EgressPinGet(EgressPinGetRequest { slot_id }),
            })
        }
        WireConsoleRequest::EgressPinSet {
            v,
            id,
            session_id,
            slot_id,
            policy,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if let Some(ref s) = slot_id {
                crate::os_isolation::validate_slot_id_slug(s)
                    .map_err(ConsoleRpcError::invalid_node)?;
            }
            policy
                .validate()
                .map_err(|e| ConsoleRpcError::invalid_node(e.to_string()))?;
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::EgressPinSet(EgressPinSetRequest { slot_id, policy }),
            })
        }
        WireConsoleRequest::EgressEvaluate {
            v,
            id,
            session_id,
            slot_id,
            policy,
            observation,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if let Some(ref s) = slot_id {
                crate::os_isolation::validate_slot_id_slug(s)
                    .map_err(ConsoleRpcError::invalid_node)?;
            }
            if let Some(ref p) = policy {
                p.validate()
                    .map_err(|e| ConsoleRpcError::invalid_node(e.to_string()))?;
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::EgressEvaluate(EgressEvaluateRequest {
                    slot_id,
                    policy,
                    observation,
                }),
            })
        }

        // ---- IP Hygiene & Geo-Recovery RPCs ----
        WireConsoleRequest::IpHygieneList {
            v,
            id,
            session_id,
            ip,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::IpHygieneList(IpHygieneListRequest { ip }),
            })
        }
        WireConsoleRequest::IpHygieneProbeGeoDrift {
            v,
            id,
            session_id,
            slot_id,
            expected_country,
            proxy_port,
            observation,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if let Some(ref s) = slot_id {
                crate::os_isolation::validate_slot_id_slug(s)
                    .map_err(ConsoleRpcError::invalid_node)?;
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::IpHygieneProbeGeoDrift(
                    IpHygieneProbeGeoDriftRequest {
                        slot_id,
                        expected_country,
                        proxy_port,
                        observation,
                    },
                ),
            })
        }
        WireConsoleRequest::IpHygieneQuarantine {
            v,
            id,
            session_id,
            ip,
            reason,
            cooldown_days,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::IpHygieneQuarantine(IpHygieneQuarantineRequest {
                    ip,
                    reason,
                    cooldown_days,
                }),
            })
        }
        WireConsoleRequest::IpHygieneReleaseQuarantine {
            v,
            id,
            session_id,
            ip,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::IpHygieneReleaseQuarantine(
                    IpHygieneReleaseRequest { ip },
                ),
            })
        }
        WireConsoleRequest::IpHygieneCorrectionDossier {
            v,
            id,
            session_id,
            ip,
            expected_country,
            expected_city,
            observation,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::IpHygieneCorrectionDossier(
                    IpHygieneCorrectionDossierRequest {
                        ip,
                        expected_country,
                        expected_city,
                        observation,
                    },
                ),
            })
        }
        WireConsoleRequest::IpHygieneRecordSubmission {
            v,
            id,
            session_id,
            ip,
            provider,
            reference_note,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::IpHygieneRecordSubmission(
                    IpHygieneRecordSubmissionRequest {
                        ip,
                        provider,
                        reference_note,
                    },
                ),
            })
        }

        // ---- Shield & Policy Packs RPCs ----
        WireConsoleRequest::ShieldStatus {
            v,
            id,
            session_id,
            slot_id,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if let Some(ref s) = slot_id {
                crate::os_isolation::validate_slot_id_slug(s)
                    .map_err(ConsoleRpcError::invalid_node)?;
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::ShieldStatus(ShieldStatusRequest { slot_id }),
            })
        }
        WireConsoleRequest::ShieldSetLevel {
            v,
            id,
            session_id,
            level,
            slot_id,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            if let Some(ref s) = slot_id {
                crate::os_isolation::validate_slot_id_slug(s)
                    .map_err(ConsoleRpcError::invalid_node)?;
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::ShieldSetLevel(ShieldSetLevelRequest {
                    level,
                    slot_id,
                }),
            })
        }
        WireConsoleRequest::PolicyPacksList { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::PolicyPacksList,
            })
        }
        WireConsoleRequest::PolicyPacksApply {
            v,
            id,
            session_id,
            pack_id,
            slot_id,
            custom_pack,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            validate_non_empty_identifier("pack_id", &pack_id, 64)?;
            if let Some(ref s) = slot_id {
                crate::os_isolation::validate_slot_id_slug(s)
                    .map_err(ConsoleRpcError::invalid_node)?;
            }
            if let Some(ref cp) = custom_pack {
                cp.validate().map_err(ConsoleRpcError::invalid_node)?;
            }
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::PolicyPacksApply(PolicyPacksApplyRequest {
                    pack_id,
                    slot_id,
                    custom_pack,
                }),
            })
        }

        // ---- Standard Actions (mutating actions require verified session_id) ----
        WireConsoleRequest::Authorize {
            v,
            id,
            session_id,
            target,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::Authorize { target }),
            })
        }
        WireConsoleRequest::AutoAuthorize {
            v,
            id,
            session_id,
            target,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::AutoAuthorize { target }),
            })
        }
        WireConsoleRequest::Block { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::Block),
            })
        }
        WireConsoleRequest::Resume { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::Resume),
            })
        }
        WireConsoleRequest::Launch {
            v,
            id,
            session_id,
            target,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            validate_non_empty_identifier("target", &target, 64)?;
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::Launch { target }),
            })
        }
        WireConsoleRequest::Setup { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::Setup),
            })
        }
        WireConsoleRequest::Santa {
            v,
            id,
            session_id,
            target,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::Santa { target }),
            })
        }
        WireConsoleRequest::CheckUpdates { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::Standard(StandardAction::CheckUpdates),
            })
        }
        WireConsoleRequest::DesktopCheck { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::Standard(StandardAction::DesktopCheck),
            })
        }
        WireConsoleRequest::DesktopPrepare { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::DesktopPrepare),
            })
        }
        WireConsoleRequest::DesktopCancel { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::DesktopCancel),
            })
        }
        WireConsoleRequest::DesktopRollback { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::DesktopRollback),
            })
        }
        WireConsoleRequest::MonitorApply { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::MonitorApply),
            })
        }
        WireConsoleRequest::SantaInstall { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::SantaInstall),
            })
        }
        WireConsoleRequest::SampleDns { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::Standard(StandardAction::SampleDns),
            })
        }
        WireConsoleRequest::AutoUpgrade {
            v,
            id,
            session_id,
            target,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            let enabled = match target.as_str() {
                "on" => true,
                "off" => false,
                _ => {
                    return Err(ConsoleRpcError::invalid_node(
                        "auto-upgrade target must be \"on\" or \"off\"",
                    ));
                }
            };
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::AutoUpgrade { enabled }),
            })
        }
        WireConsoleRequest::UpdateInterval {
            v,
            id,
            session_id,
            target,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            validate_non_empty_identifier("target", &target, 32)?;
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::UpdateInterval { target }),
            })
        }
        WireConsoleRequest::ConsoleReady {
            v,
            id,
            session_id,
            target,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id,
                session_id_required: false,
                action: ParsedConsoleAction::Standard(StandardAction::ConsoleReady { target }),
            })
        }
        WireConsoleRequest::Quit { v, id, session_id } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::Quit),
            })
        }
        WireConsoleRequest::IssueChecksToken {
            v,
            id,
            session_id,
            scope,
        } => {
            debug_assert_eq!(v, CONSOLE_PROTOCOL_VERSION);
            Ok(ParsedConsoleEnvelope {
                id,
                session_id: Some(session_id),
                session_id_required: true,
                action: ParsedConsoleAction::Standard(StandardAction::IssueChecksToken { scope }),
            })
        }
    }
}

// ---------------------------------------------------------------------------
// 10. Outbound NDJSON v2 Events & Serializer Helpers
// ---------------------------------------------------------------------------

/// Outbound server-to-console NDJSON v2 event frames.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event")]
pub enum ConsoleEvent {
    #[serde(rename = "attached")]
    Attached {
        v: u32,
        id: u64,
        protocol: u32,
        session_id: String,
        gateway_version: String,
        gateway_pid: u32,
        experimental_builtin_allowed: bool,
        dns_capture_verified: bool,
    },
    #[serde(rename = "reply")]
    Reply {
        v: u32,
        id: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        action: Option<String>,
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        data: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<ConsoleErrorCode>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u64>,
    },
    #[serde(rename = "status")]
    Status {
        v: u32,
        #[serde(flatten)]
        status: Box<GatewayStatusEvent>,
    },
    #[serde(rename = "info")]
    Info {
        v: u32,
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        authorized: Option<bool>,
    },
    #[serde(rename = "error")]
    Error {
        v: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<ConsoleErrorCode>,
        message: String,
    },
    #[serde(rename = "setup")]
    Setup { v: u32, report: Option<Value> },
    #[serde(rename = "replace")]
    Replace { v: u32, version: String },
    #[serde(rename = "fatal")]
    Fatal { v: u32, message: String },
}

impl ConsoleEvent {
    pub fn reply_ok(id: u64, action: &str, data: Value) -> Self {
        Self::Reply {
            v: CONSOLE_PROTOCOL_VERSION,
            id,
            action: Some(action.to_string()),
            ok: true,
            data: Some(data),
            code: None,
            error: None,
            retry_after_ms: None,
        }
    }

    pub fn reply_err(id: u64, action: Option<String>, err: ConsoleRpcError) -> Self {
        Self::Reply {
            v: CONSOLE_PROTOCOL_VERSION,
            id,
            action,
            ok: false,
            data: None,
            code: Some(err.code),
            error: Some(err.message),
            retry_after_ms: err.retry_after_ms,
        }
    }

    pub fn status(status: GatewayStatusEvent) -> Self {
        Self::Status {
            v: CONSOLE_PROTOCOL_VERSION,
            status: Box::new(status),
        }
    }

    pub fn info(message: impl Into<String>, authorized: Option<bool>) -> Self {
        Self::Info {
            v: CONSOLE_PROTOCOL_VERSION,
            message: message.into(),
            authorized,
        }
    }

    pub fn error(code: Option<ConsoleErrorCode>, message: impl Into<String>) -> Self {
        Self::Error {
            v: CONSOLE_PROTOCOL_VERSION,
            code,
            message: message.into(),
        }
    }
}

/// Serialize a [`ConsoleEvent`] to a compact NDJSON v2 line terminated by `\n`,
/// enforcing the `<= 256 KiB` server broadcast cap.
pub fn serialize_console_event_line(event: &ConsoleEvent) -> Result<Vec<u8>, ConsoleError> {
    let mut bytes = serde_json::to_vec(event)
        .map_err(|e| ConsoleError::Io(format!("failed to serialize console event: {e}")))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_BROADCAST_LINE_BYTES {
        return Err(ConsoleError::BroadcastTooLarge {
            len: bytes.len(),
            max: MAX_BROADCAST_LINE_BYTES,
        });
    }
    Ok(bytes)
}

/// Serialize a lightweight 500ms [`GatewayStatusEvent`] (`event: "status"`, `v: 2`)
/// into a compact NDJSON line capped at `<= 256 KiB`.
pub fn serialize_status_line(status: &GatewayStatusEvent) -> Result<Vec<u8>, ConsoleError> {
    let event = ConsoleEvent::Status {
        v: CONSOLE_PROTOCOL_VERSION,
        status: Box::new(status.clone()),
    };
    serialize_console_event_line(&event)
}

// ---------------------------------------------------------------------------
// 11. Bounded Line Reader (Prevents Unbounded Memory Allocation)
// ---------------------------------------------------------------------------

enum BoundedLine {
    Line(Vec<u8>),
    Eof,
    TooLong,
}

async fn wait_watch_true(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn read_bounded_line(
    reader: &mut BufReader<OwnedReadHalf>,
    max_bytes: usize,
) -> io::Result<BoundedLine> {
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            return Ok(BoundedLine::Line(buf));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let need = buf.len().saturating_add(nl_pos);
            if need > max_bytes {
                reader.consume(nl_pos + 1);
                return Ok(BoundedLine::TooLong);
            }
            buf.extend_from_slice(&available[..nl_pos]);
            reader.consume(nl_pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(BoundedLine::Line(buf));
        }

        let chunk_len = available.len();
        if buf.len().saturating_add(chunk_len) > max_bytes {
            reader.consume(chunk_len);
            return Ok(BoundedLine::TooLong);
        }
        buf.extend_from_slice(available);
        reader.consume(chunk_len);
    }
}

// ---------------------------------------------------------------------------
// 12. `console-v2.sock` Server (Max 4 Clients, 256 KiB Drop-on-Slow, 64 Queue)
// ---------------------------------------------------------------------------

/// Configuration for [`ConsoleServer`].
#[derive(Debug, Clone)]
pub struct ConsoleServerConfig {
    pub peer_policy: ConsolePeerPolicy,
    pub max_clients: usize,
    pub write_buffer_limit: usize,
    pub command_queue_capacity: usize,
    pub status_broadcast_interval: Duration,
    pub startup_idle_timeout: Option<Duration>,
    /// Optional explicit clock (`CLOCK_MONOTONIC` in production).
    pub clock: Arc<dyn Clock>,
}

impl ConsoleServerConfig {
    /// Strict production defaults (`ClashForClaude` sibling pin, 4 clients,
    /// 256 KiB write buffer, 64 command queue, 500ms status, 20s startup timeout).
    pub fn production() -> Result<Self, ConsoleError> {
        Ok(Self {
            peer_policy: ConsolePeerPolicy::production()?,
            max_clients: MAX_CONSOLE_CLIENTS,
            write_buffer_limit: CONSOLE_WRITE_BUFFER_LIMIT,
            command_queue_capacity: CONSOLE_COMMAND_QUEUE_CAPACITY,
            status_broadcast_interval: STATUS_BROADCAST_INTERVAL,
            startup_idle_timeout: Some(CONSOLE_STARTUP_IDLE_TIMEOUT),
            clock: Arc::new(SystemMonotonicClock::new()),
        })
    }

    /// Standalone portable loopback configuration (`cm-core-serve`): enforces
    /// real Darwin `getpeereid` (`uid == self`, `gid == self`, `gid != 60000 + uid`),
    /// `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`, and explicit `proc_pidpath` allowlist
    /// without requiring `/Applications/Clash Monitor.app` code signature pinning.
    pub fn for_portable(allowed_executables: Vec<PathBuf>) -> Self {
        Self {
            peer_policy: ConsolePeerPolicy::with_allowlist(
                current_uid(),
                current_gid(),
                allowed_executables,
            ),
            max_clients: MAX_CONSOLE_CLIENTS,
            write_buffer_limit: CONSOLE_WRITE_BUFFER_LIMIT,
            command_queue_capacity: CONSOLE_COMMAND_QUEUE_CAPACITY,
            status_broadcast_interval: STATUS_BROADCAST_INTERVAL,
            startup_idle_timeout: None,
            clock: Arc::new(SystemMonotonicClock::new()),
        }
    }

    /// Test-friendly configuration pinning the current test binary with real
    /// Darwin `getpeereid` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN` + `proc_pidpath`.
    pub fn for_tests() -> Result<Self, ConsoleError> {
        Ok(Self {
            peer_policy: ConsolePeerPolicy::allow_current_process_for_tests()?,
            max_clients: MAX_CONSOLE_CLIENTS,
            write_buffer_limit: CONSOLE_WRITE_BUFFER_LIMIT,
            command_queue_capacity: CONSOLE_COMMAND_QUEUE_CAPACITY,
            status_broadcast_interval: STATUS_BROADCAST_INTERVAL,
            startup_idle_timeout: None,
            clock: Arc::new(SystemMonotonicClock::new()),
        })
    }
}

/// Terminal stop reason reported by [`ConsoleServerHandle::subscribe_stop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleStopReason {
    QuitRequested,
    IdleStartupTimeout,
    Shutdown,
    AcceptFailed(String),
}

struct ClientSink {
    id: u64,
    tx: mpsc::UnboundedSender<Arc<[u8]>>,
    queued_bytes: Arc<AtomicUsize>,
    write_limit: usize,
    closed: Arc<AtomicBool>,
    cancel_tx: watch::Sender<bool>,
}

impl ClientSink {
    /// Enqueue `frame` without blocking. If adding `frame.len()` exceeds the
    /// per-client 256 KiB write buffer cap, immediately mark the slow client
    /// closed, fire cancellation, and return `false`.
    fn try_send(&self, frame: Arc<[u8]>) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let add = frame.len();
        let mut cur = self.queued_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(add) else {
                self.drop_slow();
                return false;
            };
            if next > self.write_limit {
                self.drop_slow();
                return false;
            }
            match self.queued_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => {
                    if self.closed.load(Ordering::Acquire) {
                        return false;
                    }
                    cur = observed;
                }
            }
        }

        if self.tx.send(frame).is_err() {
            self.queued_bytes.fetch_sub(add, Ordering::AcqRel);
            self.drop_slow();
            return false;
        }
        true
    }

    fn drop_slow(&self) {
        self.closed.store(true, Ordering::Release);
        // Always notify the reader/writer cancellation watch even if `closed`
        // was already set by writer exit so `client_sem` permits can never leak.
        let _ = self.cancel_tx.send(true);
    }
}

struct ConsoleRegistry {
    clients: Mutex<HashMap<u64, Arc<ClientSink>>>,
    ever_connected: AtomicBool,
    next_client_id: AtomicU64,
}

impl ConsoleRegistry {
    fn new() -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
            ever_connected: AtomicBool::new(false),
            next_client_id: AtomicU64::new(1),
        }
    }

    fn alloc_id(&self) -> u64 {
        self.next_client_id.fetch_add(1, Ordering::Relaxed)
    }

    fn register(&self, sink: Arc<ClientSink>) {
        self.ever_connected.store(true, Ordering::Release);
        let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(sink.id, sink);
    }

    fn unregister(&self, id: u64) {
        let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sink) = guard.remove(&id) {
            sink.drop_slow();
        }
    }

    fn detach(&self, id: u64) {
        let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&id);
    }

    fn get(&self, id: u64) -> Option<Arc<ClientSink>> {
        let guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&id).cloned()
    }

    fn count(&self) -> usize {
        let guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        guard.len()
    }

    fn ever_connected(&self) -> bool {
        self.ever_connected.load(Ordering::Acquire)
    }

    fn broadcast(&self, line: Arc<[u8]>) -> usize {
        let snapshot: Vec<Arc<ClientSink>> = {
            let guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            guard.values().cloned().collect()
        };
        let mut delivered = 0usize;
        let mut dropped = Vec::new();
        for sink in snapshot {
            if sink.try_send(Arc::clone(&line)) {
                delivered += 1;
            } else {
                dropped.push(sink.id);
            }
        }
        if !dropped.is_empty() {
            let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            for id in dropped {
                guard.remove(&id);
            }
        }
        delivered
    }

    fn close_all(&self) {
        let all: Vec<Arc<ClientSink>> = {
            let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, s)| s).collect()
        };
        for sink in all {
            sink.drop_slow();
        }
    }
}

struct QueuedConsoleCommand {
    client_id: u64,
    session_id: String,
    request_id: u64,
    action: ParsedConsoleAction,
}

/// Bound `console-v2.sock` Unix server ready to start serving.
pub struct ConsoleServer {
    listener: UnixListener,
    socket_path: PathBuf,
    config: ConsoleServerConfig,
    backend: Arc<dyn ConsoleBackend>,
}

impl ConsoleServer {
    /// Validate `support_dir` (`0o700`), bind `console-v2.sock` (`0o600`), and
    /// prepare the server. Callers MUST hold [`GatewayLock`] first.
    pub fn bind(
        support_dir: &Path,
        config: ConsoleServerConfig,
        backend: Arc<dyn ConsoleBackend>,
    ) -> Result<Self, ConsoleError> {
        if config.max_clients == 0 || config.command_queue_capacity == 0 || config.write_buffer_limit == 0
        {
            return Err(ConsoleError::Io(
                "console server limits (max_clients, command_queue_capacity, write_buffer_limit) must be > 0".into(),
            ));
        }
        let (listener, socket_path) =
            bind_private_unix_socket(support_dir, CONSOLE_V2_SOCKET_NAME)?;
        Ok(Self {
            listener,
            socket_path,
            config,
            backend,
        })
    }

    /// Return the bound `console-v2.sock` path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Start the accept loop, 64-bounded command dispatcher, 500ms lightweight
    /// status broadcaster, and optional 20s startup idle watchdog.
    pub fn start(self) -> ConsoleServerHandle {
        let registry = Arc::new(ConsoleRegistry::new());
        let client_sem = Arc::new(Semaphore::new(self.config.max_clients));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (stop_tx, stop_rx) = watch::channel::<Option<ConsoleStopReason>>(None);
        let (cmd_tx, cmd_rx) =
            mpsc::channel::<QueuedConsoleCommand>(self.config.command_queue_capacity);

        let socket_path = self.socket_path;
        let backend = self.backend;
        let config = self.config;

        // 1. Bounded command dispatcher task (strictly serialized FIFO over 64-cap queue).
        let dispatch_handle = {
            let backend = Arc::clone(&backend);
            let registry = Arc::clone(&registry);
            let stop_tx = stop_tx.clone();
            let shutdown_tx = shutdown_tx.clone();
            let mut shutdown_rx = shutdown_rx.clone();
            tokio::spawn(async move {
                run_console_dispatcher(
                    cmd_rx,
                    backend,
                    registry,
                    stop_tx,
                    shutdown_tx,
                    &mut shutdown_rx,
                )
                .await;
            })
        };

        // 2. 500ms lightweight status + status.proxy broadcast loop.
        let status_handle = {
            let backend = Arc::clone(&backend);
            let registry = Arc::clone(&registry);
            let interval_dur = config.status_broadcast_interval;
            let mut shutdown_rx = shutdown_rx.clone();
            tokio::spawn(async move {
                let first_tick = tokio::time::Instant::now() + interval_dur;
                let mut ticker = tokio::time::interval_at(first_tick, interval_dur);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut shutdown_rx) => {
                            break;
                        }
                        _ = ticker.tick() => {
                            if registry.count() == 0 {
                                continue;
                            }
                            let snapshot = backend.status_snapshot().await;
                            if let Ok(line) = serialize_status_line(&snapshot) {
                                registry.broadcast(Arc::from(line));
                            }
                        }
                    }
                }
            })
        };

        // 3. Optional 20s startup idle watchdog (CLOCK_MONOTONIC deadline).
        let idle_handle = config.startup_idle_timeout.map(|timeout| {
            let registry = Arc::clone(&registry);
            let clock = Arc::clone(&config.clock);
            let stop_tx = stop_tx.clone();
            let shutdown_tx = shutdown_tx.clone();
            let mut shutdown_rx = shutdown_rx.clone();
            let start_ns = clock.now_ns();
            let timeout_ns = u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX);
            let deadline_ns = start_ns.saturating_add(timeout_ns);
            tokio::spawn(async move {
                loop {
                    if registry.ever_connected() {
                        break;
                    }
                    let now_ns = clock.now_ns();
                    if now_ns >= deadline_ns {
                        if !registry.ever_connected() {
                            let _ = stop_tx.send(Some(ConsoleStopReason::IdleStartupTimeout));
                            let _ = shutdown_tx.send(true);
                        }
                        break;
                    }
                    let remaining_ns = deadline_ns - now_ns;
                    let sleep_dur = Duration::from_nanos(remaining_ns.min(200_000_000));
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut shutdown_rx) => {
                            break;
                        }
                        _ = tokio::time::sleep(sleep_dur) => {}
                    }
                }
            })
        });

        // 4. Accept loop enforcing bounded pre-auth concurrency + Darwin peer auth
        //    BEFORE consuming one of the 4 authenticated `client_sem` permits.
        let accept_handle = {
            let listener = self.listener;
            let registry = Arc::clone(&registry);
            let backend = Arc::clone(&backend);
            let peer_policy = config.peer_policy.clone();
            let canonical_allowed = Arc::new(canonicalize_allowlist(&peer_policy.allowed_executables));
            let write_buffer_limit = config.write_buffer_limit;
            let preauth_sem = Arc::new(Semaphore::new(MAX_CONSOLE_PREAUTH_CONNS));
            let stop_tx = stop_tx.clone();
            let mut shutdown_rx = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut shutdown_rx) => {
                            break;
                        }
                        accept_res = listener.accept() => {
                            match accept_res {
                                Ok((stream, _addr)) => {
                                    let Ok(preauth_permit) = preauth_sem.clone().try_acquire_owned() else {
                                        drop(stream);
                                        continue;
                                    };
                                    let client_sem = Arc::clone(&client_sem);
                                    let registry = Arc::clone(&registry);
                                    let backend = Arc::clone(&backend);
                                    let peer_policy = peer_policy.clone();
                                    let canonical_allowed = Arc::clone(&canonical_allowed);
                                    let cmd_tx = cmd_tx.clone();
                                    let shutdown_rx = shutdown_rx.clone();
                                    tokio::spawn(async move {
                                        handle_console_connection(
                                            stream,
                                            preauth_permit,
                                            client_sem,
                                            peer_policy,
                                            canonical_allowed,
                                            write_buffer_limit,
                                            backend,
                                            registry,
                                            cmd_tx,
                                            shutdown_rx,
                                        )
                                        .await;
                                    });
                                }
                                Err(e) => {
                                    if *shutdown_rx.borrow() {
                                        break;
                                    }
                                    let raw = e.raw_os_error();
                                    if raw == Some(libc::EMFILE) || raw == Some(libc::ENFILE) {
                                        tokio::time::sleep(Duration::from_millis(50)).await;
                                        continue;
                                    }
                                    let _ = stop_tx.send(Some(ConsoleStopReason::AcceptFailed(e.to_string())));
                                    break;
                                }
                            }
                        }
                    }
                }
            })
        };

        ConsoleServerHandle {
            socket_path,
            registry,
            shutdown_tx,
            stop_tx,
            stop_rx,
            accept_handle,
            dispatch_handle,
            status_handle,
            idle_handle,
        }
    }
}

/// Live handle to a running [`ConsoleServer`].
pub struct ConsoleServerHandle {
    socket_path: PathBuf,
    registry: Arc<ConsoleRegistry>,
    shutdown_tx: watch::Sender<bool>,
    stop_tx: watch::Sender<Option<ConsoleStopReason>>,
    stop_rx: watch::Receiver<Option<ConsoleStopReason>>,
    accept_handle: JoinHandle<()>,
    dispatch_handle: JoinHandle<()>,
    status_handle: JoinHandle<()>,
    idle_handle: Option<JoinHandle<()>>,
}

impl ConsoleServerHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn connected_clients(&self) -> usize {
        self.registry.count()
    }

    pub fn ever_connected(&self) -> bool {
        self.registry.ever_connected()
    }

    /// Subscribe to terminal stop notifications (`QuitRequested`, `IdleStartupTimeout`, etc.).
    pub fn subscribe_stop(&self) -> watch::Receiver<Option<ConsoleStopReason>> {
        self.stop_rx.clone()
    }

    /// Broadcast an asynchronous [`ConsoleEvent`] to all attached console clients.
    /// Returns the number of clients that accepted the frame (dropping slow clients > 256 KiB).
    pub fn publish_event(&self, event: &ConsoleEvent) -> Result<usize, ConsoleError> {
        let bytes = serialize_console_event_line(event)?;
        Ok(self.registry.broadcast(Arc::from(bytes)))
    }

    /// Gracefully shut down the console server, disconnect all clients, and remove `console-v2.sock`.
    pub async fn shutdown(self) {
        let _ = self.stop_tx.send_if_modified(|slot| {
            if slot.is_none() {
                *slot = Some(ConsoleStopReason::Shutdown);
                true
            } else {
                false
            }
        });
        let _ = self.shutdown_tx.send(true);
        self.registry.close_all();

        let _ = self.accept_handle.await;
        let _ = self.dispatch_handle.await;
        let _ = self.status_handle.await;
        if let Some(h) = self.idle_handle {
            let _ = h.await;
        }
        cleanup_owned_socket(&self.socket_path);
    }
}

async fn run_console_dispatcher(
    mut cmd_rx: mpsc::Receiver<QueuedConsoleCommand>,
    backend: Arc<dyn ConsoleBackend>,
    registry: Arc<ConsoleRegistry>,
    stop_tx: watch::Sender<Option<ConsoleStopReason>>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    loop {
        let cmd = tokio::select! {
            biased;
            _ = wait_shutdown(shutdown_rx) => {
                break;
            }
            item = cmd_rx.recv() => {
                match item {
                    Some(c) => c,
                    None => break,
                }
            }
        };

        let is_quit = matches!(cmd.action, ParsedConsoleAction::Standard(StandardAction::Quit));
        let action_name = cmd.action.action_name();
        let reply = dispatch_console_action(&*backend, &cmd.session_id, cmd.request_id, cmd.action).await;

        if let Some(sink) = registry.get(cmd.client_id) {
            if let Ok(line) = serialize_console_event_line(&reply) {
                if !sink.try_send(Arc::from(line)) {
                    registry.unregister(cmd.client_id);
                }
            } else {
                let err_reply = ConsoleEvent::reply_err(
                    cmd.request_id,
                    Some(action_name.to_string()),
                    ConsoleRpcError::frame_too_large("serialized reply exceeds 256 KiB cap"),
                );
                if let Ok(line) = serialize_console_event_line(&err_reply) {
                    let _ = sink.try_send(Arc::from(line));
                }
            }
        }

        if is_quit {
            let _ = stop_tx.send(Some(ConsoleStopReason::QuitRequested));
            let _ = shutdown_tx.send(true);
            break;
        }
    }
}

async fn dispatch_console_action(
    backend: &dyn ConsoleBackend,
    session_id: &str,
    request_id: u64,
    action: ParsedConsoleAction,
) -> ConsoleEvent {
    let name = action.action_name();
    let result: Result<Value, ConsoleRpcError> = match action {
        ParsedConsoleAction::Hello { .. } => {
            Err(ConsoleRpcError::unauthorized("hello already completed"))
        }
        ParsedConsoleAction::ProxyList => backend
            .proxy_list()
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ProxySetMode(req) => backend
            .proxy_set_mode(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ProxySelect(req) => backend
            .proxy_select(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ProxyProbeDelay(req) => backend
            .proxy_probe_delay(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ProxyTrustFailover(req) => backend
            .proxy_trust_failover(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ProxyRevokeFailoverTrust(req) => backend
            .proxy_revoke_failover_trust(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ProxyImportPreview(req) => backend
            .proxy_import_preview(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ProxyImportCommit(req) => backend
            .proxy_import_commit(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ProxyRollbackInfo => backend
            .proxy_rollback_info()
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ProxyRollback(req) => backend
            .proxy_rollback(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ProxyCmImport(req) => backend
            .proxy_cm_import(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ProxyCmDelete(req) => backend
            .proxy_cm_delete(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::TrafficSnapshot { limit } => backend
            .traffic_snapshot(limit)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::TrafficSetPolicy {
            policy,
            kill_matching_deny,
        } => backend
            .traffic_set_policy(policy, kill_matching_deny)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::TrafficKillFlow { flow_id } => backend
            .traffic_kill_flow(flow_id)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::SlotsList => backend
            .slots_list()
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::SlotsCreate(req) => backend
            .slots_create(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::SlotsUpdate(req) => backend
            .slots_update(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::SlotsDelete { slot_id } => backend
            .slots_delete(slot_id)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::SlotsStart(req) => backend
            .slots_start(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::SlotsStop(req) => backend
            .slots_stop(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::SlotsRevoke(req) => backend
            .slots_revoke(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::SlotsBrowserPolicy { slot_id } => backend
            .slots_browser_policy(slot_id)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ChainList => backend
            .chain_list()
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ChainImport(req) => backend
            .chain_import(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ChainImportMihomoYaml(req) => backend
            .chain_import_mihomo_yaml(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ChainDelete(req) => backend
            .chain_delete(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ChainProbe(req) => backend
            .chain_probe(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::EgressPinGet(req) => backend
            .egress_pin_get(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::EgressPinSet(req) => backend
            .egress_pin_set(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::EgressEvaluate(req) => backend
            .egress_evaluate(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::IpHygieneList(req) => backend
            .ip_hygiene_list(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::IpHygieneProbeGeoDrift(req) => backend
            .ip_hygiene_probe_geo_drift(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::IpHygieneQuarantine(req) => backend
            .ip_hygiene_quarantine(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::IpHygieneReleaseQuarantine(req) => backend
            .ip_hygiene_release_quarantine(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::IpHygieneCorrectionDossier(req) => backend
            .ip_hygiene_correction_dossier(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::IpHygieneRecordSubmission(req) => backend
            .ip_hygiene_record_submission(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ShieldStatus(req) => backend
            .shield_status(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::ShieldSetLevel(req) => backend
            .shield_set_level(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::PolicyPacksList => backend
            .policy_packs_list()
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::PolicyPacksApply(req) => backend
            .policy_packs_apply(req)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
        ParsedConsoleAction::Standard(std_act) => backend
            .handle_standard_action(session_id, std_act)
            .await
            .and_then(|v| serde_json::to_value(v).map_err(|e| ConsoleRpcError::helper_rejected(e.to_string()))),
    };

    match result {
        Ok(data) => ConsoleEvent::reply_ok(request_id, name, data),
        Err(err) => ConsoleEvent::reply_err(request_id, Some(name.to_string()), err),
    }
}

fn serialize_console_event_with_fallback(
    event: &ConsoleEvent,
    fallback_id: Option<u64>,
    fallback_code: ConsoleErrorCode,
) -> Option<Vec<u8>> {
    if let Ok(bytes) = serialize_console_event_line(event) {
        return Some(bytes);
    }
    let compact = match fallback_id {
        Some(id) => ConsoleEvent::reply_err(
            id,
            None,
            ConsoleRpcError::frame_too_large("serialized error reply exceeds 256 KiB cap"),
        ),
        None => ConsoleEvent::error(Some(fallback_code), "request rejected"),
    };
    serialize_console_event_line(&compact).ok()
}

#[allow(clippy::too_many_arguments)]
async fn handle_console_connection(
    stream: UnixStream,
    preauth_permit: OwnedSemaphorePermit,
    client_sem: Arc<Semaphore>,
    peer_policy: ConsolePeerPolicy,
    canonical_allowed: Arc<Vec<PathBuf>>,
    write_buffer_limit: usize,
    backend: Arc<dyn ConsoleBackend>,
    registry: Arc<ConsoleRegistry>,
    cmd_tx: mpsc::Sender<QueuedConsoleCommand>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // 1. Kernel peer authentication BEFORE touching authenticated client slots or reading a byte.
    let peer = match inspect_unix_peer(stream.as_raw_fd()) {
        Ok(p) => p,
        Err(_) => return,
    };
    if peer_policy.verify_precanonical(&peer, &canonical_allowed).is_err() {
        return;
    }
    // Fast-fail if all 4 authenticated slots are already occupied.
    if client_sem.available_permits() == 0 {
        return;
    }

    let (read_half, write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let (tx, rx) = mpsc::unbounded_channel::<Arc<[u8]>>();
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicBool::new(false));
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let writer_cancel_tx = cancel_tx.clone();
    let client_id = registry.alloc_id();
    let sink = Arc::new(ClientSink {
        id: client_id,
        tx,
        queued_bytes: Arc::clone(&queued_bytes),
        write_limit: write_buffer_limit,
        closed: Arc::clone(&closed),
        cancel_tx,
    });

    // Dedicated writer task interrupted immediately on slow-client drop or shutdown,
    // and signaling `writer_cancel_tx` on write failure so reader releases its permit!
    let writer_handle = tokio::spawn(run_console_writer(
        write_half,
        rx,
        Arc::clone(&queued_bytes),
        Arc::clone(&closed),
        writer_cancel_tx,
        cancel_rx.clone(),
        shutdown_rx.clone(),
    ));

    let mut preauth_permit = Some(preauth_permit);
    let mut _client_permit: Option<OwnedSemaphorePermit> = None;
    let mut session_id: Option<String> = None;
    let mut last_request_id: u64 = 0;
    let mut cancel_reader_rx = cancel_rx;
    let hello_deadline = tokio::time::Instant::now() + CONSOLE_HELLO_TIMEOUT;

    loop {
        let is_authenticated = session_id.is_some();
        let line_limit = if is_authenticated {
            MAX_IMPORT_PREVIEW_LINE_BYTES
        } else {
            MAX_NORMAL_LINE_BYTES
        };

        let line_read = if is_authenticated {
            tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown_rx) => {
                    break;
                }
                _ = wait_watch_true(&mut cancel_reader_rx) => {
                    break;
                }
                res = read_bounded_line(&mut reader, line_limit) => {
                    match res {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                }
            }
        } else {
            tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown_rx) => {
                    break;
                }
                _ = wait_watch_true(&mut cancel_reader_rx) => {
                    break;
                }
                _ = tokio::time::sleep_until(hello_deadline) => {
                    break;
                }
                res = read_bounded_line(&mut reader, line_limit) => {
                    match res {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                }
            }
        };

        let mut line = match line_read {
            BoundedLine::Eof => break,
            BoundedLine::TooLong => {
                let err_evt = ConsoleEvent::error(
                    Some(ConsoleErrorCode::FrameTooLarge),
                    format!("NDJSON frame exceeds hard limit of {line_limit} bytes"),
                );
                if let Ok(bytes) = serialize_console_event_line(&err_evt) {
                    let _ = sink.try_send(Arc::from(bytes));
                }
                // Close connection so framing cannot desynchronize after truncation.
                break;
            }
            BoundedLine::Line(bytes) => {
                if bytes.is_empty() {
                    continue;
                }
                bytes
            }
        };

        let parse_res = parse_console_request_line(&line);
        // Zeroize raw inbound line immediately (may contain proxy secrets in import_preview).
        crate::layer2::volatile_zeroize_vec(&mut line);

        let envelope = match parse_res {
            Ok(env) => env,
            Err((maybe_id, maybe_action, err)) => {
                let err_code = err.code;
                let evt = match maybe_id {
                    Some(id) => ConsoleEvent::reply_err(id, maybe_action, err),
                    None => ConsoleEvent::error(Some(err_code), err.message),
                };
                if let Some(bytes) =
                    serialize_console_event_with_fallback(&evt, maybe_id, err_code)
                {
                    if !sink.try_send(Arc::from(bytes)) {
                        break;
                    }
                }
                continue;
            }
        };

        // Enforce strictly monotonic positive `id: u64` (`id >= 1`, `id > last_request_id`).
        if envelope.id == 0 || envelope.id <= last_request_id {
            let evt = ConsoleEvent::reply_err(
                envelope.id,
                Some(envelope.action.action_name().to_string()),
                ConsoleRpcError::unauthorized(format!(
                    "request id {} must be strictly greater than previous id {}",
                    envelope.id, last_request_id
                )),
            );
            if let Ok(bytes) = serialize_console_event_line(&evt) {
                if !sink.try_send(Arc::from(bytes)) {
                    break;
                }
            }
            continue;
        }
        last_request_id = envelope.id;

        // Handle `hello` handshake before attaching to broadcasts or dispatching commands.
        match &envelope.action {
            ParsedConsoleAction::Hello { .. } => {
                if session_id.is_some() {
                    let evt = ConsoleEvent::reply_err(
                        envelope.id,
                        Some("hello".to_string()),
                        ConsoleRpcError::unauthorized("hello handshake already completed"),
                    );
                    if let Ok(bytes) = serialize_console_event_line(&evt) {
                        if !sink.try_send(Arc::from(bytes)) {
                            break;
                        }
                    }
                    continue;
                }
                // Acquire one of the 4 authenticated `client_sem` permits and immediately
                // release the pre-auth handshake slot.
                let Ok(permit) = client_sem.clone().try_acquire_owned() else {
                    break;
                };
                _client_permit = Some(permit);
                drop(preauth_permit.take());

                let sid = match generate_session_id_hex() {
                    Ok(s) => s,
                    Err(e) => {
                        let evt = ConsoleEvent::reply_err(
                            envelope.id,
                            Some("hello".to_string()),
                            ConsoleRpcError::helper_rejected(e.to_string()),
                        );
                        if let Ok(bytes) = serialize_console_event_line(&evt) {
                            let _ = sink.try_send(Arc::from(bytes));
                        }
                        break;
                    }
                };
                let hs = backend.handshake_info();
                let attached = ConsoleEvent::Attached {
                    v: CONSOLE_PROTOCOL_VERSION,
                    id: envelope.id,
                    protocol: CONSOLE_PROTOCOL_VERSION,
                    session_id: sid.clone(),
                    gateway_version: hs.gateway_version,
                    gateway_pid: hs.gateway_pid,
                    experimental_builtin_allowed: hs.experimental_builtin_allowed,
                    dns_capture_verified: hs.dns_capture_verified,
                };
                if let Ok(bytes) = serialize_console_event_line(&attached) {
                    if !sink.try_send(Arc::from(bytes)) {
                        break;
                    }
                } else {
                    break;
                }
                session_id = Some(sid);
                registry.register(Arc::clone(&sink));
                continue;
            }
            _ => {}
        }

        // Every non-hello command requires completed `hello` handshake.
        let Some(ref active_sid) = session_id else {
            let evt = ConsoleEvent::reply_err(
                envelope.id,
                Some(envelope.action.action_name().to_string()),
                ConsoleRpcError::unauthorized("must complete hello handshake before sending commands"),
            );
            if let Ok(bytes) = serialize_console_event_line(&evt) {
                if !sink.try_send(Arc::from(bytes)) {
                    break;
                }
            }
            continue;
        };

        // Constant-time session_id verification.
        match (&envelope.session_id, envelope.session_id_required) {
            (Some(provided), _) => {
                if !ct_eq_slices(provided.as_bytes(), active_sid.as_bytes()) {
                    let evt = ConsoleEvent::reply_err(
                        envelope.id,
                        Some(envelope.action.action_name().to_string()),
                        ConsoleRpcError::unauthorized("session_id mismatch"),
                    );
                    if let Ok(bytes) = serialize_console_event_line(&evt) {
                        if !sink.try_send(Arc::from(bytes)) {
                            break;
                        }
                    }
                    continue;
                }
            }
            (None, true) => {
                let evt = ConsoleEvent::reply_err(
                    envelope.id,
                    Some(envelope.action.action_name().to_string()),
                    ConsoleRpcError::unauthorized("session_id is required"),
                );
                if let Ok(bytes) = serialize_console_event_line(&evt) {
                    if !sink.try_send(Arc::from(bytes)) {
                        break;
                    }
                }
                continue;
            }
            (None, false) => {}
        }

        // Enqueue into the 64-entry bounded command queue (fail fast with E_RATE_LIMITED if saturated).
        let action_name = envelope.action.action_name().to_string();
        let queued = QueuedConsoleCommand {
            client_id,
            session_id: active_sid.clone(),
            request_id: envelope.id,
            action: envelope.action,
        };
        if let Err(mpsc::error::TrySendError::Full(_)) = cmd_tx.try_send(queued) {
            let evt = ConsoleEvent::reply_err(
                envelope.id,
                Some(action_name),
                ConsoleRpcError::rate_limited("console command queue full (limit 64)", Some(250)),
            );
            if let Ok(bytes) = serialize_console_event_line(&evt) {
                if !sink.try_send(Arc::from(bytes)) {
                    break;
                }
            }
        }
    }

    registry.detach(client_id);
    // Drop sink so writer drains any final queued error reply (unless cancelled by slow-drop).
    drop(sink);
    let _ = writer_handle.await;
}

async fn write_frame_cancellable(
    write_half: &mut OwnedWriteHalf,
    frame: &[u8],
    cancel_rx: &mut watch::Receiver<bool>,
    max_wait: Option<Duration>,
) -> bool {
    let mut offset = 0usize;
    let write_loop = async {
        while offset < frame.len() {
            tokio::select! {
                biased;
                _ = wait_watch_true(cancel_rx) => {
                    return false;
                }
                res = write_half.write(&frame[offset..]) => {
                    match res {
                        Ok(0) => return false,
                        Ok(n) => offset += n,
                        Err(_) => return false,
                    }
                }
            }
        }
        true
    };
    match max_wait {
        Some(limit) => tokio::time::timeout(limit, write_loop).await.unwrap_or(false),
        None => write_loop.await,
    }
}

async fn run_console_writer(
    mut write_half: OwnedWriteHalf,
    mut rx: mpsc::UnboundedReceiver<Arc<[u8]>>,
    queued_bytes: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    cancel_tx: watch::Sender<bool>,
    mut cancel_rx: watch::Receiver<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let release_bytes = |len: usize| {
        let mut cur = queued_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(len);
            match queued_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => cur = observed,
            }
        }
    };

    loop {
        let frame = tokio::select! {
            biased;
            _ = wait_watch_true(&mut cancel_rx) => {
                break;
            }
            _ = wait_shutdown(&mut shutdown_rx) => {
                // Best-effort drain of already-enqueued final replies (e.g. `quit` reply)
                // bounded by a short timeout so graceful shutdown never stalls on slow peers.
                while let Ok(pending) = rx.try_recv() {
                    let ok = write_frame_cancellable(
                        &mut write_half,
                        &pending,
                        &mut cancel_rx,
                        Some(Duration::from_millis(50)),
                    )
                    .await;
                    release_bytes(pending.len());
                    if !ok {
                        break;
                    }
                }
                break;
            }
            item = rx.recv() => {
                match item {
                    Some(f) => f,
                    None => break,
                }
            }
        };

        let write_ok = write_frame_cancellable(&mut write_half, &frame, &mut cancel_rx, None).await;
        release_bytes(frame.len());

        if !write_ok {
            closed.store(true, Ordering::Release);
            let _ = cancel_tx.send(true);
            break;
        }
    }

    closed.store(true, Ordering::Release);
    let _ = cancel_tx.send(true);
    let _ = write_half.shutdown().await;
}

// ---------------------------------------------------------------------------
// 13. Restricted `proxy-panel.sock` Server (ONLY 5 Primitives + `claude-guard`)
// ---------------------------------------------------------------------------

/// Strict JSON schema for `proxy-panel.sock` requests from `cfc-cli --proxy-panel`.
///
/// ONLY the 5 narrow primitives (`status`, `block`, `resume`, `list`, `select`)
/// are representable. `import`, `set_mode`, `rollback`, `trust_failover`,
/// `revoke_failover_trust`, and raw controller commands are structurally impossible.
#[derive(Debug, Deserialize)]
#[serde(tag = "action", deny_unknown_fields)]
enum WirePanelJsonCommand {
    #[serde(rename = "status")]
    Status {},
    #[serde(rename = "block")]
    Block {},
    #[serde(rename = "resume")]
    Resume {},
    #[serde(rename = "list")]
    List {},
    #[serde(rename = "select")]
    Select { group: String, node: String },
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedPanelCommand {
    /// Ordinary same-UID `claude-guard` launcher discovery (`code-status`).
    CodeStatus,
    /// Protected launcher lifetime registration (`code-listen`).
    CodeListen,
    /// Protected Claude Code session admission (`code-start <launcher_pid>`).
    CodeStart { launcher_pid: u32 },
    /// Restricted panel primitive #1: `status`.
    Status,
    /// Restricted panel primitive #2: `block`.
    Block,
    /// Restricted panel primitive #3: `resume`.
    Resume,
    /// Restricted panel primitive #4: `list`.
    List,
    /// Restricted panel primitive #5: `select`.
    Select { group: String, node: String },
}

fn parse_panel_line(line: &[u8]) -> Result<ParsedPanelCommand, ConsoleRpcError> {
    if line.is_empty() || line.len() > MAX_PANEL_LINE_BYTES {
        return Err(ConsoleRpcError::frame_too_large(
            "proxy-panel request line empty or exceeds 8 KiB",
        ));
    }
    if line.contains(&0) {
        return Err(ConsoleRpcError::unauthorized(
            "embedded NUL byte forbidden on proxy-panel.sock",
        ));
    }
    let text = std::str::from_utf8(line)
        .map_err(|_| ConsoleRpcError::unauthorized("proxy-panel request must be UTF-8"))?;

    // Plain-text protocol compatibility matching `Sources/guard.py::handle_panel`
    // and `Sources/claude_cli.py`.
    match text {
        "code-status" => return Ok(ParsedPanelCommand::CodeStatus),
        "code-listen" => return Ok(ParsedPanelCommand::CodeListen),
        "status" => return Ok(ParsedPanelCommand::Status),
        "block" => return Ok(ParsedPanelCommand::Block),
        "resume" => return Ok(ParsedPanelCommand::Resume),
        "list" => return Ok(ParsedPanelCommand::List),
        _ => {}
    }

    if let Some(rest) = text.strip_prefix("code-start ") {
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ConsoleRpcError::unauthorized("invalid code-start pid"));
        }
        let launcher_pid: u32 = rest
            .parse()
            .map_err(|_| ConsoleRpcError::unauthorized("invalid code-start pid"))?;
        if launcher_pid <= 1 {
            return Err(ConsoleRpcError::unauthorized("invalid code-start pid"));
        }
        return Ok(ParsedPanelCommand::CodeStart { launcher_pid });
    }

    // Strict JSON protocol for `cfc-cli --proxy-panel` (`status`, `block`, `resume`, `list`, `select`).
    if text.starts_with('{') {
        let canonical = parse_strict_json_bytes(line)
            .map_err(|_| ConsoleRpcError::unauthorized("invalid panel JSON syntax"))?;
        let val = canonical
            .to_json_value()
            .map_err(|_| ConsoleRpcError::unauthorized("invalid panel JSON value"))?;

        // Explicitly classify forbidden actions (import/set_mode/rollback/trust_failover/etc.)
        // as `E_UNAUTHORIZED`.
        let action = val
            .as_object()
            .and_then(|o| o.get("action"))
            .and_then(Value::as_str);
        match action {
            Some("status" | "block" | "resume" | "list" | "select") => {}
            Some(forbidden) => {
                let safe = sanitize_token_for_error(forbidden);
                return Err(ConsoleRpcError::unauthorized(format!(
                    "action {safe:?} is forbidden on restricted proxy-panel.sock (only status/block/resume/list/select allowed)"
                )));
            }
            None => {
                return Err(ConsoleRpcError::unauthorized(
                    "missing action field on proxy-panel.sock",
                ));
            }
        }

        let cmd: WirePanelJsonCommand = serde_json::from_value(val).map_err(|_| {
            ConsoleRpcError::unauthorized("invalid proxy-panel payload schema")
        })?;
        return match cmd {
            WirePanelJsonCommand::Status {} => Ok(ParsedPanelCommand::Status),
            WirePanelJsonCommand::Block {} => Ok(ParsedPanelCommand::Block),
            WirePanelJsonCommand::Resume {} => Ok(ParsedPanelCommand::Resume),
            WirePanelJsonCommand::List {} => Ok(ParsedPanelCommand::List),
            WirePanelJsonCommand::Select { group, node } => {
                validate_non_empty_identifier("group", &group, MAX_NODE_OR_GROUP_NAME_BYTES)?;
                validate_non_empty_identifier("node", &node, MAX_NODE_OR_GROUP_NAME_BYTES)?;
                Ok(ParsedPanelCommand::Select { group, node })
            }
        };
    }

    Err(ConsoleRpcError::unauthorized(
        "command is not permitted on proxy-panel.sock",
    ))
}

/// Configuration for [`ProxyPanelServer`].
#[derive(Debug, Clone)]
pub struct ProxyPanelServerConfig {
    pub peer_policy: PanelPeerPolicy,
    pub max_clients: usize,
    pub read_timeout: Duration,
}

impl ProxyPanelServerConfig {
    /// Strict production defaults (`gid == 60000 + uid`, sibling `cfc-cli`).
    pub fn production() -> Result<Self, ConsoleError> {
        Ok(Self {
            peer_policy: PanelPeerPolicy::production()?,
            max_clients: MAX_PANEL_CLIENTS,
            read_timeout: PANEL_READ_TIMEOUT,
        })
    }

    /// Test-friendly configuration pinning the current test binary.
    pub fn for_tests() -> Result<Self, ConsoleError> {
        Ok(Self {
            peer_policy: PanelPeerPolicy::allow_current_process_for_tests()?,
            max_clients: MAX_PANEL_CLIENTS,
            read_timeout: PANEL_READ_TIMEOUT,
        })
    }
}

struct PanelCodeRegistry {
    launchers: Mutex<HashMap<u32, watch::Sender<bool>>>,
    active_sessions: AtomicUsize,
}

impl PanelCodeRegistry {
    fn new() -> Self {
        Self {
            launchers: Mutex::new(HashMap::new()),
            active_sessions: AtomicUsize::new(0),
        }
    }

    fn insert_launcher(&self, pid: u32, cancel_tx: watch::Sender<bool>) -> bool {
        let mut guard = self.launchers.lock().unwrap_or_else(|e| e.into_inner());
        if guard.contains_key(&pid) {
            return false;
        }
        guard.insert(pid, cancel_tx);
        true
    }

    fn remove_launcher(&self, pid: u32) {
        let mut guard = self.launchers.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&pid);
    }

    fn disconnect_launcher(&self, pid: u32) -> bool {
        let tx = {
            let mut guard = self.launchers.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&pid)
        };
        if let Some(cancel) = tx {
            let _ = cancel.send(true);
            true
        } else {
            false
        }
    }

    fn launcher_pids(&self) -> Vec<u32> {
        let guard = self.launchers.lock().unwrap_or_else(|e| e.into_inner());
        let mut pids: Vec<u32> = guard.keys().copied().collect();
        pids.sort_unstable();
        pids
    }

    fn close_all_launchers(&self) {
        let all: Vec<watch::Sender<bool>> = {
            let mut guard = self.launchers.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, tx)| tx).collect()
        };
        for tx in all {
            let _ = tx.send(true);
        }
    }
}

/// Bound restricted `proxy-panel.sock` Unix server.
pub struct ProxyPanelServer {
    listener: UnixListener,
    socket_path: PathBuf,
    config: ProxyPanelServerConfig,
    backend: Arc<dyn ConsoleBackend>,
}

impl ProxyPanelServer {
    /// Validate `support_dir` (`0o700`) and bind `proxy-panel.sock` (`0o600`).
    pub fn bind(
        support_dir: &Path,
        config: ProxyPanelServerConfig,
        backend: Arc<dyn ConsoleBackend>,
    ) -> Result<Self, ConsoleError> {
        if config.max_clients == 0 {
            return Err(ConsoleError::Io(
                "proxy-panel max_clients must be > 0".into(),
            ));
        }
        let (listener, socket_path) =
            bind_private_unix_socket(support_dir, PROXY_PANEL_SOCKET_NAME)?;
        Ok(Self {
            listener,
            socket_path,
            config,
            backend,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Start accepting restricted `proxy-panel.sock` connections with isolated
    /// concurrency quotas for short-lived panel RPCs, ordinary-GID `code-status`,
    /// long-lived `code-listen` launchers, and long-lived `code-start` sessions.
    pub fn start(self) -> ProxyPanelServerHandle {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let code_registry = Arc::new(PanelCodeRegistry::new());
        let panel_rpc_sem = Arc::new(Semaphore::new(self.config.max_clients));
        let code_status_sem = Arc::new(Semaphore::new(self.config.max_clients));
        let code_listen_sem = Arc::new(Semaphore::new(MAX_PANEL_CODE_LAUNCHERS));
        let code_session_sem = Arc::new(Semaphore::new(MAX_PANEL_CODE_SESSIONS));

        let canonical_panel_allowed = Arc::new(canonicalize_allowlist(
            &self.config.peer_policy.allowed_panel_executables,
        ));
        let canonical_code_allowed = Arc::new(canonicalize_allowlist(
            &self.config.peer_policy.allowed_code_executables,
        ));

        let socket_path = self.socket_path;
        let accept_handle = {
            let listener = self.listener;
            let config = self.config;
            let backend = self.backend;
            let code_registry = Arc::clone(&code_registry);
            let mut shutdown_rx = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut shutdown_rx) => {
                            break;
                        }
                        accept_res = listener.accept() => {
                            match accept_res {
                                Ok((stream, _addr)) => {
                                    // Authenticate peer BEFORE consuming any concurrency permit so
                                    // compromised protected apps (`gid == 60000+uid`, non-cfc-cli)
                                    // cannot starve emergency `block`/`resume`/`list`/`select`.
                                    let Ok(peer) = inspect_unix_peer(stream.as_raw_fd()) else {
                                        drop(stream);
                                        continue;
                                    };
                                    if peer.pid <= 1
                                        || peer.uid != config.peer_policy.expected_uid
                                        || peer.ruid != peer.uid
                                        || peer.rgid != peer.gid
                                    {
                                        drop(stream);
                                        continue;
                                    }

                                    let is_protected_gid =
                                        peer.gid == config.peer_policy.expected_protected_gid;
                                    let permit = if is_protected_gid {
                                        let allowed_panel = config
                                            .peer_policy
                                            .verify_panel_primitive_precanonical(
                                                &peer,
                                                &canonical_panel_allowed,
                                            )
                                            .is_ok();
                                        let allowed_code = config
                                            .peer_policy
                                            .verify_code_channel_precanonical(
                                                &peer,
                                                &canonical_code_allowed,
                                            )
                                            .is_ok();
                                        if !allowed_panel && !allowed_code {
                                            drop(stream);
                                            continue;
                                        }
                                        let Ok(p) = panel_rpc_sem.clone().try_acquire_owned() else {
                                            drop(stream);
                                            continue;
                                        };
                                        p
                                    } else {
                                        if !config.peer_policy.allow_ordinary_gid_code_status {
                                            drop(stream);
                                            continue;
                                        }
                                        let Ok(p) = code_status_sem.clone().try_acquire_owned() else {
                                            drop(stream);
                                            continue;
                                        };
                                        p
                                    };

                                    let policy = config.peer_policy.clone();
                                    let canonical_panel_allowed = Arc::clone(&canonical_panel_allowed);
                                    let canonical_code_allowed = Arc::clone(&canonical_code_allowed);
                                    let read_timeout = config.read_timeout;
                                    let backend = Arc::clone(&backend);
                                    let code_registry = Arc::clone(&code_registry);
                                    let code_listen_sem = Arc::clone(&code_listen_sem);
                                    let code_session_sem = Arc::clone(&code_session_sem);
                                    let shutdown_rx = shutdown_rx.clone();
                                    tokio::spawn(async move {
                                        handle_panel_connection(
                                            stream,
                                            peer,
                                            permit,
                                            policy,
                                            canonical_panel_allowed,
                                            canonical_code_allowed,
                                            read_timeout,
                                            backend,
                                            code_registry,
                                            code_listen_sem,
                                            code_session_sem,
                                            shutdown_rx,
                                        )
                                        .await;
                                    });
                                }
                                Err(e) => {
                                    if *shutdown_rx.borrow() {
                                        break;
                                    }
                                    let raw = e.raw_os_error();
                                    if raw == Some(libc::EMFILE) || raw == Some(libc::ENFILE) {
                                        tokio::time::sleep(Duration::from_millis(50)).await;
                                        continue;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            })
        };

        ProxyPanelServerHandle {
            socket_path,
            code_registry,
            shutdown_tx,
            accept_handle,
        }
    }
}

/// Live handle to a running [`ProxyPanelServer`].
pub struct ProxyPanelServerHandle {
    socket_path: PathBuf,
    code_registry: Arc<PanelCodeRegistry>,
    shutdown_tx: watch::Sender<bool>,
    accept_handle: JoinHandle<()>,
}

impl ProxyPanelServerHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn active_launcher_pids(&self) -> Vec<u32> {
        self.code_registry.launcher_pids()
    }

    pub fn active_code_sessions(&self) -> usize {
        self.code_registry.active_sessions.load(Ordering::Acquire)
    }

    /// Force-close a connected `code-listen` launcher channel by PID.
    pub fn disconnect_launcher(&self, pid: u32) -> bool {
        self.code_registry.disconnect_launcher(pid)
    }

    /// Gracefully stop `proxy-panel.sock`, close all launcher/session channels,
    /// and unlink the socket file.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.code_registry.close_all_launchers();
        let _ = self.accept_handle.await;
        cleanup_owned_socket(&self.socket_path);
    }
}

async fn write_panel_json_line<T: Serialize>(
    write_half: &mut OwnedWriteHalf,
    payload: &T,
) {
    let mut bytes = match serde_json::to_vec(payload) {
        Ok(b) => b,
        Err(_) => return,
    };
    if bytes.len() >= MAX_PANEL_RESPONSE_BYTES {
        bytes = b"{\"ok\":false,\"code\":\"E_FRAME_TOO_LARGE\",\"error\":\"Proxy panel response exceeds 1 MiB limit\"}".to_vec();
    }
    bytes.push(b'\n');
    let _ = write_half.write_all(&bytes).await;
    let _ = write_half.flush().await;
}

#[derive(Serialize)]
struct PanelErrorWire<'a> {
    ok: bool,
    code: ConsoleErrorCode,
    error: &'a str,
}

#[allow(clippy::too_many_arguments)]
async fn handle_panel_connection(
    stream: UnixStream,
    peer: PeerIdentity,
    intake_permit: OwnedSemaphorePermit,
    policy: PanelPeerPolicy,
    canonical_panel_allowed: Arc<Vec<PathBuf>>,
    canonical_code_allowed: Arc<Vec<PathBuf>>,
    read_timeout: Duration,
    backend: Arc<dyn ConsoleBackend>,
    code_registry: Arc<PanelCodeRegistry>,
    code_listen_sem: Arc<Semaphore>,
    code_session_sem: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let effective_read_timeout = if peer.gid == policy.expected_protected_gid {
        read_timeout
    } else {
        read_timeout.min(Duration::from_millis(500))
    };

    let line = match tokio::time::timeout(
        effective_read_timeout,
        read_bounded_line(&mut reader, MAX_PANEL_LINE_BYTES),
    )
    .await
    {
        Ok(Ok(BoundedLine::Line(bytes))) => bytes,
        _ => {
            let _ = write_half.shutdown().await;
            return;
        }
    };

    // Fast path for ordinary same-UID `claude-guard` launcher discovery:
    // NEVER returns logs, controls, or mutates admission state.
    if peer.gid != policy.expected_protected_gid {
        if line == b"code-status" && policy.verify_code_status(&peer).is_ok() {
            let status = backend.code_status().await;
            write_panel_json_line(&mut write_half, &status).await;
        }
        let _ = write_half.shutdown().await;
        return;
    }

    // Parse command strictly.
    let is_json_request = line.first() == Some(&b'{');
    let command = match parse_panel_line(&line) {
        Ok(cmd) => cmd,
        Err(err) => {
            // For authenticated protected-GID `cfc-cli` JSON callers sending
            // disallowed actions (e.g. `import`, `set_mode`, `rollback`,
            // `trust_failover`), return structured `E_UNAUTHORIZED` JSON error.
            if is_json_request
                && policy
                    .verify_panel_primitive_precanonical(&peer, &canonical_panel_allowed)
                    .is_ok()
            {
                write_panel_json_line(
                    &mut write_half,
                    &PanelErrorWire {
                        ok: false,
                        code: err.code,
                        error: &err.message,
                    },
                )
                .await;
            }
            let _ = write_half.shutdown().await;
            return;
        }
    };

    match command {
        ParsedPanelCommand::CodeStatus => {
            if policy.verify_code_status(&peer).is_ok() {
                let status = backend.code_status().await;
                write_panel_json_line(&mut write_half, &status).await;
            }
        }
        ParsedPanelCommand::CodeListen => {
            if policy
                .verify_code_channel_precanonical(&peer, &canonical_code_allowed)
                .is_err()
            {
                let _ = write_half.shutdown().await;
                return;
            }
            // Swap short-lived intake permit for dedicated long-lived launcher permit
            // so persistent `code-listen` never consumes panel RPC capacity.
            let Ok(_listen_permit) = code_listen_sem.try_acquire_owned() else {
                let _ = write_half.shutdown().await;
                return;
            };
            drop(intake_permit);

            let (cancel_tx, mut cancel_rx) = watch::channel(false);
            if !code_registry.insert_launcher(peer.pid, cancel_tx) {
                let _ = write_half.shutdown().await;
                return;
            }
            if !backend.on_code_launcher_connected(peer.pid).await {
                code_registry.remove_launcher(peer.pid);
                let _ = write_half.shutdown().await;
                return;
            }
            let mut probe_byte = [0u8; 1];
            tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown_rx) => {}
                _ = wait_watch_true(&mut cancel_rx) => {}
                _ = reader.read(&mut probe_byte) => {}
            }
            code_registry.remove_launcher(peer.pid);
            backend.on_code_launcher_disconnected(peer.pid).await;
        }
        ParsedPanelCommand::CodeStart { launcher_pid } => {
            if policy
                .verify_code_channel_precanonical(&peer, &canonical_code_allowed)
                .is_err()
            {
                let _ = write_half.shutdown().await;
                return;
            }
            // Swap short-lived intake permit for dedicated long-lived code-session permit
            // so active Claude Code CLI sessions never starve emergency `block`/`resume`.
            let Ok(_session_permit) = code_session_sem.try_acquire_owned() else {
                let _ = write_half.shutdown().await;
                return;
            };
            drop(intake_permit);

            let Some(status) = backend.code_start_check(peer.pid, launcher_pid).await else {
                // Close silently with empty EOF matching `guard.py::code_channel` & `test_claude_cli.py`.
                let _ = write_half.shutdown().await;
                return;
            };
            if !status.ok {
                let _ = write_half.shutdown().await;
                return;
            }
            code_registry.active_sessions.fetch_add(1, Ordering::AcqRel);
            write_panel_json_line(&mut write_half, &status).await;
            let mut probe_byte = [0u8; 1];
            tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown_rx) => {}
                _ = reader.read(&mut probe_byte) => {}
            }
            code_registry.active_sessions.fetch_sub(1, Ordering::AcqRel);
            backend.on_code_session_ended(peer.pid).await;
        }
        // ---- ONLY 5 restricted browser proxy-panel primitives (`cfc-cli` pinned) ----
        ParsedPanelCommand::Status => {
            if policy
                .verify_panel_primitive_precanonical(&peer, &canonical_panel_allowed)
                .is_err()
            {
                let _ = write_half.shutdown().await;
                return;
            }
            let resp = backend.panel_status().await;
            write_panel_json_line(&mut write_half, &resp).await;
        }
        ParsedPanelCommand::Block => {
            if policy
                .verify_panel_primitive_precanonical(&peer, &canonical_panel_allowed)
                .is_err()
            {
                let _ = write_half.shutdown().await;
                return;
            }
            let resp = backend.panel_set_manual(true).await;
            write_panel_json_line(&mut write_half, &resp).await;
        }
        ParsedPanelCommand::Resume => {
            if policy
                .verify_panel_primitive_precanonical(&peer, &canonical_panel_allowed)
                .is_err()
            {
                let _ = write_half.shutdown().await;
                return;
            }
            let resp = backend.panel_set_manual(false).await;
            write_panel_json_line(&mut write_half, &resp).await;
        }
        ParsedPanelCommand::List => {
            if policy
                .verify_panel_primitive_precanonical(&peer, &canonical_panel_allowed)
                .is_err()
            {
                let _ = write_half.shutdown().await;
                return;
            }
            match backend.panel_list().await {
                Ok(resp) => write_panel_json_line(&mut write_half, &resp).await,
                Err(err) => {
                    write_panel_json_line(
                        &mut write_half,
                        &PanelErrorWire {
                            ok: false,
                            code: err.code,
                            error: &err.message,
                        },
                    )
                    .await;
                }
            }
        }
        ParsedPanelCommand::Select { group, node } => {
            if policy
                .verify_panel_primitive_precanonical(&peer, &canonical_panel_allowed)
                .is_err()
            {
                let _ = write_half.shutdown().await;
                return;
            }
            match backend.panel_select(group, node).await {
                Ok(resp) => write_panel_json_line(&mut write_half, &resp).await,
                Err(err) => {
                    write_panel_json_line(
                        &mut write_half,
                        &PanelErrorWire {
                            ok: false,
                            code: err.code,
                            error: &err.message,
                        },
                    )
                    .await;
                }
            }
        }
    }

    let _ = write_half.shutdown().await;
}

// ---------------------------------------------------------------------------
// 13b. Shared Chrome NativeMessagingHost Bridge (`cfc-cli --proxy-panel`)
// ---------------------------------------------------------------------------

/// Shared fail-closed Chrome NativeMessagingHost bridge logic used by
/// `cfc-cli --proxy-panel` and verified end-to-end by integration tests.
pub mod native_messaging {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream as StdUnixStream;

    pub const MAX_NATIVE_PANEL_MESSAGE_BYTES: usize = 48 * 1024;
    pub const MAX_NATIVE_PANEL_IDENTIFIER_BYTES: usize = 128;
    const MAX_NATIVE_MANIFEST_BYTES: u64 = 64 * 1024;

    pub const PROXY_PANEL_DENIED_MSG: &str = "请从受保护的 Clash Chromium 进入代理面板";
    pub const PROXY_PANEL_TOO_LARGE_MSG: &str = "代理面板请求超过大小限制";
    pub const PROXY_PANEL_UNSUPPORTED_MSG: &str = "不支持的代理面板操作";
    pub const PROXY_PANEL_UNAVAILABLE_MSG: &str =
        "无法连接保护控制台，请确认新版 Clash Monitor 正在运行。";
    const PROXY_PANEL_RESPONSE_TOO_LARGE_JSON: &str =
        r#"{"ok":false,"error":"Proxy group list exceeds the panel size limit"}"#;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NativePanelIdentity {
        pub uid: u32,
        pub euid: u32,
        pub gid: u32,
        pub egid: u32,
    }

    #[derive(Debug, Clone)]
    pub struct NativePanelBridgeConfig {
        pub extension_dir: PathBuf,
        pub panel_socket: PathBuf,
        pub identity: NativePanelIdentity,
        pub require_protected_gid: bool,
        pub forbid_protected_server_gid: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "action", deny_unknown_fields)]
    enum BridgeCommand {
        #[serde(rename = "status")]
        Status {},
        #[serde(rename = "block")]
        Block {},
        #[serde(rename = "resume")]
        Resume {},
        #[serde(rename = "list")]
        List {},
        #[serde(rename = "select")]
        Select { group: String, node: String },
    }

    fn verify_protected_id(id: NativePanelIdentity) -> Result<(), &'static str> {
        if id.uid == 0 || id.euid != id.uid || id.egid != id.gid {
            return Err(PROXY_PANEL_DENIED_MSG);
        }
        let expected_gid = protected_gid_for_uid(id.uid).ok_or(PROXY_PANEL_DENIED_MSG)?;
        if id.gid != expected_gid {
            return Err(PROXY_PANEL_DENIED_MSG);
        }
        Ok(())
    }

    /// Derive Chromium's deterministic 32-char `a..p` extension ID from
    /// `ProxyPanel/manifest.json`'s base64-encoded public `"key"`.
    pub fn compute_panel_extension_id(extension_dir: &Path) -> Result<String, &'static str> {
        let manifest_path = extension_dir.join("manifest.json");
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&manifest_path)
            .map_err(|_| PROXY_PANEL_DENIED_MSG)?;
        let meta = file.metadata().map_err(|_| PROXY_PANEL_DENIED_MSG)?;
        if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > MAX_NATIVE_MANIFEST_BYTES
        {
            return Err(PROXY_PANEL_DENIED_MSG);
        }
        let mut raw = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut raw)
            .map_err(|_| PROXY_PANEL_DENIED_MSG)?;
        let parsed: Value = serde_json::from_slice(&raw).map_err(|_| PROXY_PANEL_DENIED_MSG)?;
        let key_b64 = parsed
            .get("key")
            .and_then(Value::as_str)
            .ok_or(PROXY_PANEL_DENIED_MSG)?;
        let key_bytes = base64::engine::general_purpose::STANDARD
            .decode(key_b64)
            .map_err(|_| PROXY_PANEL_DENIED_MSG)?;
        let digest = Sha256::digest(&key_bytes);
        let mut id = String::with_capacity(32);
        for byte in &digest[..16] {
            id.push((b'a' + (byte >> 4)) as char);
            id.push((b'a' + (byte & 0x0f)) as char);
        }
        Ok(id)
    }

    fn read_nm_frame(reader: &mut dyn Read) -> Result<Vec<u8>, &'static str> {
        let mut len_buf = [0u8; 4];
        reader
            .read_exact(&mut len_buf)
            .map_err(|_| "代理面板请求格式无效")?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_NATIVE_PANEL_MESSAGE_BYTES {
            return Err(PROXY_PANEL_TOO_LARGE_MSG);
        }
        let mut payload = vec![0u8; len];
        reader
            .read_exact(&mut payload)
            .map_err(|_| "代理面板请求不完整")?;
        Ok(payload)
    }

    fn write_nm_frame(writer: &mut dyn Write, payload: &[u8]) -> io::Result<()> {
        let final_bytes = if payload.len() > MAX_PANEL_RESPONSE_BYTES {
            PROXY_PANEL_RESPONSE_TOO_LARGE_JSON.as_bytes()
        } else {
            payload
        };
        let len_le = (final_bytes.len() as u32).to_le_bytes();
        writer.write_all(&len_le)?;
        writer.write_all(final_bytes)?;
        writer.flush()
    }

    fn parse_bridge_request(raw: &[u8]) -> Result<BridgeCommand, String> {
        if raw.is_empty() || raw.len() > MAX_NATIVE_PANEL_MESSAGE_BYTES {
            return Err(PROXY_PANEL_TOO_LARGE_MSG.to_string());
        }
        let canonical = parse_strict_json_bytes(raw)
            .map_err(|_| PROXY_PANEL_UNSUPPORTED_MSG.to_string())?;
        let val = canonical
            .to_json_value()
            .map_err(|_| PROXY_PANEL_UNSUPPORTED_MSG.to_string())?;
        let action = val
            .as_object()
            .and_then(|m| m.get("action"))
            .and_then(Value::as_str);
        match action {
            Some("status" | "block" | "resume" | "list" | "select") => {}
            _ => return Err(PROXY_PANEL_UNSUPPORTED_MSG.to_string()),
        }
        let cmd: BridgeCommand =
            serde_json::from_value(val).map_err(|_| PROXY_PANEL_UNSUPPORTED_MSG.to_string())?;
        if let BridgeCommand::Select {
            ref group,
            ref node,
        } = cmd
        {
            for (field, v) in [("group", group.as_str()), ("node", node.as_str())] {
                if v.is_empty()
                    || v.len() > MAX_NATIVE_PANEL_IDENTIFIER_BYTES
                    || v.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return Err(format!("无效的代理组或节点 ({field})"));
                }
            }
        }
        Ok(cmd)
    }

    fn forward_to_panel_socket(
        socket_path: &Path,
        cmd: &BridgeCommand,
        expected_uid: u32,
        forbid_protected_server_gid: bool,
    ) -> Result<Vec<u8>, &'static str> {
        let mut stream =
            StdUnixStream::connect(socket_path).map_err(|_| PROXY_PANEL_UNAVAILABLE_MSG)?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let peer = inspect_unix_peer(stream.as_raw_fd()).map_err(|_| PROXY_PANEL_UNAVAILABLE_MSG)?;
        if peer.pid <= 1 || peer.uid != expected_uid || peer.ruid != peer.uid || peer.rgid != peer.gid {
            return Err(PROXY_PANEL_UNAVAILABLE_MSG);
        }
        if forbid_protected_server_gid {
            let bad_gid =
                protected_gid_for_uid(expected_uid).ok_or(PROXY_PANEL_UNAVAILABLE_MSG)?;
            if peer.gid == bad_gid {
                return Err(PROXY_PANEL_UNAVAILABLE_MSG);
            }
        }

        let mut req_bytes =
            serde_json::to_vec(cmd).map_err(|_| PROXY_PANEL_UNAVAILABLE_MSG)?;
        req_bytes.push(b'\n');
        stream
            .write_all(&req_bytes)
            .map_err(|_| PROXY_PANEL_UNAVAILABLE_MSG)?;
        let _ = stream.flush();

        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let remaining = MAX_PANEL_RESPONSE_BYTES
                .saturating_add(1)
                .saturating_sub(out.len());
            if remaining == 0 {
                return Err(PROXY_PANEL_UNAVAILABLE_MSG);
            }
            let want = buf.len().min(remaining);
            let n = stream
                .read(&mut buf[..want])
                .map_err(|_| PROXY_PANEL_UNAVAILABLE_MSG)?;
            if n == 0 {
                return Err(PROXY_PANEL_UNAVAILABLE_MSG);
            }
            if let Some(nl) = buf[..n].iter().position(|&b| b == b'\n') {
                out.extend_from_slice(&buf[..nl]);
                if out.last() == Some(&b'\r') {
                    out.pop();
                }
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        if out.len() > MAX_PANEL_RESPONSE_BYTES {
            return Err(PROXY_PANEL_UNAVAILABLE_MSG);
        }
        let parsed: Value =
            serde_json::from_slice(&out).map_err(|_| PROXY_PANEL_UNAVAILABLE_MSG)?;
        if !parsed.is_object() {
            return Err(PROXY_PANEL_UNAVAILABLE_MSG);
        }
        Ok(out)
    }

    fn err_json_bytes(message: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "ok": false,
            "error": message,
        }))
        .unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"internal error\"}".to_vec())
    }

    /// Execute one fail-closed Chrome NativeMessagingHost request/response cycle:
    /// 1. Verify caller protected identity (`gid == 60000 + uid` when `require_protected_gid`),
    /// 2. Derive expected Chromium extension ID from `ProxyPanel/manifest.json` & verify `origin_arg`,
    /// 3. Read one `<= 48 KiB` length-prefixed NativeMessagingHost frame,
    /// 4. Parse strictly against the closed 5-primitive allowlist (`status`/`block`/`resume`/`list`/`select`),
    /// 5. Forward to authenticated `proxy-panel.sock` and write one length-prefixed JSON reply.
    pub fn run_proxy_panel_bridge_io(
        origin_arg: Option<&str>,
        cfg: &NativePanelBridgeConfig,
        stdin: &mut dyn Read,
        stdout: &mut dyn Write,
    ) -> io::Result<()> {
        let response_bytes = (|| -> Result<Vec<u8>, String> {
            if cfg.require_protected_gid {
                verify_protected_id(cfg.identity).map_err(str::to_string)?;
            } else if cfg.identity.uid == 0 || cfg.identity.euid != cfg.identity.uid {
                return Err(PROXY_PANEL_DENIED_MSG.to_string());
            }

            let ext_id =
                compute_panel_extension_id(&cfg.extension_dir).map_err(str::to_string)?;
            let expected_origin = format!("chrome-extension://{ext_id}/");
            if origin_arg != Some(expected_origin.as_str()) {
                return Err(PROXY_PANEL_DENIED_MSG.to_string());
            }

            let frame = read_nm_frame(stdin).map_err(str::to_string)?;
            let cmd = parse_bridge_request(&frame)?;
            forward_to_panel_socket(
                &cfg.panel_socket,
                &cmd,
                cfg.identity.uid,
                cfg.forbid_protected_server_gid,
            )
            .map_err(str::to_string)
        })()
        .unwrap_or_else(|msg| err_json_bytes(&msg));

        write_nm_frame(stdout, &response_bytes)
    }
}

// ---------------------------------------------------------------------------
// 14. Comprehensive Unit & Async Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::VirtualClock;
    use crate::yaml_import::{
        parse_local_yaml_import, parse_node_uris, PreviewStore,
    };
    use std::collections::HashSet;
    use std::os::unix::fs::symlink;
    use std::sync::RwLock;
    use tempfile::Builder;
    use tokio::sync::Notify;

    fn make_private_tempdir() -> tempfile::TempDir {
        // Use short prefix under /tmp so macOS Unix socket sun_path stays well under 104 bytes.
        let dir = Builder::new()
            .prefix("cm-c-")
            .tempdir_in("/tmp")
            .expect("create short tempdir");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700))
            .expect("chmod 0o700 tempdir");
        dir
    }

    fn digest_a() -> String {
        "a".repeat(64)
    }

    fn digest_b() -> String {
        "b".repeat(64)
    }

    struct MockState {
        generation: u64,
        groups_revision: u64,
        mode: ProxyMode,
        manual: bool,
        ready: bool,
        firewall: bool,
        active_group: String,
        active_node: String,
        selection_mode: ProxySelectionMode,
        group_unshared: bool,
        failover_digest: String,
        enrolled_digest: Option<String>,
        active_snapshot: Option<SnapshotMetadata>,
        previous_snapshot: Option<SnapshotMetadata>,
        preview_store: PreviewStore,
        code_pid: Option<u32>,
        code_port: u16,
        code_launchers: HashSet<u32>,
        code_sessions: usize,
        standard_actions_seen: Vec<String>,
        delay_rate_limited: bool,
        block_dispatch: Option<Arc<Notify>>,
    }

    struct MockBackend {
        state: RwLock<MockState>,
        clock: Arc<VirtualClock>,
    }

    impl MockBackend {
        fn new() -> Self {
            let clock = Arc::new(VirtualClock::from_secs(10_000));
            let preview_store = PreviewStore::new(clock.clone());
            Self {
                state: RwLock::new(MockState {
                    generation: 7,
                    groups_revision: 1,
                    mode: ProxyMode::ExternalTun,
                    manual: false,
                    ready: true,
                    firewall: true,
                    active_group: "Proxy".to_string(),
                    active_node: "Tokyo-01".to_string(),
                    selection_mode: ProxySelectionMode::Automatic,
                    group_unshared: false,
                    failover_digest: digest_a(),
                    enrolled_digest: None,
                    active_snapshot: Some(SnapshotMetadata {
                        snapshot_id: "snap-1000-active".to_string(),
                        digest_v2: digest_a(),
                        created_at: 1000,
                        bootstrap_policy: BootstrapPolicy::IpOnlyZeroBootstrapDns,
                        node_count: 2,
                        entry_group: "Proxy".to_string(),
                    }),
                    previous_snapshot: Some(SnapshotMetadata {
                        snapshot_id: "snap-0900-prev".to_string(),
                        digest_v2: digest_b(),
                        created_at: 900,
                        bootstrap_policy: BootstrapPolicy::ExplicitBootstrapDns,
                        node_count: 1,
                        entry_group: "Proxy".to_string(),
                    }),
                    preview_store,
                    code_pid: Some(std::process::id()),
                    code_port: 19999,
                    code_launchers: HashSet::new(),
                    code_sessions: 0,
                    standard_actions_seen: Vec::new(),
                    delay_rate_limited: false,
                    block_dispatch: None,
                }),
                clock,
            }
        }
    }

    impl ConsoleBackend for MockBackend {
        fn handshake_info(&self) -> HandshakeInfo {
            HandshakeInfo {
                gateway_version: GATEWAY_VERSION.to_string(),
                gateway_pid: std::process::id(),
                experimental_builtin_allowed: true,
                dns_capture_verified: false,
            }
        }

        fn status_snapshot(&self) -> BoxFuture<'_, GatewayStatusEvent> {
            Box::pin(async move {
                let st = self.state.read().unwrap();
                let mut ev = GatewayStatusEvent::default();
                ev.ready = st.ready && !st.manual;
                ev.manual = st.manual;
                ev.firewall = st.firewall;
                ev.upstream = st.mode.upstream_port();
                ev.managed = st.mode.is_builtin();
                ev.port = st.code_port;
                ev.code_available = st
                    .code_pid
                    .map(|p| st.code_launchers.contains(&p))
                    .unwrap_or(false);
                ev.code_sessions = st.code_sessions;
                ev.proxy = ProxyStatusSummary {
                    mode: st.mode,
                    mode_experimental: st.mode.is_builtin(),
                    builtin_available: true,
                    builtin_configured: st.active_snapshot.is_some(),
                    dns_capture_verified: false,
                    dns_boundary_note: "内置模式不接管系统 TUN，不拦截 mDNSResponder/trustd/ICMP".into(),
                    dns_bootstrap_policy: st
                        .active_snapshot
                        .as_ref()
                        .map(|s| s.bootstrap_policy),
                    generation: st.generation,
                    groups_revision: st.groups_revision,
                    controller_ok: true,
                    upstream_port: st.mode.upstream_port(),
                    entry_group: Some(st.active_group.clone()),
                    active_leaf: Some(st.active_node.clone()),
                    active_protocol: Some("vless".to_string()),
                    selection_mode: st.selection_mode,
                    backup_summary: format_backup_summary(true, 0, 1),
                    backup_healthy_count: 0,
                    backup_total_count: 1,
                    leases: ProxyLeasesSummary {
                        tun_remaining_ms: 1_800,
                        vpn_remaining_ms: 42_000,
                        proxy_remaining_ms: 8_500,
                        audit_remaining_ms: 2_300,
                    },
                    block_reason: if ev.ready {
                        None
                    } else {
                        Some("手动断网".into())
                    },
                    pending_checks: Vec::new(),
                    failover: ProxyFailoverSummary {
                        state: if st.enrolled_digest.as_deref() == Some(st.failover_digest.as_str())
                        {
                            FailoverTrustState::Trusted
                        } else {
                            FailoverTrustState::Unenrolled
                        },
                        group: Some(st.active_group.clone()),
                        fallback_group: Some("AutoPool".to_string()),
                        members: vec!["Tokyo-01".to_string(), "Osaka-02".to_string()],
                        digest_v2: Some(st.failover_digest.clone()),
                        enrolled_digest_v2: st.enrolled_digest.clone(),
                        test_url: Some("https://www.gstatic.com/generate_204".to_string()),
                        rechecking: false,
                        last_recheck_ts: None,
                        next_recheck_in_ms: 0,
                        note: String::new(),
                    },
                    config: ProxyConfigSummary::from(&SnapshotStatus {
                        active: st.active_snapshot.clone(),
                        rollback_available: st.previous_snapshot.is_some(),
                        previous: st.previous_snapshot.clone(),
                    }),
                };
                ev
            })
        }

        fn proxy_list(&self) -> BoxFuture<'_, Result<ProxyListView, ConsoleRpcError>> {
            Box::pin(async move {
                let st = self.state.read().unwrap();
                Ok(ProxyListView {
                    mode: st.mode,
                    generation: st.generation,
                    groups_revision: st.groups_revision,
                    editable: !st.group_unshared,
                    readonly_reason: if st.group_unshared {
                        Some("专用组可能与其他应用共用，仅观察".into())
                    } else {
                        None
                    },
                    entry_group: Some(st.active_group.clone()),
                    groups: vec![ProxyListGroup {
                        name: st.active_group.clone(),
                        group_type: "Selector".to_string(),
                        current: Some(st.active_node.clone()),
                        selectable: !st.group_unshared,
                        members: vec![
                            ProxyListMember {
                                name: "Tokyo-01".to_string(),
                                kind: ProxyMemberKind::Leaf,
                                proxy_type: "vless".to_string(),
                                server_hint: Some("203.0.113.10:443".to_string()),
                                host_kind: Some("ip".to_string()),
                                tls: Some(true),
                                probe: ProxyNodeProbeView {
                                    state: "ok".to_string(),
                                    delay_ms: Some(42),
                                    cooldown_remaining_ms: 0,
                                    probed_at_unix_secs: Some(1000),
                                },
                            },
                            ProxyListMember {
                                name: "Osaka-02".to_string(),
                                kind: ProxyMemberKind::Leaf,
                                proxy_type: "trojan".to_string(),
                                server_hint: Some("203.0.113.20:443".to_string()),
                                host_kind: Some("ip".to_string()),
                                tls: Some(true),
                                probe: ProxyNodeProbeView::default(),
                            },
                        ],
                    }],
                })
            })
        }

        fn proxy_set_mode(
            &self,
            req: ProxySetModeRequest,
        ) -> BoxFuture<'_, Result<ProxySetModeResult, ConsoleRpcError>> {
            Box::pin(async move {
                let mut st = self.state.write().unwrap();
                validate_expected_generation(req.expected_generation, st.generation)?;
                if req.mode == ProxyMode::BuiltinAppOnly && st.active_snapshot.is_none() {
                    return Err(ConsoleRpcError::no_builtin_config(
                        "no validated built-in config imported yet",
                    ));
                }
                st.mode = req.mode;
                st.generation += 1;
                st.groups_revision += 1;
                Ok(ProxySetModeResult {
                    mode: st.mode,
                    generation: st.generation,
                    groups_revision: st.groups_revision,
                    restart_required: true,
                    message: format!("switched mode to {}", st.mode),
                })
            })
        }

        fn proxy_select(
            &self,
            req: ProxySelectRequest,
        ) -> BoxFuture<'_, Result<ProxySelectResult, ConsoleRpcError>> {
            Box::pin(async move {
                let mut st = self.state.write().unwrap();
                validate_expected_generation(req.expected_generation, st.generation)?;
                if st.group_unshared {
                    return Err(ConsoleRpcError::group_unshared(
                        "external selector group is shared with other apps",
                    ));
                }
                if req.group != st.active_group
                    || !matches!(req.node.as_str(), "Tokyo-01" | "Osaka-02")
                {
                    return Err(ConsoleRpcError::invalid_node("unknown group or leaf node"));
                }
                st.active_node = req.node.clone();
                st.selection_mode = ProxySelectionMode::Manual;
                st.generation += 1;
                st.groups_revision += 1;
                Ok(ProxySelectResult {
                    group: req.group,
                    node: req.node,
                    generation: st.generation,
                    groups_revision: st.groups_revision,
                    selection_mode: st.selection_mode,
                })
            })
        }

        fn proxy_probe_delay(
            &self,
            req: ProxyProbeDelayRequest,
        ) -> BoxFuture<'_, Result<ProxyProbeDelayResult, ConsoleRpcError>> {
            Box::pin(async move {
                let st = self.state.read().unwrap();
                if st.delay_rate_limited {
                    return Err(ConsoleRpcError::rate_limited(
                        "leaf node in 3s cooldown",
                        Some(2500),
                    ));
                }
                if !matches!(req.node.as_str(), "Tokyo-01" | "Osaka-02") {
                    return Err(ConsoleRpcError::invalid_node("unknown leaf node"));
                }
                Ok(ProxyProbeDelayResult {
                    node: req.node,
                    test_url: req
                        .test_url
                        .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string()),
                    delay_ms: 38,
                    probed_at_ns: self.clock.now_ns(),
                    cooldown_ms: 3_000,
                })
            })
        }

        fn proxy_trust_failover(
            &self,
            req: ProxyTrustFailoverRequest,
        ) -> BoxFuture<'_, Result<ProxyFailoverMutationResult, ConsoleRpcError>> {
            Box::pin(async move {
                let mut st = self.state.write().unwrap();
                validate_expected_generation(req.expected_generation, st.generation)?;
                validate_expected_digest(&req.expected_digest, &st.failover_digest)?;
                st.enrolled_digest = Some(st.failover_digest.clone());
                st.generation += 1;
                Ok(ProxyFailoverMutationResult {
                    generation: st.generation,
                    failover: ProxyFailoverSummary {
                        state: FailoverTrustState::Trusted,
                        group: Some(st.active_group.clone()),
                        fallback_group: Some("AutoPool".to_string()),
                        members: vec!["Tokyo-01".to_string(), "Osaka-02".to_string()],
                        digest_v2: Some(st.failover_digest.clone()),
                        enrolled_digest_v2: st.enrolled_digest.clone(),
                        test_url: Some("https://www.gstatic.com/generate_204".to_string()),
                        rechecking: false,
                        last_recheck_ts: None,
                        next_recheck_in_ms: 0,
                        note: "trusted".into(),
                    },
                })
            })
        }

        fn proxy_revoke_failover_trust(
            &self,
            req: ProxyRevokeFailoverRequest,
        ) -> BoxFuture<'_, Result<ProxyFailoverMutationResult, ConsoleRpcError>> {
            Box::pin(async move {
                let mut st = self.state.write().unwrap();
                validate_expected_generation(req.expected_generation, st.generation)?;
                st.enrolled_digest = None;
                st.generation += 1;
                Ok(ProxyFailoverMutationResult {
                    generation: st.generation,
                    failover: ProxyFailoverSummary {
                        state: FailoverTrustState::Unenrolled,
                        group: Some(st.active_group.clone()),
                        fallback_group: Some("AutoPool".to_string()),
                        members: vec!["Tokyo-01".to_string(), "Osaka-02".to_string()],
                        digest_v2: Some(st.failover_digest.clone()),
                        enrolled_digest_v2: None,
                        test_url: Some("https://www.gstatic.com/generate_204".to_string()),
                        rechecking: false,
                        last_recheck_ts: None,
                        next_recheck_in_ms: 0,
                        note: "revoked".into(),
                    },
                })
            })
        }

        fn proxy_import_preview(
            &self,
            req: ProxyImportPreviewRequest,
        ) -> BoxFuture<'_, Result<RedactedPreviewSummary, ConsoleRpcError>> {
            Box::pin(async move {
                let choice = req
                    .bootstrap_dns
                    .clone()
                    .unwrap_or(BootstrapDnsChoice::IpOnlyZeroBootstrap);
                let raw = req.raw_bytes().ok_or_else(|| {
                    ConsoleRpcError::invalid_node("missing import content bytes")
                })?;
                let import_res = match req.source_kind {
                    ImportSourceKind::LocalYaml => parse_local_yaml_import(raw, &choice)?,
                    ImportSourceKind::NodeUris => {
                        let text = std::str::from_utf8(raw).map_err(|_| {
                            ConsoleRpcError::invalid_node("node_uris input must be UTF-8")
                        })?;
                        parse_node_uris(text, &choice)?
                    }
                    ImportSourceKind::VergeOneShot => {
                        crate::yaml_import::parse_verge_one_shot_import(raw, &choice)?
                    }
                };
                let mut st = self.state.write().unwrap();
                let summary = st.preview_store.insert(import_res)?;
                Ok(summary)
            })
        }

        fn proxy_import_commit(
            &self,
            req: ProxyImportCommitRequest,
        ) -> BoxFuture<'_, Result<ProxyImportCommitResult, ConsoleRpcError>> {
            Box::pin(async move {
                let mut st = self.state.write().unwrap();
                validate_expected_generation(req.expected_generation, st.generation)?;
                let consumed = st
                    .preview_store
                    .consume(&req.preview_token, &req.expected_digest)?;
                let new_snap = SnapshotMetadata {
                    snapshot_id: format!("snap-commit-{}", st.generation + 1),
                    digest_v2: consumed.config_digest_v2,
                    created_at: 2000,
                    bootstrap_policy: if consumed.bootstrap_dns_policy
                        == "ip_only_zero_bootstrap_dns"
                    {
                        BootstrapPolicy::IpOnlyZeroBootstrapDns
                    } else {
                        BootstrapPolicy::ExplicitBootstrapDns
                    },
                    node_count: 1,
                    entry_group: consumed.entry_group,
                };
                st.previous_snapshot = st.active_snapshot.replace(new_snap.clone());
                st.generation += 1;
                st.groups_revision += 1;
                Ok(ProxyImportCommitResult {
                    generation: st.generation,
                    groups_revision: st.groups_revision,
                    snapshot: new_snap,
                    reloaded_core: st.mode.is_builtin(),
                    failover_review_required: true,
                })
            })
        }

        fn proxy_rollback_info(
            &self,
        ) -> BoxFuture<'_, Result<ProxyRollbackInfoResult, ConsoleRpcError>> {
            Box::pin(async move {
                let st = self.state.read().unwrap();
                Ok(ProxyRollbackInfoResult {
                    rollback_available: st.previous_snapshot.is_some(),
                    active: st.active_snapshot.clone(),
                    previous: st.previous_snapshot.clone(),
                })
            })
        }

        fn proxy_rollback(
            &self,
            req: ProxyRollbackRequest,
        ) -> BoxFuture<'_, Result<ProxyRollbackResult, ConsoleRpcError>> {
            Box::pin(async move {
                let mut st = self.state.write().unwrap();
                validate_expected_generation(req.expected_generation, st.generation)?;
                let prev = st.previous_snapshot.clone().ok_or_else(|| {
                    ConsoleRpcError::no_rollback_snapshot("no previous config snapshot")
                })?;
                if prev.snapshot_id != req.snapshot_id {
                    return Err(ConsoleRpcError::digest_mismatch("snapshot_id mismatch"));
                }
                validate_expected_digest(&req.expected_digest, &prev.digest_v2)?;
                let old_active = st.active_snapshot.replace(prev.clone());
                st.previous_snapshot = old_active;
                st.generation += 1;
                st.groups_revision += 1;
                Ok(ProxyRollbackResult {
                    generation: st.generation,
                    groups_revision: st.groups_revision,
                    snapshot: prev,
                    reloaded_core: st.mode.is_builtin(),
                    failover_review_required: true,
                })
            })
        }

        fn handle_standard_action(
            &self,
            _session_id: &str,
            action: StandardAction,
        ) -> BoxFuture<'_, Result<StandardActionResult, ConsoleRpcError>> {
            Box::pin(async move {
                let barrier = {
                    let st = self.state.read().unwrap();
                    st.block_dispatch.clone()
                };
                if let Some(notify) = barrier {
                    notify.notified().await;
                }
                let mut st = self.state.write().unwrap();
                st.standard_actions_seen
                    .push(action.action_name().to_string());
                match action {
                    StandardAction::Block => {
                        st.manual = true;
                        st.ready = false;
                        st.generation += 1;
                    }
                    StandardAction::Resume => {
                        st.manual = false;
                        st.generation += 1;
                    }
                    _ => {}
                }
                Ok(StandardActionResult {
                    message: Some(format!("handled {}", action.action_name())),
                    authorized: None,
                    data: None,
                })
            })
        }

        fn panel_status(&self) -> BoxFuture<'_, PanelStatusResponse> {
            Box::pin(async move {
                let st = self.state.read().unwrap();
                PanelStatusResponse {
                    ok: true,
                    ready: st.ready && !st.manual,
                    manual: st.manual,
                    firewall: st.firewall,
                    reason: if st.manual {
                        "手动断网".into()
                    } else {
                        "代理正常".into()
                    },
                    tun: true,
                    tun_reason: "TUN 已启用".into(),
                    vpn: true,
                    vpn_reason: "VPN 必检通过".into(),
                    log: vec!["gateway ready".into()],
                    managed: st.mode.is_builtin(),
                }
            })
        }

        fn panel_set_manual(&self, blocked: bool) -> BoxFuture<'_, PanelStatusResponse> {
            Box::pin(async move {
                {
                    let mut st = self.state.write().unwrap();
                    st.manual = blocked;
                    st.ready = !blocked;
                    st.generation += 1;
                }
                self.panel_status().await
            })
        }

        fn panel_list(&self) -> BoxFuture<'_, Result<PanelGroupsResponse, ConsoleRpcError>> {
            Box::pin(async move {
                let st = self.state.read().unwrap();
                Ok(PanelGroupsResponse {
                    ok: true,
                    groups: vec![PanelGroupView {
                        name: st.active_group.clone(),
                        group_type: "Selector".to_string(),
                        current: Some(st.active_node.clone()),
                        selectable: !st.group_unshared,
                        nodes: vec![
                            PanelNodeView {
                                name: "Tokyo-01".to_string(),
                                proxy_type: "vless".to_string(),
                                delay: Some(42),
                            },
                            PanelNodeView {
                                name: "Osaka-02".to_string(),
                                proxy_type: "trojan".to_string(),
                                delay: Some(55),
                            },
                        ],
                    }],
                })
            })
        }

        fn panel_select(
            &self,
            group: String,
            node: String,
        ) -> BoxFuture<'_, Result<PanelGroupsResponse, ConsoleRpcError>> {
            Box::pin(async move {
                {
                    let mut st = self.state.write().unwrap();
                    if st.group_unshared {
                        return Err(ConsoleRpcError::group_unshared(
                            "external selector group is shared",
                        ));
                    }
                    if group != st.active_group || !matches!(node.as_str(), "Tokyo-01" | "Osaka-02")
                    {
                        return Err(ConsoleRpcError::invalid_node("invalid group or node"));
                    }
                    st.active_node = node;
                    st.generation += 1;
                }
                self.panel_list().await
            })
        }

        fn code_status(&self) -> BoxFuture<'_, CodeStatusResponse> {
            Box::pin(async move {
                let st = self.state.read().unwrap();
                if !st.firewall {
                    return CodeStatusResponse::unavailable("防火墙监测尚未就绪");
                }
                if !st.ready || st.manual {
                    return CodeStatusResponse::unavailable("网关已阻断");
                }
                let Some(pid) = st.code_pid else {
                    return CodeStatusResponse::unavailable("启动器未就绪");
                };
                if !st.code_launchers.contains(&pid) {
                    return CodeStatusResponse::unavailable("Claude Code 启动器未就绪");
                }
                CodeStatusResponse::ready(pid, st.code_port)
            })
        }

        fn on_code_launcher_connected(&self, pid: u32) -> BoxFuture<'_, bool> {
            Box::pin(async move {
                let mut st = self.state.write().unwrap();
                st.code_launchers.insert(pid)
            })
        }

        fn on_code_launcher_disconnected(&self, pid: u32) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                let mut st = self.state.write().unwrap();
                st.code_launchers.remove(&pid);
            })
        }

        fn code_start_check(
            &self,
            _peer_pid: u32,
            launcher_pid: u32,
        ) -> BoxFuture<'_, Option<CodeStatusResponse>> {
            Box::pin(async move {
                let mut st = self.state.write().unwrap();
                if !st.firewall || !st.ready || st.manual {
                    return None;
                }
                if st.code_pid != Some(launcher_pid) || !st.code_launchers.contains(&launcher_pid) {
                    return None;
                }
                st.code_sessions += 1;
                Some(CodeStatusResponse::ready(launcher_pid, st.code_port))
            })
        }

        fn on_code_session_ended(&self, _peer_pid: u32) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                let mut st = self.state.write().unwrap();
                st.code_sessions = st.code_sessions.saturating_sub(1);
            })
        }
    }

    async fn read_json_line(reader: &mut BufReader<OwnedReadHalf>) -> Value {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .expect("timeout reading response line")
            .expect("io error reading response line");
        assert!(n > 0, "unexpected EOF waiting for JSON line");
        serde_json::from_str(&line).expect("valid JSON response line")
    }

    async fn send_json_line(writer: &mut OwnedWriteHalf, val: &Value) {
        let mut bytes = serde_json::to_vec(val).unwrap();
        bytes.push(b'\n');
        writer.write_all(&bytes).await.unwrap();
        writer.flush().await.unwrap();
    }

    async fn connect_and_hello(
        sock_path: &Path,
    ) -> (BufReader<OwnedReadHalf>, OwnedWriteHalf, String) {
        let stream = UnixStream::connect(sock_path).await.unwrap();
        let (rh, mut wh) = stream.into_split();
        let mut reader = BufReader::new(rh);
        send_json_line(
            &mut wh,
            &serde_json::json!({
                "v": 2,
                "id": 1,
                "action": "hello",
                "console_version": "0.7.0",
                "capabilities": ["proxy-v1"]
            }),
        )
        .await;
        let attached = read_json_line(&mut reader).await;
        assert_eq!(attached["v"], 2);
        assert_eq!(attached["event"], "attached");
        assert_eq!(attached["protocol"], 2);
        assert_eq!(attached["gateway_version"], "0.7.0");
        let sid = attached["session_id"].as_str().unwrap().to_string();
        assert_eq!(sid.len(), 32);
        assert!(sid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        (reader, wh, sid)
    }

    // ---- 1. Exclusive guard.lock Tests ----

    #[test]
    fn guard_lock_exclusive_and_symlink_and_dir_hardening() {
        let dir = make_private_tempdir();

        // First acquire succeeds and sets 0o600.
        let lock1 = GatewayLock::acquire(dir.path()).expect("first lock acquire");
        let meta = fs::symlink_metadata(lock1.path()).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert!(GatewayLock::probe_held(dir.path()).unwrap());

        // Second acquire fails with LockHeld (prevents dual 0.6.2 / 0.7.0 gateways).
        assert_eq!(
            GatewayLock::acquire(dir.path()).unwrap_err(),
            ConsoleError::LockHeld
        );

        // Dropping releases lock without unlinking guard.lock.
        let lock_path = lock1.path().to_path_buf();
        drop(lock1);
        assert!(lock_path.exists());
        assert!(!GatewayLock::probe_held(dir.path()).unwrap());

        // Legacy 0.6.2 guard.lock with 0o644 inside 0o700 dir is safely upgraded to 0o600 on acquire.
        fs::set_permissions(&lock_path, Permissions::from_mode(0o644)).unwrap();
        let lock2 = GatewayLock::acquire(dir.path()).expect("upgrade legacy 0.6.2 lock");
        assert_eq!(fs::symlink_metadata(&lock_path).unwrap().mode() & 0o777, 0o600);
        drop(lock2);

        // Symlink guard.lock MUST be rejected by O_NOFOLLOW.
        let dir_sym = make_private_tempdir();
        let decoy = dir_sym.path().join("decoy");
        fs::write(&decoy, b"x").unwrap();
        symlink(&decoy, dir_sym.path().join(GUARD_LOCK_FILE)).unwrap();
        assert!(matches!(
            GatewayLock::acquire(dir_sym.path()),
            Err(ConsoleError::InvalidLockFile(_))
        ));

        // World/group-readable support directory MUST be rejected.
        let dir_bad = make_private_tempdir();
        fs::set_permissions(dir_bad.path(), Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            GatewayLock::acquire(dir_bad.path()),
            Err(ConsoleError::InsecureSupportDir(_))
        ));
    }

    // ---- 2. All 16 Standard Error Codes & Backup Summary Helper ----

    #[test]
    fn all_16_error_codes_serialize_exact_names() {
        let expected = [
            "E_UNAUTHORIZED",
            "E_FRAME_TOO_LARGE",
            "E_UNKNOWN_ACTION",
            "E_STALE_GENERATION",
            "E_DIGEST_MISMATCH",
            "E_PREVIEW_EXPIRED",
            "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7",
            "E_UNSUPPORTED_PROTOCOL",
            "E_DNS_BOOTSTRAP_REQUIRED",
            "E_GROUP_UNSHARED",
            "E_INVALID_NODE",
            "E_RATE_LIMITED",
            "E_NO_BUILTIN_CONFIG",
            "E_BINARY_UNTRUSTED",
            "E_NO_ROLLBACK_SNAPSHOT",
            "E_HELPER_REJECTED",
        ];
        assert_eq!(ALL_CONSOLE_ERROR_CODES.len(), 16);
        for (code, name) in ALL_CONSOLE_ERROR_CODES.iter().zip(expected.iter()) {
            assert_eq!(code.as_str(), *name);
            let encoded = serde_json::to_string(code).unwrap();
            assert_eq!(encoded, format!("\"{name}\""));
            let decoded: ConsoleErrorCode = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, *code);
        }
    }

    #[test]
    fn backup_summary_helper_emits_exact_copy() {
        assert_eq!(
            format_backup_summary(true, 0, 0),
            "当前节点可用，暂无可确认的备用节点"
        );
        assert_eq!(
            format_backup_summary(true, 0, 3),
            "当前节点可用，暂无可确认的备用节点"
        );
        assert_eq!(
            format_backup_summary(true, 2, 3),
            "当前节点可用，另有 2/3 个已确认备用节点"
        );
        assert_eq!(
            format_backup_summary(false, 1, 2),
            "当前节点不可用，有 1/2 个已确认备用节点可切换"
        );
        assert_eq!(
            format_backup_summary(false, 0, 2),
            "当前节点与备用节点均未确认可用"
        );
    }

    // ---- 3. Peer Auth Policy Verification Tests ----

    #[test]
    fn console_and_panel_peer_policies_enforce_uid_gid_and_path() {
        let uid = 501;
        let gid = 20;
        let protected_gid = 60000 + uid;
        let console_path = PathBuf::from("/Applications/Clash Monitor.app/Contents/MacOS/ClashForClaude");
        let cli_path = PathBuf::from("/Applications/Clash Monitor.app/Contents/MacOS/cfc-cli");

        let console_policy =
            ConsolePeerPolicy::with_allowlist(uid, gid, vec![console_path.clone()]);

        // Valid ClashForClaude peer.
        let ok_console = PeerIdentity {
            uid,
            gid,
            ruid: uid,
            rgid: gid,
            pid: 4242,
            pid_version: Some(1),
            audit_token: None,
            executable_path: console_path.clone(),
        };
        assert!(console_policy.verify(&ok_console).is_ok());

        // Reject protected GID (60000+uid) even if expected_gid were misconfigured.
        let bad_pgid = PeerIdentity {
            gid: protected_gid,
            rgid: protected_gid,
            ..ok_console.clone()
        };
        assert!(console_policy.verify(&bad_pgid).is_err());

        // Reject mismatched ruid/rgid even when euid/egid match.
        let bad_rgid = PeerIdentity {
            rgid: protected_gid,
            ..ok_console.clone()
        };
        assert!(console_policy.verify(&bad_rgid).is_err());

        // Reject wrong UID.
        let bad_uid = PeerIdentity {
            uid: uid + 1,
            ruid: uid + 1,
            ..ok_console.clone()
        };
        assert!(console_policy.verify(&bad_uid).is_err());

        // Reject wrong binary path.
        let bad_path = PeerIdentity {
            executable_path: cli_path.clone(),
            ..ok_console.clone()
        };
        assert!(console_policy.verify(&bad_path).is_err());

        // Panel policy strictly accepts uid == self && gid == 60000 + uid + cfc-cli.
        let panel_policy = PanelPeerPolicy {
            expected_uid: uid,
            expected_protected_gid: protected_gid,
            allowed_panel_executables: vec![cli_path.clone()],
            allowed_code_executables: vec![cli_path.clone()],
            allow_ordinary_gid_code_status: true,
        };
        let ok_panel = PeerIdentity {
            uid,
            gid: protected_gid,
            ruid: uid,
            rgid: protected_gid,
            pid: 4243,
            pid_version: Some(2),
            audit_token: None,
            executable_path: cli_path,
        };
        assert!(panel_policy.verify_panel_primitive(&ok_panel).is_ok());
        // Ordinary GID cannot call panel primitives, ONLY code-status.
        assert!(panel_policy.verify_panel_primitive(&ok_console).is_err());
        assert!(panel_policy.verify_code_status(&ok_console).is_ok());
        // Protected GID with wrong binary cannot call panel primitives.
        assert!(panel_policy
            .verify_panel_primitive(&PeerIdentity {
                executable_path: console_path,
                ..ok_panel.clone()
            })
            .is_err());
    }

    // ---- 4. `console-v2.sock` Handshake, Monotonic ID, Unknown Fields, Line Caps, All 10 Proxy RPCs & Standard Actions ----

    #[tokio::test]
    async fn console_v2_full_protocol_rpcs_and_security_invariants() {
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());
        let mut cfg = ConsoleServerConfig::for_tests().unwrap();
        cfg.status_broadcast_interval = Duration::from_secs(60); // avoid interleaving in deterministic RPC test
        let server = ConsoleServer::bind(dir.path(), cfg, backend.clone()).unwrap();
        let sock_path = server.socket_path().to_path_buf();

        // Socket permissions MUST be 0o600.
        assert_eq!(
            fs::symlink_metadata(&sock_path).unwrap().mode() & 0o777,
            0o600
        );

        let handle = server.start();
        let (mut reader, mut writer, sid) = connect_and_hello(&sock_path).await;

        // 1. Unknown action -> E_UNKNOWN_ACTION.
        send_json_line(
            &mut writer,
            &serde_json::json!({"v": 2, "id": 2, "session_id": sid, "action": "proxy.delete_everything"}),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["event"], "reply");
        assert_eq!(r["id"], 2);
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], "E_UNKNOWN_ACTION");

        // 2. Unknown field (deny_unknown_fields) rejected.
        send_json_line(
            &mut writer,
            &serde_json::json!({"v": 2, "id": 3, "session_id": sid, "action": "proxy.list", "extra": 123}),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);

        // 3. Wrong protocol version ("v": 1) rejected.
        send_json_line(
            &mut writer,
            &serde_json::json!({"v": 1, "id": 4, "session_id": sid, "action": "proxy.list"}),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], "E_UNAUTHORIZED");

        // 4. Non-monotonic id (id <= previous accepted id 1? Note: failed parse id didn't advance,
        //    so let's execute a valid request id=5 then replay id=5).
        send_json_line(
            &mut writer,
            &serde_json::json!({"v": 2, "id": 5, "session_id": sid, "action": "proxy.list"}),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["id"], 5);
        let list_json = serde_json::to_string(&r).unwrap();
        assert!(!list_json.contains("uuid"));
        assert!(!list_json.contains("password"));
        assert!(!list_json.contains("reality-opts"));

        // Replay id=5 -> E_UNAUTHORIZED.
        send_json_line(
            &mut writer,
            &serde_json::json!({"v": 2, "id": 5, "session_id": sid, "action": "proxy.list"}),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], "E_UNAUTHORIZED");

        // 5. Wrong session_id -> E_UNAUTHORIZED.
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 6, "session_id": "0".repeat(32),
                "action": "proxy.select", "expected_generation": 7,
                "group": "Proxy", "node": "Osaka-02"
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], "E_UNAUTHORIZED");

        // 6. Normal command > 8 KiB -> E_FRAME_TOO_LARGE!
        let oversized_normal = serde_json::json!({
            "v": 2, "id": 7, "session_id": sid,
            "action": "proxy.select", "expected_generation": 7,
            "group": "Proxy", "node": "a".repeat(9_000)
        });
        send_json_line(&mut writer, &oversized_normal).await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], "E_FRAME_TOO_LARGE");

        // 7. Stale expected_generation on proxy.select -> E_STALE_GENERATION.
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 8, "session_id": sid,
                "action": "proxy.select", "expected_generation": 1,
                "group": "Proxy", "node": "Osaka-02"
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], "E_STALE_GENERATION");

        // 8. Valid proxy.select succeeds and increments generation 7 -> 8.
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 9, "session_id": sid,
                "action": "proxy.select", "expected_generation": 7,
                "group": "Proxy", "node": "Osaka-02"
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["generation"], 8);
        assert_eq!(r["data"]["selection_mode"], "manual");

        // 9. proxy.probe_delay: disallowed URL rejected; valid node succeeds.
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 10, "session_id": sid,
                "action": "proxy.probe_delay", "node": "Tokyo-01",
                "test_url": "https://evil.example/ssrf"
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], "E_INVALID_NODE");

        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 11, "session_id": sid,
                "action": "proxy.probe_delay", "node": "Tokyo-01"
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["delay_ms"], 38);

        // 10. proxy.trust_failover (digest mismatch then match) + proxy.revoke_failover_trust.
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 12, "session_id": sid,
                "action": "proxy.trust_failover",
                "expected_generation": 8,
                "expected_digest": digest_b()
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], "E_DIGEST_MISMATCH");

        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 13, "session_id": sid,
                "action": "proxy.trust_failover",
                "expected_generation": 8,
                "expected_digest": digest_a()
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["failover"]["state"], "trusted");
        assert_eq!(r["data"]["generation"], 9);

        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 14, "session_id": sid,
                "action": "proxy.revoke_failover_trust",
                "expected_generation": 9
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["failover"]["state"], "unenrolled");
        assert_eq!(r["data"]["generation"], 10);

        // 11. proxy.import_preview rejects remote HTTP(S) subscription URL with E_SUBSCRIPTION_UNSUPPORTED_IN_0_7.
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 15, "session_id": sid,
                "action": "proxy.import_preview",
                "source_kind": "node_uris",
                "content": "https://sub.example.com/clash.yaml"
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7");

        // 12. proxy.import_preview allows > 8 KiB (up to 768 KiB) YAML with padding comments,
        //     redacts secrets completely, then proxy.import_commit commits using preview_token + expected_digest.
        let secret_uuid = "11111111-2222-4333-8444-555555555555";
        let padding = "# comment padding line\n".repeat(500); // > 11 KiB > 8 KiB normal cap!
        let large_yaml = format!(
            "{padding}proxies:\n  - name: Tokyo-IP\n    type: vless\n    server: 203.0.113.10\n    port: 443\n    uuid: {secret_uuid}\n    tls: true\n    servername: edge.example.com\n"
        );
        assert!(large_yaml.len() > MAX_NORMAL_LINE_BYTES);
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 16, "session_id": sid,
                "action": "proxy.import_preview",
                "source_kind": "local_yaml",
                "content": large_yaml,
                "bootstrap_dns": {"policy": "ip_only_zero_bootstrap"}
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], true, "large import_preview failed: {r}");
        let preview_raw = serde_json::to_string(&r).unwrap();
        assert!(!preview_raw.contains(secret_uuid), "UUID leaked in preview!");
        let preview_token = r["data"]["preview_token"].as_str().unwrap().to_string();
        let preview_digest = r["data"]["config_digest_v2"].as_str().unwrap().to_string();

        // Commit preview (gen 10 -> 11).
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 17, "session_id": sid,
                "action": "proxy.import_commit",
                "expected_generation": 10,
                "preview_token": preview_token,
                "expected_digest": preview_digest
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["generation"], 11);

        // Reusing one-time preview_token -> E_PREVIEW_EXPIRED.
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 18, "session_id": sid,
                "action": "proxy.import_commit",
                "expected_generation": 11,
                "preview_token": preview_token,
                "expected_digest": preview_digest
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], "E_PREVIEW_EXPIRED");

        // 13. proxy.rollback_info & proxy.rollback (gen 11 -> 12).
        send_json_line(
            &mut writer,
            &serde_json::json!({"v": 2, "id": 19, "session_id": sid, "action": "proxy.rollback_info"}),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["rollback_available"], true);
        let prev_id = r["data"]["previous"]["snapshot_id"].as_str().unwrap().to_string();
        let prev_digest = r["data"]["previous"]["digest_v2"].as_str().unwrap().to_string();

        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 20, "session_id": sid,
                "action": "proxy.rollback",
                "expected_generation": 11,
                "snapshot_id": prev_id,
                "expected_digest": prev_digest
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["generation"], 12);

        // 14. proxy.set_mode requires acknowledge_experimental=true for builtin_app_only.
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 21, "session_id": sid,
                "action": "proxy.set_mode",
                "expected_generation": 12,
                "mode": "builtin_app_only",
                "acknowledge_experimental": false
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], "E_UNAUTHORIZED");

        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2, "id": 22, "session_id": sid,
                "action": "proxy.set_mode",
                "expected_generation": 12,
                "mode": "builtin_app_only",
                "acknowledge_experimental": true
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["mode"], "builtin_app_only");
        assert_eq!(r["data"]["generation"], 13);

        // 15. All 18 standard actions parse and dispatch cleanly.
        let std_cmds = vec![
            serde_json::json!({"v":2,"id":30,"session_id":sid,"action":"authorize"}),
            serde_json::json!({"v":2,"id":31,"session_id":sid,"action":"auto-authorize","target":"claude"}),
            serde_json::json!({"v":2,"id":32,"session_id":sid,"action":"block"}),
            serde_json::json!({"v":2,"id":33,"session_id":sid,"action":"resume"}),
            serde_json::json!({"v":2,"id":34,"session_id":sid,"action":"launch","target":"claude"}),
            serde_json::json!({"v":2,"id":35,"session_id":sid,"action":"setup"}),
            serde_json::json!({"v":2,"id":36,"session_id":sid,"action":"santa"}),
            serde_json::json!({"v":2,"id":37,"session_id":sid,"action":"check-updates"}),
            serde_json::json!({"v":2,"id":38,"session_id":sid,"action":"desktop-prepare"}),
            serde_json::json!({"v":2,"id":39,"session_id":sid,"action":"desktop-cancel"}),
            serde_json::json!({"v":2,"id":40,"session_id":sid,"action":"desktop-rollback"}),
            serde_json::json!({"v":2,"id":41,"session_id":sid,"action":"monitor-apply"}),
            serde_json::json!({"v":2,"id":42,"session_id":sid,"action":"santa-install"}),
            serde_json::json!({"v":2,"id":43,"session_id":sid,"action":"sample-dns"}),
            serde_json::json!({"v":2,"id":44,"session_id":sid,"action":"auto-upgrade","target":"on"}),
            serde_json::json!({"v":2,"id":45,"session_id":sid,"action":"update-interval","target":"24"}),
            serde_json::json!({"v":2,"id":46,"session_id":sid,"action":"console-ready","target":"0.7.0"}),
        ];
        for cmd in std_cmds {
            let expected_id = cmd["id"].as_u64().unwrap();
            send_json_line(&mut writer, &cmd).await;
            let reply = read_json_line(&mut reader).await;
            assert_eq!(reply["id"], expected_id);
            assert_eq!(reply["ok"], true, "std action failed: {reply}");
        }

        // 16. `quit` replies ok and signals QuitRequested stop reason.
        let mut stop_rx = handle.subscribe_stop();
        send_json_line(
            &mut writer,
            &serde_json::json!({"v": 2, "id": 47, "session_id": sid, "action": "quit"}),
        )
        .await;
        let reply = read_json_line(&mut reader).await;
        assert_eq!(reply["id"], 47);
        assert_eq!(reply["ok"], true);
        tokio::time::timeout(Duration::from_secs(2), stop_rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*stop_rx.borrow(), Some(ConsoleStopReason::QuitRequested));

        handle.shutdown().await;
        assert!(!sock_path.exists());
    }

    // ---- 5. Max 4 Clients, 256 KiB Drop-on-Slow, 64 Bounded Command Queue, 500ms Status ----

    #[tokio::test]
    async fn console_v2_enforces_4_client_cap_and_500ms_status_and_zero_secrets() {
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());
        let mut cfg = ConsoleServerConfig::for_tests().unwrap();
        cfg.status_broadcast_interval = Duration::from_millis(60);
        let server = ConsoleServer::bind(dir.path(), cfg, backend).unwrap();
        let sock_path = server.socket_path().to_path_buf();
        let handle = server.start();

        let mut clients = Vec::new();
        for _ in 0..MAX_CONSOLE_CLIENTS {
            clients.push(connect_and_hello(&sock_path).await);
        }
        assert_eq!(handle.connected_clients(), MAX_CONSOLE_CLIENTS);

        // 5th client MUST be rejected immediately (EOF on read).
        let extra = UnixStream::connect(&sock_path).await.unwrap();
        let (rh, mut wh) = extra.into_split();
        let mut extra_reader = BufReader::new(rh);
        let _ = wh
            .write_all(b"{\"v\":2,\"id\":1,\"action\":\"hello\"}\n")
            .await;
        let mut buf = String::new();
        let n = tokio::time::timeout(Duration::from_secs(1), extra_reader.read_line(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "5th concurrent client should be closed immediately");

        // First client receives periodic lightweight `status` + `status.proxy` with exact backup copy and zero secrets.
        let status_evt = read_json_line(&mut clients[0].0).await;
        assert_eq!(status_evt["v"], 2);
        assert_eq!(status_evt["event"], "status");
        assert_eq!(
            status_evt["proxy"]["backup_summary"],
            "当前节点可用，暂无可确认的备用节点"
        );
        let serialized = serde_json::to_string(&status_evt).unwrap();
        assert!(serialized.len() < 4096);
        assert!(!serialized.contains("uuid"));
        assert!(!serialized.contains("password"));
        assert!(!serialized.contains("public-key"));

        drop(clients);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn console_v2_drops_slow_client_exceeding_256kib_without_blocking_fast_client() {
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());
        let mut cfg = ConsoleServerConfig::for_tests().unwrap();
        cfg.status_broadcast_interval = Duration::from_secs(60);
        // Use a realistic 256 KiB write buffer cap and fill beyond kernel + 256 KiB buffer.
        assert_eq!(cfg.write_buffer_limit, CONSOLE_WRITE_BUFFER_LIMIT);
        let server = ConsoleServer::bind(dir.path(), cfg, backend).unwrap();
        let sock_path = server.socket_path().to_path_buf();
        let handle = server.start();

        let (mut fast_reader, _fast_writer, _sid1) = connect_and_hello(&sock_path).await;
        let (_slow_reader, _slow_writer, _sid2) = connect_and_hello(&sock_path).await;
        assert_eq!(handle.connected_clients(), 2);

        // Publish large info frames until the unread slow client's 256 KiB buffer overflows and gets dropped.
        let big_msg = "x".repeat(48 * 1024);
        let mut fast_received = 0usize;
        for _ in 0..40 {
            let _ = handle.publish_event(&ConsoleEvent::info(big_msg.clone(), None));
            // Fast client drains each event immediately so it never hits 256 KiB.
            let msg = read_json_line(&mut fast_reader).await;
            assert_eq!(msg["event"], "info");
            fast_received += 1;
            if handle.connected_clients() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(fast_received >= 1);
        assert_eq!(
            handle.connected_clients(),
            1,
            "slow unread client should have been dropped while fast client stays connected"
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn console_v2_enforces_64_bounded_command_queue() {
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());
        let barrier = Arc::new(Notify::new());
        backend.state.write().unwrap().block_dispatch = Some(barrier.clone());

        let mut cfg = ConsoleServerConfig::for_tests().unwrap();
        cfg.status_broadcast_interval = Duration::from_secs(60);
        cfg.command_queue_capacity = 4; // small bounded capacity for deterministic saturation test
        let server = ConsoleServer::bind(dir.path(), cfg, backend).unwrap();
        let sock_path = server.socket_path().to_path_buf();
        let handle = server.start();

        let (mut reader, mut writer, sid) = connect_and_hello(&sock_path).await;

        // 1 in-flight (blocked on barrier) + 4 queued + 1 overflow = 6 requests.
        for id in 2..=7u64 {
            send_json_line(
                &mut writer,
                &serde_json::json!({"v": 2, "id": id, "session_id": sid, "action": "setup"}),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // The 6th request overflows the bounded queue and immediately replies E_RATE_LIMITED.
        let overflow = read_json_line(&mut reader).await;
        assert_eq!(overflow["ok"], false);
        assert_eq!(overflow["code"], "E_RATE_LIMITED");

        // Unblock barrier so queued commands finish cleanly before shutdown.
        for _ in 0..10 {
            barrier.notify_one();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn console_v2_rejects_unauthenticated_path_and_pre_hello_commands() {
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());

        // 1. Wrong executable allowlist drops connection immediately.
        let mut bad_cfg = ConsoleServerConfig::for_tests().unwrap();
        bad_cfg.peer_policy.allowed_executables =
            vec![PathBuf::from("/Applications/NonExistent.app/Contents/MacOS/ClashForClaude")];
        let server = ConsoleServer::bind(dir.path(), bad_cfg, backend.clone()).unwrap();
        let sock = server.socket_path().to_path_buf();
        let handle = server.start();

        let stream = UnixStream::connect(&sock).await.unwrap();
        let (rh, mut wh) = stream.into_split();
        let _ = wh
            .write_all(b"{\"v\":2,\"id\":1,\"action\":\"hello\"}\n")
            .await;
        let mut r = BufReader::new(rh);
        let mut s = String::new();
        let n = tokio::time::timeout(Duration::from_secs(1), r.read_line(&mut s))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "unallowed peer path must be rejected before hello");
        handle.shutdown().await;

        // 2. Sending a command before `hello` -> E_UNAUTHORIZED.
        let mut ok_cfg = ConsoleServerConfig::for_tests().unwrap();
        ok_cfg.status_broadcast_interval = Duration::from_secs(60);
        let server2 = ConsoleServer::bind(dir.path(), ok_cfg, backend).unwrap();
        let sock2 = server2.socket_path().to_path_buf();
        let handle2 = server2.start();

        let stream2 = UnixStream::connect(&sock2).await.unwrap();
        let (rh2, mut wh2) = stream2.into_split();
        let mut r2 = BufReader::new(rh2);
        send_json_line(
            &mut wh2,
            &serde_json::json!({"v": 2, "id": 1, "action": "proxy.list"}),
        )
        .await;
        let reply = read_json_line(&mut r2).await;
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["code"], "E_UNAUTHORIZED");
        handle2.shutdown().await;
    }

    // ---- 6. Restricted `proxy-panel.sock` Tests (5 Primitives + Forbidden Actions + `claude-guard`) ----

    async fn panel_call_raw(sock: &Path, line: &[u8]) -> (BufReader<OwnedReadHalf>, OwnedWriteHalf) {
        let stream = UnixStream::connect(sock).await.unwrap();
        let (rh, mut wh) = stream.into_split();
        wh.write_all(line).await.unwrap();
        wh.write_all(b"\n").await.unwrap();
        wh.flush().await.unwrap();
        (BufReader::new(rh), wh)
    }

    #[tokio::test]
    async fn proxy_panel_allows_only_5_primitives_and_rejects_privileged_actions() {
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());
        let cfg = ProxyPanelServerConfig::for_tests().unwrap();
        let server = ProxyPanelServer::bind(dir.path(), cfg, backend.clone()).unwrap();
        let sock = server.socket_path().to_path_buf();
        assert_eq!(fs::symlink_metadata(&sock).unwrap().mode() & 0o777, 0o600);
        let handle = server.start();

        // 1. status (plain + JSON)
        let (mut r, _w) = panel_call_raw(&sock, b"status").await;
        let st = read_json_line(&mut r).await;
        assert_eq!(st["ok"], true);
        assert_eq!(st["ready"], true);

        // 2. block
        let (mut r, _w) = panel_call_raw(&sock, br#"{"action":"block"}"#).await;
        let st = read_json_line(&mut r).await;
        assert_eq!(st["ok"], true);
        assert_eq!(st["manual"], true);

        // 3. resume
        let (mut r, _w) = panel_call_raw(&sock, b"resume").await;
        let st = read_json_line(&mut r).await;
        assert_eq!(st["ok"], true);
        assert_eq!(st["manual"], false);

        // 4. list
        let (mut r, _w) = panel_call_raw(&sock, br#"{"action":"list"}"#).await;
        let list = read_json_line(&mut r).await;
        assert_eq!(list["ok"], true);
        assert_eq!(list["groups"][0]["current"], "Tokyo-01");

        // 5. select
        let (mut r, _w) = panel_call_raw(
            &sock,
            br#"{"action":"select","group":"Proxy","node":"Osaka-02"}"#,
        )
        .await;
        let sel = read_json_line(&mut r).await;
        assert_eq!(sel["ok"], true);
        assert_eq!(sel["groups"][0]["current"], "Osaka-02");

        // Forbidden actions MUST NEVER succeed on proxy-panel.sock!
        for forbidden in [
            r#"{"action":"import"}"#,
            r#"{"action":"proxy.import_preview","source_kind":"local_yaml","content":"x"}"#,
            r#"{"action":"set_mode","mode":"builtin_app_only"}"#,
            r#"{"action":"proxy.set_mode","mode":"builtin_app_only"}"#,
            r#"{"action":"rollback"}"#,
            r#"{"action":"proxy.rollback"}"#,
            r#"{"action":"trust_failover"}"#,
            r#"{"action":"proxy.trust_failover"}"#,
            r#"{"action":"revoke_failover_trust"}"#,
            r#"{"action":"quit"}"#,
            r#"{"action":"authorize"}"#,
            r#"{"action":"raw_controller","path":"/configs"}"#,
            r#"{"action":"status","extra_field":1}"#,
        ] {
            let (mut r, _w) = panel_call_raw(&sock, forbidden.as_bytes()).await;
            let resp = read_json_line(&mut r).await;
            assert_eq!(resp["ok"], false, "forbidden action succeeded: {forbidden}");
            assert_eq!(resp["code"], "E_UNAUTHORIZED");
        }

        handle.shutdown().await;
        assert!(!sock.exists());
    }

    #[tokio::test]
    async fn proxy_panel_code_channel_and_ordinary_gid_isolation_match_guard_py() {
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());

        // Phase A: Simulate ordinary GID caller (`expected_protected_gid = 60000 + uid != current_gid()`).
        let mut cfg_ordinary = ProxyPanelServerConfig::for_tests().unwrap();
        let real_protected_gid = protected_gid_for_uid(current_uid()).unwrap();
        cfg_ordinary.peer_policy = cfg_ordinary
            .peer_policy
            .with_protected_gid(real_protected_gid);

        let server_a = ProxyPanelServer::bind(dir.path(), cfg_ordinary, backend.clone()).unwrap();
        let sock_a = server_a.socket_path().to_path_buf();
        let handle_a = server_a.start();

        // Ordinary GID CAN query `code-status` (returns ok:false because launcher not registered yet).
        let (mut r, _w) = panel_call_raw(&sock_a, b"code-status").await;
        let cs = read_json_line(&mut r).await;
        assert_eq!(cs["ok"], false);

        // Ordinary GID MUST be silently closed on `block` and `status` and MUST NOT flip manual!
        let (mut r, _w) = panel_call_raw(&sock_a, b"block").await;
        let mut s = String::new();
        assert_eq!(r.read_line(&mut s).await.unwrap(), 0);
        assert!(!backend.state.read().unwrap().manual);

        handle_a.shutdown().await;

        // Phase B: Protected GID caller (configured to current_gid() for unprivileged test).
        let cfg_protected = ProxyPanelServerConfig::for_tests().unwrap();
        let server_b = ProxyPanelServer::bind(dir.path(), cfg_protected, backend.clone()).unwrap();
        let sock_b = server_b.socket_path().to_path_buf();
        let handle_b = server_b.start();

        // Register `code-listen`.
        let (_launcher_r, launcher_w) = panel_call_raw(&sock_b, b"code-listen").await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(handle_b.active_launcher_pids(), vec![std::process::id()]);

        // `code-status` now returns `{ok: true, pid, port}`.
        let (mut r, _w) = panel_call_raw(&sock_b, b"code-status").await;
        let cs = read_json_line(&mut r).await;
        assert_eq!(cs["ok"], true);
        assert_eq!(cs["pid"], std::process::id());
        assert_eq!(cs["port"], 19999);

        // Wrong launcher PID in `code-start 1` closes silently with empty EOF (matching test_claude_cli.py).
        let (mut r, _w) = panel_call_raw(&sock_b, b"code-start 1").await;
        let mut s = String::new();
        assert_eq!(r.read_line(&mut s).await.unwrap(), 0);

        // Valid `code-start <pid>` returns status JSON and increments active code sessions until EOF.
        let start_cmd = format!("code-start {}", std::process::id());
        let (mut sess_r, sess_w) = panel_call_raw(&sock_b, start_cmd.as_bytes()).await;
        let start_resp = read_json_line(&mut sess_r).await;
        assert_eq!(start_resp["ok"], true);
        assert_eq!(start_resp["port"], 19999);
        assert_eq!(handle_b.active_code_sessions(), 1);
        assert_eq!(backend.state.read().unwrap().code_sessions, 1);

        // Closing session and launcher drops counts back to 0 and marks code-status unavailable.
        drop(sess_r);
        drop(sess_w);
        drop(launcher_w);
        drop(_launcher_r);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(handle_b.active_code_sessions(), 0);
        assert_eq!(backend.state.read().unwrap().code_sessions, 0);
        assert!(handle_b.active_launcher_pids().is_empty());

        let (mut r, _w) = panel_call_raw(&sock_b, b"code-status").await;
        let cs = read_json_line(&mut r).await;
        assert_eq!(cs["ok"], false);

        handle_b.shutdown().await;
    }

    #[tokio::test]
    async fn console_v2_startup_idle_timeout_uses_clock_monotonic() {
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());
        let clock = Arc::new(VirtualClock::from_secs(5_000));
        let mut cfg = ConsoleServerConfig::for_tests().unwrap();
        cfg.clock = clock.clone();
        cfg.startup_idle_timeout = Some(Duration::from_secs(20));

        let server = ConsoleServer::bind(dir.path(), cfg, backend).unwrap();
        let handle = server.start();
        let mut stop_rx = handle.subscribe_stop();

        // Advance virtual monotonic clock by 19s -> still waiting.
        clock.advance_secs(19);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(*stop_rx.borrow(), None);

        // Advance past 20s -> triggers IdleStartupTimeout.
        clock.advance_secs(2);
        tokio::time::timeout(Duration::from_secs(2), stop_rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            *stop_rx.borrow(),
            Some(ConsoleStopReason::IdleStartupTimeout)
        );

        handle.shutdown().await;
    }

    #[test]
    fn socket_bind_refuses_to_unlink_regular_file_or_symlink() {
        let dir = make_private_tempdir();
        let foreign = dir.path().join(CONSOLE_V2_SOCKET_NAME);
        fs::write(&foreign, b"do not delete").unwrap();

        let backend = Arc::new(MockBackend::new());
        let cfg = ConsoleServerConfig::for_tests().unwrap();
        let err = ConsoleServer::bind(dir.path(), cfg, backend)
            .err()
            .expect("must reject non-socket entry");
        assert!(matches!(err, ConsoleError::InvalidSocketPath(_)));
        // Verify original file was NEVER unlinked!
        assert_eq!(fs::read(&foreign).unwrap(), b"do not delete");
    }

    #[test]
    fn production_policies_pin_sibling_executables_and_protected_gid() {
        let console_pol = ConsolePeerPolicy::production().unwrap();
        assert_eq!(console_pol.expected_uid, current_uid());
        assert_eq!(console_pol.expected_gid, current_gid());
        assert_eq!(console_pol.allowed_executables.len(), 1);
        assert_eq!(
            console_pol.allowed_executables[0]
                .file_name()
                .and_then(|s| s.to_str()),
            Some(SIBLING_CONSOLE_BINARY)
        );

        let panel_pol = PanelPeerPolicy::production().unwrap();
        assert_eq!(panel_pol.expected_uid, current_uid());
        assert_eq!(
            panel_pol.expected_protected_gid,
            protected_gid_for_uid(current_uid()).unwrap()
        );
        assert_eq!(panel_pol.allowed_panel_executables.len(), 1);
        assert_eq!(
            panel_pol.allowed_panel_executables[0]
                .file_name()
                .and_then(|s| s.to_str()),
            Some(SIBLING_CLI_BINARY)
        );
    }

    #[tokio::test]
    async fn console_v2_rejects_duplicate_keys_oversized_768kib_and_512kib_base64() {
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());
        let mut cfg = ConsoleServerConfig::for_tests().unwrap();
        cfg.status_broadcast_interval = Duration::from_secs(60);
        let server = ConsoleServer::bind(dir.path(), cfg, backend).unwrap();
        let sock = server.socket_path().to_path_buf();
        let handle = server.start();

        let (mut reader, mut writer, sid) = connect_and_hello(&sock).await;

        // 1. Duplicate JSON key rejected before reaching backend.
        let dup = format!(
            "{{\"v\":2,\"id\":2,\"session_id\":\"{sid}\",\"action\":\"proxy.list\",\"action\":\"quit\"}}\n"
        );
        writer.write_all(dup.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["event"], "error");
        assert_eq!(r["code"], "E_UNAUTHORIZED");

        // 2. content_base64 decoding to 512 KiB + 1 bytes -> E_FRAME_TOO_LARGE.
        let over_512k = vec![b'a'; MAX_IMPORT_INPUT_BYTES + 1];
        let b64_over = base64::engine::general_purpose::STANDARD.encode(&over_512k);
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2,
                "id": 3,
                "session_id": sid,
                "action": "proxy.import_preview",
                "source_kind": "local_yaml",
                "content_base64": b64_over
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], "E_FRAME_TOO_LARGE");

        // 3. Valid base64 YAML with Trojan password redacts secrets in reply & Debug.
        let secret_pass = "SuperSecretTrojanPass987654321!";
        let trojan_yaml = format!(
            "proxies:\n  - name: Trojan-IP\n    type: trojan\n    server: 203.0.113.30\n    port: 443\n    password: {secret_pass}\n    sni: edge.example.com\n"
        );
        let b64_ok = base64::engine::general_purpose::STANDARD.encode(trojan_yaml.as_bytes());
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2,
                "id": 4,
                "session_id": sid,
                "action": "proxy.import_preview",
                "source_kind": "local_yaml",
                "content_base64": b64_ok,
                "bootstrap_dns": {"policy": "ip_only_zero_bootstrap"}
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], true, "valid base64 preview failed: {r}");
        let raw_reply = serde_json::to_string(&r).unwrap();
        assert!(!raw_reply.contains(secret_pass));
        assert!(!raw_reply.contains("password"));

        // Verify Debug redaction on ProxyImportPreviewRequest too.
        let req = ProxyImportPreviewRequest::new(
            ImportSourceKind::LocalYaml,
            Some(trojan_yaml.into_bytes()),
            None,
            None,
        );
        let dbg = format!("{req:?}");
        assert!(!dbg.contains(secret_pass));
        assert!(dbg.contains(REDACTED_TEXT));

        // 4. Line > 768 KiB sends E_FRAME_TOO_LARGE error event and closes connection.
        let mut huge = Vec::with_capacity(MAX_IMPORT_PREVIEW_LINE_BYTES + 128);
        huge.extend_from_slice(b"{\"v\":2,\"id\":5,\"action\":\"proxy.import_preview\",\"pad\":\"");
        huge.resize(MAX_IMPORT_PREVIEW_LINE_BYTES + 64, b'x');
        huge.extend_from_slice(b"\"}\n");
        let _ = writer.write_all(&huge).await;
        let _ = writer.flush().await;
        let err_evt = read_json_line(&mut reader).await;
        assert_eq!(err_evt["event"], "error");
        assert_eq!(err_evt["code"], "E_FRAME_TOO_LARGE");
        let mut tail = String::new();
        assert_eq!(reader.read_line(&mut tail).await.unwrap(), 0);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn proxy_panel_rejects_wrong_binary_path_and_reports_unshared_group() {
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());

        // 1. Wrong executable path (even with matching GID) -> rejected silently on status/block/list/select.
        let mut bad_cfg = ProxyPanelServerConfig::for_tests().unwrap();
        bad_cfg.peer_policy = bad_cfg
            .peer_policy
            .with_allowed_panel_executables(vec![PathBuf::from(
                "/Applications/NonExistent.app/Contents/MacOS/cfc-cli",
            )]);
        let server_bad = ProxyPanelServer::bind(dir.path(), bad_cfg, backend.clone()).unwrap();
        let sock_bad = server_bad.socket_path().to_path_buf();
        let handle_bad = server_bad.start();

        let (mut r, _w) = panel_call_raw(&sock_bad, br#"{"action":"status"}"#).await;
        let mut line = String::new();
        assert_eq!(r.read_line(&mut line).await.unwrap(), 0);
        handle_bad.shutdown().await;

        // 2. Shared external group -> `select` returns E_GROUP_UNSHARED.
        backend.state.write().unwrap().group_unshared = true;
        let ok_cfg = ProxyPanelServerConfig::for_tests().unwrap();
        let server_ok = ProxyPanelServer::bind(dir.path(), ok_cfg, backend).unwrap();
        let sock_ok = server_ok.socket_path().to_path_buf();
        let handle_ok = server_ok.start();

        let (mut r, _w) = panel_call_raw(
            &sock_ok,
            br#"{"action":"select","group":"Proxy","node":"Osaka-02"}"#,
        )
        .await;
        let resp = read_json_line(&mut r).await;
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["code"], "E_GROUP_UNSHARED");
        handle_ok.shutdown().await;
    }

    #[tokio::test]
    async fn console_v2_reclaims_permit_on_half_closed_writer_epipe() {
        // 1. Direct regression for P0-2: when `run_console_writer` encounters a write
        //    error (`EPIPE`), it MUST set `closed = true` AND signal `cancel_tx(true)`
        //    so `handle_console_connection` immediately wakes and releases `client_sem`.
        let (server_sock, client_sock) = UnixStream::pair().expect("UnixStream::pair");
        let (_read_half, write_half) = server_sock.into_split();
        // Drop peer completely so server write immediately hits EPIPE!
        drop(client_sock);

        let (tx, rx) = mpsc::unbounded_channel::<Arc<[u8]>>();
        let queued = Arc::new(AtomicUsize::new(16));
        let closed = Arc::new(AtomicBool::new(false));
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let writer_task = tokio::spawn(run_console_writer(
            write_half,
            rx,
            Arc::clone(&queued),
            Arc::clone(&closed),
            cancel_tx,
            cancel_rx.clone(),
            shutdown_rx,
        ));
        tx.send(Arc::from(b"trigger-epipe-16".to_vec())).unwrap();

        // Reader cancel watch MUST fire promptly on writer EPIPE!
        tokio::time::timeout(Duration::from_secs(1), wait_watch_true(&mut cancel_rx))
            .await
            .expect("writer EPIPE must signal cancel_tx to wake reader and release permit");
        assert!(closed.load(Ordering::Acquire));
        writer_task.await.unwrap();

        // 2. End-to-end permit reclamation over > MAX_CONSOLE_CLIENTS (6) slow/dropped
        //    clients whose sockets remain unclosed on the client side!
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());
        let mut cfg = ConsoleServerConfig::for_tests().unwrap();
        cfg.status_broadcast_interval = Duration::from_secs(60);
        let server = ConsoleServer::bind(dir.path(), cfg, backend).unwrap();
        let sock = server.socket_path().to_path_buf();
        let handle = server.start();

        let mut kept_clients = Vec::new();
        for _ in 0..(MAX_CONSOLE_CLIENTS + 2) {
            let (reader, writer, _sid) = connect_and_hello(&sock).await;
            kept_clients.push((reader, writer));
            // Overflow per-client 256 KiB write limit without closing client socket:
            // `drop_slow` MUST cancel the reader and release `client_sem`!
            let big = "x".repeat(48 * 1024);
            for _ in 0..40 {
                let _ = handle.publish_event(&ConsoleEvent::info(big.clone(), None));
                if handle.connected_clients() == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(handle.connected_clients(), 0);
        }

        // Fresh client MUST still acquire a slot and complete `hello`!
        let fresh = connect_and_hello(&sock).await;
        assert_eq!(handle.connected_clients(), 1);
        drop(fresh);
        drop(kept_clients);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn console_v2_requires_session_id_on_mutating_actions_and_denies_nested_unknown_fields() {
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());
        let mut cfg = ConsoleServerConfig::for_tests().unwrap();
        cfg.status_broadcast_interval = Duration::from_secs(60);
        let server = ConsoleServer::bind(dir.path(), cfg, backend).unwrap();
        let sock = server.socket_path().to_path_buf();
        let handle = server.start();

        let (mut reader, mut writer, sid) = connect_and_hello(&sock).await;

        // 1. Mutating standard actions missing `session_id` MUST fail with E_UNAUTHORIZED.
        for (idx, missing_sid) in [
            serde_json::json!({"v":2,"id":2,"action":"block"}),
            serde_json::json!({"v":2,"id":3,"action":"resume"}),
            serde_json::json!({"v":2,"id":4,"action":"launch","target":"claude"}),
            serde_json::json!({"v":2,"id":5,"action":"quit"}),
            serde_json::json!({"v":2,"id":6,"action":"authorize"}),
        ]
        .into_iter()
        .enumerate()
        {
            send_json_line(&mut writer, &missing_sid).await;
            let r = read_json_line(&mut reader).await;
            assert_eq!(r["ok"], false, "case {idx} must reject missing session_id: {r}");
            assert_eq!(r["code"], "E_UNAUTHORIZED");
        }

        // 2. Nested unknown field inside `bootstrap_dns` MUST be rejected!
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2,
                "id": 10,
                "session_id": sid,
                "action": "proxy.import_preview",
                "source_kind": "local_yaml",
                "content": "proxies: []",
                "bootstrap_dns": {
                    "policy": "ip_only_zero_bootstrap",
                    "nameservers": ["1.1.1.1"],
                    "rogue_key": true
                }
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false, "nested unknown key must be rejected: {r}");
        assert_eq!(r["code"], "E_INVALID_NODE");

        // 3. Oversized secret string in wrong-typed field MUST NOT echo secret in error message!
        let secret_marker = "TOP_SECRET_SHOULD_NEVER_BE_ECHOED_987654321";
        send_json_line(
            &mut writer,
            &serde_json::json!({
                "v": 2,
                "id": 11,
                "session_id": sid,
                "action": "proxy.import_preview",
                "source_kind": secret_marker,
                "content": "proxies: []"
            }),
        )
        .await;
        let r = read_json_line(&mut reader).await;
        assert_eq!(r["ok"], false);
        assert!(
            !r.to_string().contains(secret_marker),
            "error response reflected untrusted field value: {r}"
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn proxy_panel_long_lived_code_sessions_never_starve_panel_rpcs() {
        let dir = make_private_tempdir();
        let backend = Arc::new(MockBackend::new());
        let mut cfg = ProxyPanelServerConfig::for_tests().unwrap();
        // Set tiny panel RPC cap (2) while opening 4 concurrent long-lived code-start sessions
        // + 1 code-listen launcher: emergency `status`/`block` MUST STILL SUCCEED!
        cfg.max_clients = 2;
        let server = ProxyPanelServer::bind(dir.path(), cfg, backend).unwrap();
        let sock = server.socket_path().to_path_buf();
        let handle = server.start();

        let (_lr, _lw) = panel_call_raw(&sock, b"code-listen").await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut sessions = Vec::new();
        let start_cmd = format!("code-start {}", std::process::id());
        for _ in 0..4 {
            let (mut sr, sw) = panel_call_raw(&sock, start_cmd.as_bytes()).await;
            let resp = read_json_line(&mut sr).await;
            assert_eq!(resp["ok"], true);
            sessions.push((sr, sw));
        }
        assert_eq!(handle.active_code_sessions(), 4);

        // Even with 4 long-lived code sessions + 1 launcher (> max_clients=2),
        // emergency `block` and `status` MUST NOT be starved!
        let (mut r, _w) = panel_call_raw(&sock, br#"{"action":"block"}"#).await;
        let resp = read_json_line(&mut r).await;
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["manual"], true);

        drop(sessions);
        handle.shutdown().await;
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn inspect_unix_peer_and_sec_code_validity_pass_on_self_pair() {
        let (a, _b) = UnixStream::pair().expect("UnixStream::pair");
        let peer = inspect_unix_peer(a.as_raw_fd()).expect("inspect_unix_peer on self");
        assert_eq!(peer.uid, current_uid());
        assert_eq!(peer.ruid, peer.uid);
        assert_eq!(peer.gid, current_gid());
        assert_eq!(peer.rgid, peer.gid);
        assert!(peer.audit_token.is_some());
        // macOS arm64 Rust test binaries are ad-hoc signed by the linker, so
        // SecCodeCopyGuestWithAttributes + SecCodeCheckValidity succeeds on self.
        let tok = peer.audit_token.unwrap();
        verify_peer_code_signature(tok).expect("SecCodeCheckValidity must pass on signed self");
    }
}

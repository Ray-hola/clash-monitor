//! Built-in Mihomo lifecycle primitives, explicit proxy mode persistence, isolated
//! Config Digest V2 disk pin storage with 4-state fail-closed V1→V2 migration,
//! atomic config snapshot/rollback store, bounded restart backoff tracker, and
//! rate-limited single-shot leaf delay probing over Unix domain sockets.
//!
//! Implements the Claude Monitor 0.7.0 M-1 architectural contracts
//! (`docs/M-1-ARCHITECTURE-DECISIONS.md` §0, §3.4, §5.1, §5.2, §6, §10.3):
//! 1. **Explicit Proxy Mode Persistence** (`proxy-mode.json`, `0o600`, atomic temp +
//!    `fsync` + `rename`): defaults strictly to [`ProxyMode::ExternalTun`] and NEVER
//!    auto-switches to [`ProxyMode::BuiltinAppOnly`] based on file or directory existence.
//! 2. **Isolated Disk Pin Store & 4-State Fail-Closed V1→V2 Migrator**:
//!    - External mode pins live strictly in `fallback-v2.sha256`; built-in mode pins
//!      live strictly in `managed-fallback-v2.sha256` (zero cross-mode leakage).
//!    - Every pin open uses `O_NOFOLLOW | O_NONBLOCK` + `fstat` verifying `S_ISREG`,
//!      `uid == getuid()`, `mode & 0o077 == 0`, and exact 68-byte format
//!      `^v2:[a-f0-9]{64}\n$`.
//!    - [`migrate_or_read_external_pin`] implements the 4-state fail-closed V1→V2
//!      state machine with pure-Rust [`v1_compat_digest`] matching 0.6.2
//!      `Sources/failover.py` (top-level sorted keys, nested insertion order preserved,
//!      `ensure_ascii=True` outer JSON). A corrupt `fallback-v2.sha256` NEVER falls back
//!      to `fallback-v1.sha256`.
//! 3. **Built-in Config Snapshot & Rollback Store** (`managed-config-active.json` +
//!    `managed-config-previous.json`, `0o600`, `O_NOFOLLOW`, atomic swap): tracks
//!    `snapshot_id`, `digest_v2`, `created_at`, `bootstrap_policy`, `node_count`, and
//!    `entry_group` with zero credentials exposed in metadata or debug views.
//! 4. **Bounded Restart Backoff Tracker** ([`RestartBackoff`]): `[1s, 2s, 5s, 15s]`
//!    backoff using `CLOCK_MONOTONIC` integer nanoseconds ([`MonotonicNs`]), capping at
//!    5 restarts per 5-minute window before latching a hard error requiring explicit
//!    user intervention — NEVER falling back to external port `7893` or direct.
//! 5. **Single-Shot Leaf Delay Probe Rate-Limiter & Unix HTTP Controller Client**
//!    ([`DelayLimiter`] + [`UnixHttpClient`]): 1 global concurrent probe, 3s per-node
//!    cooldown, fixed `TEST_URLS` allowlist, `timeout=3500ms`, `expected=204`, and
//!    outer 4s timeout cap.

use crate::clock::{Clock, SystemMonotonicClock};
use crate::digest::{
    canonical_json_bytes, external_failover_digest_v2, is_reserved_proxy_name,
    managed_config_digest_v2, parse_strict_json_bytes, sanitize_managed_config, sha256_hex,
    DigestError, MAX_CANONICAL_NODES, MAX_DEPTH, MAX_EXPANDED_BYTES, MAX_FALLBACK_MEMBERS,
    MAX_INPUT_BYTES, MIN_FALLBACK_MEMBERS, TEST_URLS as DIGEST_TEST_URLS,
    TIER1_IP_ONLY_BOOTSTRAP_NAMESERVER,
};
use crate::ipc::{
    ct_eq_slices, validate_helper_config_payload, IpcError, MAX_MANAGED_CONFIG_BYTES,
};
use crate::types::{
    Mode, MonotonicNs, EXTERNAL_UPSTREAM_PORT, MANAGED_UPSTREAM_PORT, NS_PER_MS, NS_PER_SEC,
};
use crate::yaml_import::{
    default_yaml_backend, OrderedYamlValue, ParseBudget as YamlParseBudget, YamlBackend,
};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

// ---------------------------------------------------------------------------
// Canonical Constants
// ---------------------------------------------------------------------------

/// Persisted explicit proxy mode filename inside the support directory.
pub const PROXY_MODE_FILE: &str = "proxy-mode.json";

/// Legacy 0.6.2 external failover pin filename (read-only during State-3 migration).
pub const EXTERNAL_PIN_V1_FILE: &str = "fallback-v1.sha256";

/// Canonical 0.7.0 external Clash Verge failover trust pin filename.
pub const EXTERNAL_PIN_V2_FILE: &str = "fallback-v2.sha256";

/// Canonical 0.7.0 built-in Mihomo failover trust pin filename (strictly isolated from external).
pub const MANAGED_PIN_V2_FILE: &str = "managed-fallback-v2.sha256";

/// Active validated built-in Mihomo configuration snapshot filename.
pub const MANAGED_CONFIG_ACTIVE_FILE: &str = "managed-config-active.json";

/// Previous validated built-in Mihomo configuration snapshot filename (rollback target).
pub const MANAGED_CONFIG_PREVIOUS_FILE: &str = "managed-config-previous.json";

/// Exact byte length of a legacy V1 pin file: `<64 lowercase hex>\n`.
pub const PIN_V1_BYTE_LEN: usize = 65;

/// Exact byte length of a canonical V2 pin file: `v2:<64 lowercase hex>\n`.
pub const PIN_V2_BYTE_LEN: usize = 68;

/// Prefix required on all canonical V2 pin files.
pub const PIN_V2_PREFIX: &str = "v2:";

/// Maximum allowed byte size of `proxy-mode.json`.
pub const MAX_PROXY_MODE_BYTES: usize = 4096;

/// Maximum allowed byte size of a persisted built-in config snapshot envelope
/// (sanitized IR <= 512 KiB plus bounded JSON metadata).
pub const MAX_SNAPSHOT_FILE_BYTES: usize = MAX_MANAGED_CONFIG_BYTES + 16 * 1024;

/// Bounded restart backoff schedule for built-in Mihomo crashes: `[1s, 2s, 5s, 15s]`.
pub const RESTART_BACKOFF_SCHEDULE_NS: [MonotonicNs; 4] = [
    NS_PER_SEC,
    2 * NS_PER_SEC,
    5 * NS_PER_SEC,
    15 * NS_PER_SEC,
];

/// Sliding window for counting built-in Mihomo restarts (5 minutes = 300s).
pub const RESTART_WINDOW_NS: MonotonicNs = 300 * NS_PER_SEC;

/// Maximum built-in Mihomo restarts permitted within [`RESTART_WINDOW_NS`] before
/// latching a hard error requiring explicit user intervention.
pub const MAX_RESTARTS_PER_WINDOW: usize = 5;

/// Global concurrent leaf delay probe cap (`docs/M-1-ARCHITECTURE-DECISIONS.md` §0).
pub const DELAY_PROBE_MAX_CONCURRENT: usize = 1;

/// Per-node cooldown between leaf delay probes in exact integer nanoseconds (`3s`).
pub const DELAY_PROBE_NODE_COOLDOWN_NS: MonotonicNs = 3 * NS_PER_SEC;

/// Fixed Mihomo controller `/delay` query `timeout` parameter in milliseconds (`3500ms`).
pub const DELAY_PROBE_TIMEOUT_MS: u64 = 3_500;

/// Fixed outer client timeout cap for a single leaf delay probe in milliseconds (`4000ms`).
pub const DELAY_PROBE_OUTER_CAP_MS: u64 = 4_000;

/// Fixed Mihomo controller `/delay` query `expected` status parameter (`204`).
pub const DELAY_PROBE_EXPECTED_STATUS: &str = "204";

/// Server-side allowlisted connectivity probe URLs (re-exported from [`crate::digest::TEST_URLS`]).
pub const TEST_URLS: &[&str] = DIGEST_TEST_URLS;

/// Default allowlisted URL for single-shot leaf delay probing.
pub const DEFAULT_DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";

/// Maximum HTTP response header section size read from a Unix controller socket (16 KiB).
pub const MAX_CONTROLLER_HEADER_BYTES: usize = 16 * 1024;

/// Maximum HTTP response headers accepted from a Unix controller socket.
pub const MAX_CONTROLLER_HEADERS: usize = 64;

/// Maximum response body size for `GET /configs` (64 KiB, matching `guard.py`).
pub const MAX_CONTROLLER_CONFIGS_BODY: usize = 64 * 1024;

/// Maximum response body size for `GET /proxies` (1 MiB, matching `guard.py`).
pub const MAX_CONTROLLER_PROXIES_BODY: usize = 1024 * 1024;

/// Maximum response body size for `GET /proxies/<leaf>/delay` (64 KiB, matching `failover.py`).
pub const MAX_CONTROLLER_DELAY_BODY: usize = 64 * 1024;

/// Default timeout for lightweight readonly controller queries (`/configs`, `/proxies`).
pub const DEFAULT_CONTROLLER_TIMEOUT_MS: u64 = 600;

const PERSISTED_PROXY_MODE_VERSION: u32 = 1;
const STORED_SNAPSHOT_VERSION: u32 = 1;
const MAX_COOLDOWN_TRACKED_NODES: usize = 512;
const MAX_LEAF_NAME_BYTES: usize = 256;

// ---------------------------------------------------------------------------
// Error Type (Zero Credential Interpolation)
// ---------------------------------------------------------------------------

/// Fail-closed error type for proxy mode persistence, pin storage, V1→V2
/// migration, config snapshot/rollback, restart backoff, and controller probing.
///
/// Never embeds proxy credentials (`uuid`, `password`, `public-key`, `short-id`,
/// or session auth tokens) in any variant or formatted output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MihomoError {
    /// Support directory failed ownership, permission (`0o700`), or symlink checks.
    InsecureDirectory(String),
    /// Persisted `proxy-mode.json` failed permissions, symlink, schema, or JSON checks.
    CorruptModeFile(String),
    /// Switching to or loading `builtin_app_only` without explicit experimental acknowledgement.
    ExperimentalAckRequired,
    /// Pin file failed `O_NOFOLLOW`/`fstat` (`S_ISREG`, uid, `0o600`, exact size) or syntax checks.
    CorruptPinFile { file: &'static str, detail: String },
    /// Invalid 64-char lowercase SHA-256 hex digest supplied by caller.
    InvalidDigestHex,
    /// State-3 V1→V2 migration requested without a live external failover candidate.
    MigrationCandidateRequired,
    /// State-3 V1→V2 migration rejected because `v1_compat_digest` did not match `fallback-v1.sha256`.
    V1MigrationMismatch,
    /// YAML 1.1 scalar ambiguity (`yes`/`no`/`on`/`off`/octal/underscore int) detected during V1 migration.
    Yaml11Ambiguity(String),
    /// Underlying Config Digest V2 or sanitizer rejection.
    Digest(String),
    /// Underlying helper-side closed-world JSON validation rejection.
    HelperValidation(String),
    /// Snapshot file on disk failed security, schema, or digest integrity checks.
    CorruptSnapshot { file: &'static str, detail: String },
    /// Rollback requested when `managed-config-previous.json` does not exist.
    NoRollbackSnapshot,
    /// Rollback `expected_snapshot_id` did not match `managed-config-previous.json`.
    SnapshotIdMismatch { expected: String, actual: String },
    /// Rollback or verification `expected_digest_v2` did not match.
    DigestMismatch,
    /// Invalid or non-leaf proxy/group identifier.
    InvalidNode(String),
    /// Delay probe URL is not in the fixed `TEST_URLS` allowlist.
    DisallowedTestUrl,
    /// Another leaf delay probe is already in flight (global concurrency limit = 1).
    ProbeBusy,
    /// Node is still within its 3-second per-node delay probe cooldown.
    NodeRateLimited { retry_after_ms: u64 },
    /// Controller Unix socket path is invalid or not a socket (e.g. symlink).
    InvalidSocketPath(String),
    /// Controller HTTP request or response violated framing/size/status constraints.
    ControllerProtocol(String),
    /// Controller returned a non-2xx status or non-positive delay for a leaf probe.
    ProbeNoResponse { status: u16, detail: String },
    /// Operation exceeded its strict timeout cap.
    Timeout(String),
    /// OS filesystem, CSPRNG, or socket I/O error.
    Io(String),
}

impl MihomoError {
    /// Stable machine-readable error code aligned with `M-1-ARCHITECTURE-DECISIONS.md` §10.3.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InsecureDirectory(_) | Self::InvalidSocketPath(_) => "E_UNAUTHORIZED",
            Self::CorruptModeFile(_)
            | Self::ExperimentalAckRequired
            | Self::CorruptPinFile { .. }
            | Self::InvalidDigestHex
            | Self::MigrationCandidateRequired
            | Self::Yaml11Ambiguity(_)
            | Self::Digest(_)
            | Self::HelperValidation(_)
            | Self::CorruptSnapshot { .. }
            | Self::SnapshotIdMismatch { .. }
            | Self::ControllerProtocol(_)
            | Self::ProbeNoResponse { .. }
            | Self::Timeout(_)
            | Self::Io(_) => "E_INVALID_CONFIG",
            Self::V1MigrationMismatch | Self::DigestMismatch => "E_DIGEST_MISMATCH",
            Self::NoRollbackSnapshot => "E_NO_ROLLBACK_SNAPSHOT",
            Self::InvalidNode(_) | Self::DisallowedTestUrl => "E_INVALID_NODE",
            Self::ProbeBusy | Self::NodeRateLimited { .. } => "E_RATE_LIMITED",
        }
    }
}

impl fmt::Display for MihomoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsecureDirectory(d) => write!(f, "insecure support directory: {d}"),
            Self::CorruptModeFile(d) => write!(f, "corrupt {PROXY_MODE_FILE}: {d}"),
            Self::ExperimentalAckRequired => {
                f.write_str("builtin_app_only mode requires explicit experimental acknowledgement")
            }
            Self::CorruptPinFile { file, detail } => {
                write!(f, "invalid or corrupt pin file {file}: {detail}")
            }
            Self::InvalidDigestHex => {
                f.write_str("digest must be a 64-character lowercase hexadecimal SHA-256 string")
            }
            Self::MigrationCandidateRequired => {
                f.write_str("legacy V1 pin exists; current failover candidate is required for V1->V2 verification")
            }
            Self::V1MigrationMismatch => {
                f.write_str("legacy V1 pin digest does not match current external failover group")
            }
            Self::Yaml11Ambiguity(d) => {
                write!(f, "YAML 1.1 scalar ambiguity rejected during V1 migration: {d}")
            }
            Self::Digest(d) => write!(f, "config digest/sanitization error: {d}"),
            Self::HelperValidation(d) => write!(f, "managed config validation error: {d}"),
            Self::CorruptSnapshot { file, detail } => {
                write!(f, "corrupt managed config snapshot {file}: {detail}")
            }
            Self::NoRollbackSnapshot => {
                f.write_str("no previous built-in configuration snapshot available for rollback")
            }
            Self::SnapshotIdMismatch { expected, actual } => {
                write!(
                    f,
                    "rollback snapshot_id mismatch: expected {expected:?}, found {actual:?}"
                )
            }
            Self::DigestMismatch => f.write_str("config Digest V2 mismatch"),
            Self::InvalidNode(d) => write!(f, "invalid proxy node or group identifier: {d}"),
            Self::DisallowedTestUrl => {
                f.write_str("delay probe URL is not in the fixed allowlisted TEST_URLS")
            }
            Self::ProbeBusy => {
                f.write_str("another leaf delay probe is already in flight (max concurrency 1)")
            }
            Self::NodeRateLimited { retry_after_ms } => {
                write!(
                    f,
                    "leaf node delay probe is in 3s cooldown (retry after {retry_after_ms}ms)"
                )
            }
            Self::InvalidSocketPath(d) => write!(f, "invalid controller socket path: {d}"),
            Self::ControllerProtocol(d) => write!(f, "controller HTTP protocol error: {d}"),
            Self::ProbeNoResponse { status, detail } => {
                write!(f, "leaf delay probe failed (HTTP {status}): {detail}")
            }
            Self::Timeout(d) => write!(f, "operation timed out: {d}"),
            Self::Io(d) => write!(f, "I/O error: {d}"),
        }
    }
}

impl std::error::Error for MihomoError {}

impl From<DigestError> for MihomoError {
    fn from(err: DigestError) -> Self {
        Self::Digest(err.to_string())
    }
}

impl From<IpcError> for MihomoError {
    fn from(err: IpcError) -> Self {
        Self::HelperValidation(err.to_string())
    }
}

// ---------------------------------------------------------------------------
// Private Filesystem Hardening Helpers (O_NOFOLLOW | O_NONBLOCK + fstat + fsync)
// ---------------------------------------------------------------------------

#[inline]
fn current_uid() -> u32 {
    // SAFETY: POSIX `getuid(2)` is always safe, takes no pointers, and cannot fail.
    unsafe { libc::getuid() }
}

fn is_valid_sha256_lower_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn random_hex(num_bytes: usize) -> Result<String, MihomoError> {
    let mut buf = vec![0u8; num_bytes];
    let mut urandom = File::open("/dev/urandom")
        .map_err(|e| MihomoError::Io(format!("failed to open /dev/urandom: {e}")))?;
    urandom
        .read_exact(&mut buf)
        .map_err(|e| MihomoError::Io(format!("failed to read /dev/urandom: {e}")))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(num_bytes * 2);
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Open `dir` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` and verify via `fstat`
/// that it is a real directory owned by the current UID with mode `& 0o077 == 0`.
///
/// Returns `Ok(None)` if `dir` does not exist (`ENOENT`), `Ok(Some(File))` if valid.
fn open_validated_support_dir_if_exists(dir: &Path) -> Result<Option<File>, MihomoError> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir)
    {
        Ok(file) => {
            let meta = file
                .metadata()
                .map_err(|e| MihomoError::InsecureDirectory(format!("fstat failed: {e}")))?;
            if !meta.file_type().is_dir() {
                return Err(MihomoError::InsecureDirectory(
                    "support path is not a directory".into(),
                ));
            }
            let uid = current_uid();
            if meta.uid() != uid {
                return Err(MihomoError::InsecureDirectory(format!(
                    "support directory uid {} does not match current uid {uid}",
                    meta.uid()
                )));
            }
            if (meta.mode() & 0o077) != 0 {
                return Err(MihomoError::InsecureDirectory(format!(
                    "support directory permissions 0o{:03o} allow group/other access (must be 0o700)",
                    meta.mode() & 0o777
                )));
            }
            Ok(Some(file))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(MihomoError::InsecureDirectory(
            "support directory must not be a symlink".into(),
        )),
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => Err(MihomoError::InsecureDirectory(
            "support path is not a directory".into(),
        )),
        Err(e) => Err(MihomoError::InsecureDirectory(format!(
            "cannot open support directory safely: {e}"
        ))),
    }
}

/// Ensure `dir` exists as a private `0o700` non-symlink directory owned by the current UID.
fn ensure_validated_support_dir(dir: &Path) -> Result<File, MihomoError> {
    if let Some(f) = open_validated_support_dir_if_exists(dir)? {
        return Ok(f);
    }
    match fs::create_dir(dir) {
        Ok(()) => {
            fs::set_permissions(dir, Permissions::from_mode(0o700)).map_err(|e| {
                MihomoError::InsecureDirectory(format!("chmod 0o700 on support dir failed: {e}"))
            })?;
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(MihomoError::InsecureDirectory(format!(
                "cannot create support directory: {e}"
            )));
        }
    }
    open_validated_support_dir_if_exists(dir)?
        .ok_or_else(|| MihomoError::InsecureDirectory("support directory disappeared".into()))
}

fn sync_dir_best_effort(dir_file: &File) {
    // On APFS/HFS+ directory fsync flushes renames; ignore EINVAL on filesystems
    // that do not implement directory fsync.
    let _ = dir_file.sync_all();
}

enum PrivateReadOutcome {
    Missing,
    Data(Vec<u8>),
    Violation(String),
}

/// Read a private regular file inside `support_dir` with `O_NOFOLLOW | O_NONBLOCK`
/// and `fstat` checks (`S_ISREG`, `uid == getuid()`, `mode & 0o077 == 0`, exact or
/// bounded byte length).
fn read_private_regular_file(
    support_dir: &Path,
    filename: &str,
    max_bytes: usize,
    exact_bytes: Option<usize>,
) -> Result<PrivateReadOutcome, MihomoError> {
    let Some(_dir_handle) = open_validated_support_dir_if_exists(support_dir)? else {
        return Ok(PrivateReadOutcome::Missing);
    };

    let path = support_dir.join(filename);
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(PrivateReadOutcome::Missing),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Ok(PrivateReadOutcome::Violation(
                "symlink rejected by O_NOFOLLOW".into(),
            ));
        }
        Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
            return Ok(PrivateReadOutcome::Violation(
                "special file/FIFO rejected by O_NONBLOCK".into(),
            ));
        }
        Err(e) => {
            return Ok(PrivateReadOutcome::Violation(format!(
                "cannot open file safely: {e}"
            )));
        }
    };

    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => return Ok(PrivateReadOutcome::Violation(format!("fstat failed: {e}"))),
    };

    if !meta.file_type().is_file() {
        return Ok(PrivateReadOutcome::Violation(
            "expected regular file (S_ISREG failed)".into(),
        ));
    }
    let uid = current_uid();
    if meta.uid() != uid {
        return Ok(PrivateReadOutcome::Violation(format!(
            "file uid {} does not match current uid {uid}",
            meta.uid()
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        return Ok(PrivateReadOutcome::Violation(format!(
            "insecure permissions 0o{:03o} (group/other bits must be zero)",
            meta.mode() & 0o777
        )));
    }

    let file_size = meta.size();
    if let Some(exact) = exact_bytes {
        if file_size != exact as u64 {
            return Ok(PrivateReadOutcome::Violation(format!(
                "expected exact {exact} bytes, fstat reported {file_size} bytes"
            )));
        }
    } else if file_size > max_bytes as u64 {
        return Ok(PrivateReadOutcome::Violation(format!(
            "file size {file_size} exceeds maximum {max_bytes} bytes"
        )));
    }

    let read_limit = exact_bytes.unwrap_or(max_bytes);
    let mut buf = Vec::with_capacity(read_limit.min(file_size as usize));
    file.take((read_limit as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| MihomoError::Io(format!("failed to read {filename}: {e}")))?;

    if let Some(exact) = exact_bytes {
        if buf.len() != exact {
            return Ok(PrivateReadOutcome::Violation(format!(
                "expected exact {exact} bytes on read, got {} bytes",
                buf.len()
            )));
        }
    } else if buf.len() > max_bytes {
        return Ok(PrivateReadOutcome::Violation(format!(
            "file grew past maximum {max_bytes} bytes during read"
        )));
    }

    Ok(PrivateReadOutcome::Data(buf))
}

/// Create a `0o600` temp file with `O_CREAT | O_EXCL | O_NOFOLLOW`, write `content`,
/// `fchmod(0o600)`, and `fsync` it; returns the temp path ready for `fs::rename`.
fn write_synced_private_temp(
    support_dir: &Path,
    tag: &str,
    content: &[u8],
) -> Result<PathBuf, MihomoError> {
    let suffix = random_hex(8)?;
    let tmp_path = support_dir.join(format!(".{tag}.{suffix}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| MihomoError::Io(format!("failed to create temp file for {tag}: {e}")))?;

    let write_res = (|| -> io::Result<()> {
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();

    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(MihomoError::Io(format!(
            "failed to write/fsync temp file for {tag}: {e}"
        )));
    }
    Ok(tmp_path)
}

/// Atomically persist `content` to `support_dir/filename` with mode `0o600` using
/// temp file (`O_CREAT | O_EXCL | O_NOFOLLOW`) + `fsync` + `rename` + directory `fsync`.
fn atomic_write_private_file(
    support_dir: &Path,
    filename: &str,
    content: &[u8],
) -> Result<(), MihomoError> {
    let dir_handle = ensure_validated_support_dir(support_dir)?;
    let target = support_dir.join(filename);
    // Reject if an existing target path is a symlink before replacing.
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(MihomoError::Io(format!(
                "refusing to overwrite symlink at {filename}"
            )));
        }
    }
    let tmp_path = write_synced_private_temp(support_dir, filename, content)?;
    if let Err(e) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(MihomoError::Io(format!(
            "atomic rename into {filename} failed: {e}"
        )));
    }
    sync_dir_best_effort(&dir_handle);
    Ok(())
}

/// Remove a private file inside `support_dir` if present (rejecting symlinks).
/// Returns `Ok(true)` if removed, `Ok(false)` if absent.
fn remove_private_file_if_exists(
    support_dir: &Path,
    filename: &str,
) -> Result<bool, MihomoError> {
    let Some(dir_handle) = open_validated_support_dir_if_exists(support_dir)? else {
        return Ok(false);
    };
    let target = support_dir.join(filename);
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MihomoError::Io(format!(
                    "refusing to remove symlink at {filename}"
                )));
            }
            fs::remove_file(&target)
                .map_err(|e| MihomoError::Io(format!("failed to remove {filename}: {e}")))?;
            sync_dir_best_effort(&dir_handle);
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(MihomoError::Io(format!(
            "failed to stat {filename} before removal: {e}"
        ))),
    }
}

// ===========================================================================
// 1. Explicit Persisted Proxy Mode (`proxy-mode.json`, 0o600, atomic)
// ===========================================================================

/// Explicit user-selected proxy operating mode (`M-1-ARCHITECTURE-DECISIONS.md` §0).
///
/// - [`ProxyMode::ExternalTun`] is ALWAYS the default when `proxy-mode.json` is absent.
/// - [`ProxyMode::BuiltinAppOnly`] is strictly opt-in and NEVER auto-selected by the
///   presence of any binary, config snapshot, pin file, or runtime directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    /// External Clash Verge Rev TUN mode (`127.0.0.1:7893`). Default.
    #[default]
    ExternalTun,
    /// Built-in Managed Mihomo App-Only mode (`127.0.0.1:17893`). Experimental opt-in.
    BuiltinAppOnly,
}

impl ProxyMode {
    /// Dedicated loopback upstream proxy port for this mode (`7893` or `17893`).
    pub const fn upstream_port(self) -> u16 {
        match self {
            Self::ExternalTun => EXTERNAL_UPSTREAM_PORT,
            Self::BuiltinAppOnly => MANAGED_UPSTREAM_PORT,
        }
    }

    /// Returns `true` iff this mode is [`ProxyMode::BuiltinAppOnly`].
    pub const fn is_builtin(self) -> bool {
        matches!(self, Self::BuiltinAppOnly)
    }

    /// Returns `true` iff this mode is [`ProxyMode::ExternalTun`].
    pub const fn is_external(self) -> bool {
        matches!(self, Self::ExternalTun)
    }

    /// Canonical wire/persistence string (`"external_tun"` or `"builtin_app_only"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExternalTun => "external_tun",
            Self::BuiltinAppOnly => "builtin_app_only",
        }
    }

    /// Convert to the policy state machine's [`crate::types::Mode`].
    pub const fn to_policy_mode(self) -> Mode {
        match self {
            Self::ExternalTun => Mode::External,
            Self::BuiltinAppOnly => Mode::Managed,
        }
    }

    /// Convert from the policy state machine's [`crate::types::Mode`].
    pub const fn from_policy_mode(mode: Mode) -> Self {
        match mode {
            Mode::External => Self::ExternalTun,
            Mode::Managed => Self::BuiltinAppOnly,
        }
    }

    /// Canonical isolated V2 failover trust pin filename for this mode.
    pub const fn v2_pin_filename(self) -> &'static str {
        match self {
            Self::ExternalTun => EXTERNAL_PIN_V2_FILE,
            Self::BuiltinAppOnly => MANAGED_PIN_V2_FILE,
        }
    }
}

impl fmt::Display for ProxyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// On-disk schema of `proxy-mode.json` (`0o600`, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedProxyMode {
    /// Schema version (currently `1`).
    pub version: u32,
    /// Explicitly chosen proxy mode (`external_tun` or `builtin_app_only`).
    pub mode: ProxyMode,
    /// Explicit user acknowledgement of experimental built-in app-only boundaries
    /// (MUST be `true` whenever `mode == ProxyMode::BuiltinAppOnly`).
    #[serde(default)]
    pub acknowledge_experimental: bool,
    /// Wall-clock UTC Unix seconds when the mode was last written (informational only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_unix_secs: Option<u64>,
}

/// Store for reading and atomically persisting explicit [`ProxyMode`] selection
/// in `<support_dir>/proxy-mode.json`.
#[derive(Debug, Clone)]
pub struct ProxyModeStore {
    support_dir: PathBuf,
}

impl ProxyModeStore {
    /// Create a mode store anchored at `support_dir`.
    pub fn new(support_dir: impl Into<PathBuf>) -> Self {
        Self {
            support_dir: support_dir.into(),
        }
    }

    /// Return the support directory path.
    pub fn support_dir(&self) -> &Path {
        &self.support_dir
    }

    /// Load the persisted mode record, returning `Ok(None)` when `proxy-mode.json`
    /// does not exist. Fails closed if the file exists with bad permissions, symlink,
    /// unknown fields, duplicate keys, corrupt JSON, wrong version, or unacknowledged
    /// `builtin_app_only`.
    pub fn load_record(&self) -> Result<Option<PersistedProxyMode>, MihomoError> {
        let bytes = match read_private_regular_file(
            &self.support_dir,
            PROXY_MODE_FILE,
            MAX_PROXY_MODE_BYTES,
            None,
        )? {
            PrivateReadOutcome::Missing => return Ok(None),
            PrivateReadOutcome::Violation(msg) => return Err(MihomoError::CorruptModeFile(msg)),
            PrivateReadOutcome::Data(b) => b,
        };

        // Strict pre-parse rejects BOMs, duplicate keys, trailing tokens, and deep nesting.
        let canonical = parse_strict_json_bytes(&bytes)
            .map_err(|e| MihomoError::CorruptModeFile(e.to_string()))?;
        let val = canonical
            .to_json_value()
            .map_err(|e| MihomoError::CorruptModeFile(e.to_string()))?;
        let record: PersistedProxyMode = serde_json::from_value(val)
            .map_err(|e| MihomoError::CorruptModeFile(e.to_string()))?;

        if record.version != PERSISTED_PROXY_MODE_VERSION {
            return Err(MihomoError::CorruptModeFile(format!(
                "unsupported schema version {} (expected {PERSISTED_PROXY_MODE_VERSION})",
                record.version
            )));
        }
        if record.mode == ProxyMode::BuiltinAppOnly && !record.acknowledge_experimental {
            return Err(MihomoError::ExperimentalAckRequired);
        }
        Ok(Some(record))
    }

    /// Return the active [`ProxyMode`], strictly defaulting to [`ProxyMode::ExternalTun`]
    /// when `proxy-mode.json` does not exist.
    ///
    /// NEVER inspects built-in config files, pins, binaries, or runtime directories.
    pub fn load_mode(&self) -> Result<ProxyMode, MihomoError> {
        Ok(self
            .load_record()?
            .map(|r| r.mode)
            .unwrap_or(ProxyMode::ExternalTun))
    }

    /// Atomically persist an explicit [`ProxyMode`] choice to `proxy-mode.json` (`0o600`,
    /// temp + `fsync` + `rename`).
    ///
    /// Switching to [`ProxyMode::BuiltinAppOnly`] requires `acknowledge_experimental == true`.
    pub fn save_mode(
        &self,
        mode: ProxyMode,
        acknowledge_experimental: bool,
    ) -> Result<PersistedProxyMode, MihomoError> {
        if mode == ProxyMode::BuiltinAppOnly && !acknowledge_experimental {
            return Err(MihomoError::ExperimentalAckRequired);
        }
        let record = PersistedProxyMode {
            version: PERSISTED_PROXY_MODE_VERSION,
            mode,
            acknowledge_experimental: mode == ProxyMode::BuiltinAppOnly && acknowledge_experimental,
            updated_at_unix_secs: Some(unix_now_secs()),
        };
        let mut encoded = serde_json::to_vec_pretty(&record)
            .map_err(|e| MihomoError::Io(format!("failed to serialize proxy mode: {e}")))?;
        encoded.push(b'\n');
        atomic_write_private_file(&self.support_dir, PROXY_MODE_FILE, &encoded)?;
        Ok(record)
    }
}

/// Convenience wrapper to read explicit proxy mode from `support_dir` (defaults to
/// [`ProxyMode::ExternalTun`] when `proxy-mode.json` does not exist).
pub fn read_proxy_mode(support_dir: &Path) -> Result<ProxyMode, MihomoError> {
    ProxyModeStore::new(support_dir).load_mode()
}

/// Convenience wrapper to atomically persist explicit proxy mode to `support_dir/proxy-mode.json`.
pub fn write_proxy_mode(
    support_dir: &Path,
    mode: ProxyMode,
    acknowledge_experimental: bool,
) -> Result<PersistedProxyMode, MihomoError> {
    ProxyModeStore::new(support_dir).save_mode(mode, acknowledge_experimental)
}

// ===========================================================================
// 2. Disk Pin Store & 4-State Fail-Closed V1 -> V2 Migrator
// ===========================================================================

/// Insertion-order-preserving data model used exclusively for read-only V1 failover
/// compatibility (`v1_compat_digest`), reproducing 0.6.2 Ruby `JSON.generate(p.sort.to_h)`
/// (top-level keys sorted, nested object keys in original insertion order).
#[derive(Debug, Clone, PartialEq)]
pub enum OrderedValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Array(Vec<OrderedValue>),
    Object(Vec<(String, OrderedValue)>),
}

impl OrderedValue {
    /// Convert into [`serde_json::Value`] (validating depth, finite floats, no `<<` or NUL keys,
    /// and no duplicate keys at any depth) for Config Digest V2 computation.
    pub fn to_json_value(&self) -> Result<Value, MihomoError> {
        self.to_json_inner(0)
    }

    fn to_json_inner(&self, depth: usize) -> Result<Value, MihomoError> {
        match self {
            Self::Null => Ok(Value::Null),
            Self::Bool(b) => Ok(Value::Bool(*b)),
            Self::Int(i) => Ok(Value::Number(Number::from(*i))),
            Self::Uint(u) => Ok(Value::Number(Number::from(*u))),
            Self::Float(f) => {
                if !f.is_finite() {
                    return Err(MihomoError::Digest("non-finite float".into()));
                }
                let normalized = if *f == 0.0 { 0.0 } else { *f };
                let n = Number::from_f64(normalized)
                    .ok_or_else(|| MihomoError::Digest("non-finite float".into()))?;
                Ok(Value::Number(n))
            }
            Self::String(s) => Ok(Value::String(s.clone())),
            Self::Array(items) => {
                let next = depth + 1;
                if next > MAX_DEPTH {
                    return Err(MihomoError::Digest(format!(
                        "nesting depth exceeds limit of {MAX_DEPTH}"
                    )));
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.to_json_inner(next)?);
                }
                Ok(Value::Array(out))
            }
            Self::Object(entries) => {
                let next = depth + 1;
                if next > MAX_DEPTH {
                    return Err(MihomoError::Digest(format!(
                        "nesting depth exceeds limit of {MAX_DEPTH}"
                    )));
                }
                let mut out = Map::with_capacity(entries.len());
                for (k, v) in entries {
                    validate_ordered_key(k)?;
                    if out.contains_key(k) {
                        return Err(MihomoError::Digest(format!("duplicate object key {k:?}")));
                    }
                    out.insert(k.clone(), v.to_json_inner(next)?);
                }
                Ok(Value::Object(out))
            }
        }
    }

    /// Look up a field inside an [`OrderedValue::Object`].
    pub fn get(&self, key: &str) -> Option<&OrderedValue> {
        let Self::Object(entries) = self else {
            return None;
        };
        entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Return string slice if this value is [`OrderedValue::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Return object entries slice if this value is [`OrderedValue::Object`].
    pub fn as_object(&self) -> Option<&[(String, OrderedValue)]> {
        match self {
            Self::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    /// Return array slice if this value is [`OrderedValue::Array`].
    pub fn as_array(&self) -> Option<&[OrderedValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Serialize to compact Ruby `JSON.generate` format preserving exact key order.
    fn write_ruby_json(&self, out: &mut Vec<u8>, depth: usize) -> Result<(), MihomoError> {
        match self {
            Self::Null => out.extend_from_slice(b"null"),
            Self::Bool(true) => out.extend_from_slice(b"true"),
            Self::Bool(false) => out.extend_from_slice(b"false"),
            Self::Int(i) => {
                let _ = write!(out, "{i}");
            }
            Self::Uint(u) => {
                let _ = write!(out, "{u}");
            }
            Self::Float(f) => {
                if !f.is_finite() {
                    return Err(MihomoError::Digest("non-finite float in V1 digest".into()));
                }
                let s = serde_json::to_string(f)
                    .map_err(|e| MihomoError::Digest(format!("float serialization failed: {e}")))?;
                out.extend_from_slice(s.as_bytes());
            }
            Self::String(s) => {
                // serde_json::to_writer emits compact raw UTF-8 strings with RFC 8259
                // minimal escapes, matching Ruby's `JSON.generate` byte-for-byte.
                serde_json::to_writer(&mut *out, s)
                    .map_err(|e| MihomoError::Digest(format!("string serialization failed: {e}")))?;
            }
            Self::Array(items) => {
                let next = depth + 1;
                if next > MAX_DEPTH {
                    return Err(MihomoError::Digest(format!(
                        "nesting depth exceeds limit of {MAX_DEPTH}"
                    )));
                }
                out.push(b'[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(b',');
                    }
                    item.write_ruby_json(out, next)?;
                }
                out.push(b']');
            }
            Self::Object(entries) => {
                let next = depth + 1;
                if next > MAX_DEPTH {
                    return Err(MihomoError::Digest(format!(
                        "nesting depth exceeds limit of {MAX_DEPTH}"
                    )));
                }
                out.push(b'{');
                for (idx, (k, v)) in entries.iter().enumerate() {
                    validate_ordered_key(k)?;
                    if idx > 0 {
                        out.push(b',');
                    }
                    serde_json::to_writer(&mut *out, k).map_err(|e| {
                        MihomoError::Digest(format!("key serialization failed: {e}"))
                    })?;
                    out.push(b':');
                    v.write_ruby_json(out, next)?;
                }
                out.push(b'}');
            }
        }
        if out.len() > MAX_EXPANDED_BYTES {
            return Err(MihomoError::Digest(format!(
                "serialized V1 payload exceeds {MAX_EXPANDED_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

fn validate_ordered_key(key: &str) -> Result<(), MihomoError> {
    if key == "<<" {
        return Err(MihomoError::Digest("YAML merge key '<<' is forbidden".into()));
    }
    if key.as_bytes().contains(&0) {
        return Err(MihomoError::Digest(
            "embedded NUL byte is forbidden in object keys".into(),
        ));
    }
    Ok(())
}

// --- Budgeted insertion-order-preserving YAML/JSON parser ---

struct OrderedParseBudget {
    nodes: usize,
    bytes: usize,
}

impl OrderedParseBudget {
    const fn new() -> Self {
        Self { nodes: 0, bytes: 0 }
    }

    fn charge_node<E: de::Error>(&mut self) -> Result<(), E> {
        self.nodes += 1;
        if self.nodes > MAX_CANONICAL_NODES {
            return Err(E::custom(format!(
                "document node count exceeds limit of {MAX_CANONICAL_NODES}"
            )));
        }
        Ok(())
    }

    fn charge_bytes<E: de::Error>(&mut self, len: usize) -> Result<(), E> {
        self.bytes = self.bytes.saturating_add(len);
        if self.bytes > MAX_EXPANDED_BYTES {
            return Err(E::custom(format!(
                "document expanded size exceeds limit of {MAX_EXPANDED_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

/// Strict string-only key seed: rejects non-string YAML keys (bools/ints/null/etc.)
/// to prevent key-coercion collisions (`docs/M-1-ARCHITECTURE-DECISIONS.md` §5.3).
struct StrictOrderedKeySeed<'b> {
    budget: &'b mut OrderedParseBudget,
}

impl<'de, 'b> DeserializeSeed<'de> for StrictOrderedKeySeed<'b> {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        struct KeyVisitor<'b> {
            budget: &'b mut OrderedParseBudget,
        }
        impl<'de, 'b> Visitor<'de> for KeyVisitor<'b> {
            type Value = String;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a UTF-8 string mapping key (non-string keys are forbidden)")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v == "<<" {
                    return Err(E::custom("YAML merge key '<<' is forbidden"));
                }
                if v.as_bytes().contains(&0) {
                    return Err(E::custom("embedded NUL byte is forbidden in mapping keys"));
                }
                self.budget.charge_bytes(v.len())?;
                Ok(v.to_owned())
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                if v == "<<" {
                    return Err(E::custom("YAML merge key '<<' is forbidden"));
                }
                if v.as_bytes().contains(&0) {
                    return Err(E::custom("embedded NUL byte is forbidden in mapping keys"));
                }
                self.budget.charge_bytes(v.len())?;
                Ok(v)
            }
        }
        deserializer.deserialize_any(KeyVisitor {
            budget: self.budget,
        })
    }
}

struct OrderedValueSeed<'b> {
    depth: usize,
    budget: &'b mut OrderedParseBudget,
}

impl<'de, 'b> DeserializeSeed<'de> for OrderedValueSeed<'b> {
    type Value = OrderedValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(OrderedValueVisitor {
            depth: self.depth,
            budget: self.budget,
        })
    }
}

struct OrderedValueVisitor<'b> {
    depth: usize,
    budget: &'b mut OrderedParseBudget,
}

impl<'de, 'b> Visitor<'de> for OrderedValueVisitor<'b> {
    type Value = OrderedValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid YAML/JSON value within security budgets")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(OrderedValue::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(OrderedValue::Null)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(OrderedValue::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(OrderedValue::Int(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(OrderedValue::Uint(v))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        if !v.is_finite() {
            return Err(E::custom("non-finite floating-point value is forbidden"));
        }
        Ok(OrderedValue::Float(v))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        self.budget.charge_bytes(v.len())?;
        if v.as_bytes().contains(&0) {
            return Err(E::custom("embedded NUL byte is forbidden in string values"));
        }
        Ok(OrderedValue::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        self.budget.charge_bytes(v.len())?;
        if v.as_bytes().contains(&0) {
            return Err(E::custom("embedded NUL byte is forbidden in string values"));
        }
        Ok(OrderedValue::String(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        self.budget.charge_node()?;
        let next_depth = self.depth + 1;
        if next_depth > MAX_DEPTH {
            return Err(de::Error::custom(format!(
                "container nesting depth exceeds limit of {MAX_DEPTH}"
            )));
        }
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(OrderedValueSeed {
            depth: next_depth,
            budget: self.budget,
        })? {
            items.push(elem);
        }
        Ok(OrderedValue::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        self.budget.charge_node()?;
        let next_depth = self.depth + 1;
        if next_depth > MAX_DEPTH {
            return Err(de::Error::custom(format!(
                "container nesting depth exceeds limit of {MAX_DEPTH}"
            )));
        }
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key_seed(StrictOrderedKeySeed {
            budget: self.budget,
        })? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("duplicate key {key:?} rejected")));
            }
            let val = map.next_value_seed(OrderedValueSeed {
                depth: next_depth,
                budget: self.budget,
            })?;
            entries.push((key, val));
        }
        Ok(OrderedValue::Object(entries))
    }
}

fn reject_bom_and_validate_utf8(bytes: &[u8]) -> Result<&str, MihomoError> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(MihomoError::Digest(format!(
            "input exceeds maximum size of {MAX_INPUT_BYTES} bytes"
        )));
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF])
        || bytes.starts_with(&[0xFF, 0xFE])
        || bytes.starts_with(&[0xFE, 0xFF])
        || bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
    {
        return Err(MihomoError::Digest(
            "byte-order mark (BOM) is forbidden".into(),
        ));
    }
    if bytes.contains(&0) {
        return Err(MihomoError::Digest(
            "embedded NUL byte is forbidden".into(),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| MihomoError::Digest("input is not valid UTF-8".into()))?;
    if text.contains('\u{FEFF}') {
        return Err(MihomoError::Digest(
            "interior UTF-8 BOM (U+FEFF) is forbidden".into(),
        ));
    }
    if text
        .chars()
        .any(|c| matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}'))
    {
        return Err(MihomoError::Digest(
            "forbidden Unicode line separator (U+0085/U+2028/U+2029)".into(),
        ));
    }
    Ok(text)
}

impl From<OrderedYamlValue> for OrderedValue {
    fn from(value: OrderedYamlValue) -> Self {
        match value {
            OrderedYamlValue::Null => Self::Null,
            OrderedYamlValue::Bool(b) => Self::Bool(b),
            OrderedYamlValue::Int(i) => Self::Int(i),
            OrderedYamlValue::Uint(u) => Self::Uint(u),
            OrderedYamlValue::Float(f) => Self::Float(f),
            OrderedYamlValue::String(s) => Self::String(s),
            OrderedYamlValue::Array(items) => {
                Self::Array(items.into_iter().map(Self::from).collect())
            }
            OrderedYamlValue::Object(entries) => Self::Object(
                entries
                    .into_iter()
                    .map(|(k, v)| (k, Self::from(v)))
                    .collect(),
            ),
        }
    }
}

/// Detect unquoted YAML 1.1 scalar tokens (`yes`/`no`/`on`/`off`/`y`/`n`, legacy
/// octal `0[0-7]+`, YAML 1.2 `0o[0-7]+`, underscore-separated integers `1_000`,
/// or sexagesimal `1:20`) that Ruby 0.6.2 (`YAML.safe_load` / Psych) and YAML 1.2
/// (`serde_yaml`) parse incompatibly (`docs/M-1-ARCHITECTURE-DECISIONS.md` §5.2).
///
/// Quoted scalars (`"yes"`, `'0123'`, `"1_000"`) and pure JSON objects are unaffected.
fn check_yaml_11_ambiguity(text: &str) -> Result<(), MihomoError> {
    let trimmed = text.trim_start();
    // Pure JSON documents only allow double-quoted strings and strict RFC 8259
    // numbers/booleans/null, so YAML 1.1 scalar ambiguity cannot arise.
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok() {
            return Ok(());
        }
    }

    let mut block_scalar_indent: Option<usize> = None;

    for (line_idx, raw_line) in text.lines().enumerate() {
        let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
        let content = raw_line.trim();

        // Skip indented lines belonging to an active literal/folded block scalar (`|` / `>`).
        if let Some(base_indent) = block_scalar_indent {
            if content.is_empty() || indent > base_indent {
                continue;
            }
            block_scalar_indent = None;
        }

        if content.is_empty() || content.starts_with('#') || content == "---" || content == "..." {
            continue;
        }

        // Check if this line starts a block scalar (`|`, `>`, `|-`, `>+`, etc.).
        if is_block_scalar_header_line(content) {
            block_scalar_indent = Some(indent);
            continue;
        }

        // Extract scalar value expressions from block mappings, sequence items, and inline flow.
        scan_yaml_line_for_11_scalars(content, line_idx + 1)?;
    }
    Ok(())
}

fn is_block_scalar_header_line(line: &str) -> bool {
    let stripped = strip_unquoted_yaml_comment(line).trim_end();
    let tail = if let Some(pos) = find_unquoted_colon_space_or_eol(stripped) {
        stripped[pos + 1..].trim()
    } else if let Some(rest) = stripped.strip_prefix("- ") {
        rest.trim()
    } else {
        return false;
    };
    if tail.is_empty() {
        return false;
    }
    let first = tail.as_bytes()[0];
    if first != b'|' && first != b'>' {
        return false;
    }
    tail[1..]
        .bytes()
        .all(|b| matches!(b, b'-' | b'+' | b'1'..=b'9'))
}

fn strip_unquoted_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => return &line[..i],
                _ => {}
            }
        }
        i += 1;
    }
    line
}

fn find_unquoted_colon_space_or_eol(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b':' if i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace() => {
                    return Some(i);
                }
                b'{' | b'[' => return None,
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn scan_yaml_line_for_11_scalars(line: &str, line_num: usize) -> Result<(), MihomoError> {
    let no_comment = strip_unquoted_yaml_comment(line).trim();
    if no_comment.is_empty() {
        return Ok(());
    }
    // Strip leading sequence indicator `- ` (possibly repeated like `- - val`).
    let mut rest = no_comment;
    while let Some(after) = rest.strip_prefix('-') {
        if after.is_empty() {
            return Ok(());
        }
        if after.as_bytes()[0].is_ascii_whitespace() {
            rest = after.trim_start();
        } else {
            break;
        }
    }

    // If it's a mapping entry `key: value`, inspect `value`.
    let value_expr = if let Some(colon) = find_unquoted_colon_space_or_eol(rest) {
        rest[colon + 1..].trim()
    } else {
        rest
    };

    if value_expr.is_empty() {
        return Ok(());
    }

    // Inline flow mapping/sequence: split unquoted items on `,` and inspect value tokens.
    if value_expr.starts_with('{') || value_expr.starts_with('[') {
        scan_flow_expr_for_11_scalars(value_expr, line_num)?;
    } else {
        check_unquoted_yaml_11_token(value_expr, line_num)?;
    }
    Ok(())
}

fn scan_flow_expr_for_11_scalars(expr: &str, line_num: usize) -> Result<(), MihomoError> {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = expr.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;

    let check_segment = |seg: &str| -> Result<(), MihomoError> {
        let seg = seg.trim().trim_matches(|c| matches!(c, '{' | '}' | '[' | ']')).trim();
        if seg.is_empty() {
            return Ok(());
        }
        let val = if let Some(colon) = find_unquoted_colon_space_or_eol(seg) {
            seg[colon + 1..].trim()
        } else {
            seg
        };
        check_unquoted_yaml_11_token(val, line_num)
    };

    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b',' | b'{' | b'}' | b'[' | b']' => {
                    check_segment(&expr[start..i])?;
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if start < expr.len() {
        check_segment(&expr[start..])?;
    }
    Ok(())
}

fn check_unquoted_yaml_11_token(token: &str, line_num: usize) -> Result<(), MihomoError> {
    let t = token.trim();
    if t.is_empty() {
        return Ok(());
    }
    // Quoted scalars or anchors/aliases are not unquoted YAML 1.1 ambiguous literals.
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        return Ok(());
    }
    // Reject explicit YAML tags (`!tag`, `!!binary`, `!!ruby/object:...`).
    if t.starts_with('!') {
        return Err(MihomoError::Yaml11Ambiguity(format!(
            "line {line_num}: explicit YAML tag is forbidden"
        )));
    }
    // 1. YAML 1.1 boolean aliases (`yes`, `no`, `on`, `off`, `y`, `n`).
    if matches!(
        t.to_ascii_lowercase().as_str(),
        "yes" | "no" | "on" | "off" | "y" | "n"
    ) {
        return Err(MihomoError::Yaml11Ambiguity(format!(
            "line {line_num}: unquoted YAML 1.1 boolean scalar {t:?} (quote explicitly)"
        )));
    }

    let unsigned = t.strip_prefix(['+', '-']).unwrap_or(t);
    // 2. YAML 1.1 legacy octal / leading-zero digits (`0[0-9]+`, e.g. `0123`, `089`)
    //    and YAML 1.2 octal (`0o[0-7]+`), all of which diverge between Ruby Psych 1.1
    //    and YAML 1.2 parsers.
    if (unsigned.len() >= 2
        && unsigned.starts_with('0')
        && unsigned[1..].bytes().all(|b| b.is_ascii_digit()))
        || (unsigned.len() >= 3
            && (unsigned.starts_with("0o") || unsigned.starts_with("0O"))
            && unsigned[2..].bytes().all(|b| matches!(b, b'0'..=b'7')))
    {
        return Err(MihomoError::Yaml11Ambiguity(format!(
            "line {line_num}: unquoted leading-zero/octal scalar {t:?} has YAML 1.1/1.2 divergence"
        )));
    }

    // 3. YAML 1.1 underscore-separated integer (e.g. `1_000`, `44_3`).
    if unsigned.contains('_')
        && !unsigned.starts_with('_')
        && !unsigned.ends_with('_')
        && !unsigned.contains("__")
        && unsigned.bytes().all(|b| b.is_ascii_digit() || b == b'_')
    {
        return Err(MihomoError::Yaml11Ambiguity(format!(
            "line {line_num}: unquoted underscore-separated integer {t:?} has YAML 1.1/1.2 divergence"
        )));
    }

    // 4. YAML 1.1 base-60 sexagesimal (e.g. `1:20`, `10:20:30`) — exclude URLs & IPv6.
    if unsigned.contains(':') && !unsigned.contains("::") && !unsigned.contains("://") {
        let parts: Vec<&str> = unsigned.split(':').collect();
        if (2..=3).contains(&parts.len())
            && parts[0].bytes().all(|b| b.is_ascii_digit())
            && !parts[0].is_empty()
            && parts[1..]
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 2 && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(MihomoError::Yaml11Ambiguity(format!(
                "line {line_num}: unquoted sexagesimal scalar {t:?} has YAML 1.1/1.2 divergence"
            )));
        }
    }

    Ok(())
}

/// Strictly parse YAML or JSON bytes into an insertion-order-preserving [`OrderedValue`].
///
/// Routes all YAML parsing exclusively through [`crate::yaml_import::YamlBackend`]
/// (`prescan_yaml` + streaming `BudgetedOrderedSeed`), enforcing single-document limit,
/// `<= 2 MiB` size, no BOMs/interior `U+FEFF`, no Unicode line breaks, no embedded NULs,
/// no alias/anchor bombs, no duplicate keys, no `<<` merge keys, no custom tags, no
/// non-string keys, bounded depth/nodes/bytes, and rejecting YAML 1.1 scalar ambiguities
/// (`yes`/`no`/`on`/`off`/octal/underscore ints).
pub fn parse_ordered_yaml_bytes(bytes: &[u8]) -> Result<OrderedValue, MihomoError> {
    let text = reject_bom_and_validate_utf8(bytes)?;
    check_yaml_11_ambiguity(text)?;

    let ordered = default_yaml_backend()
        .parse_yaml_to_ordered(bytes, &YamlParseBudget::external_verge())
        .map_err(|e| MihomoError::Digest(format!("YAML parse error: {e}")))?;
    Ok(OrderedValue::from(ordered))
}

/// Strictly parse raw JSON bytes into an insertion-order-preserving [`OrderedValue`].
pub fn parse_ordered_json_bytes(bytes: &[u8]) -> Result<OrderedValue, MihomoError> {
    let text = reject_bom_and_validate_utf8(bytes)?;
    let mut de = serde_json::Deserializer::from_str(text);
    let mut budget = OrderedParseBudget::new();
    let val = OrderedValueSeed {
        depth: 0,
        budget: &mut budget,
    }
    .deserialize(&mut de)
    .map_err(|e| MihomoError::Digest(format!("JSON parse error: {e}")))?;
    de.end()
        .map_err(|_| MihomoError::Digest("trailing data after JSON document".into()))?;
    Ok(val)
}

/// Write a string formatted identically to Python `json.dumps(s, ensure_ascii=True)`.
///
/// Escapes all non-ASCII scalar values as lowercase `\uxxxx` (BMP) or UTF-16
/// surrogate pairs `\ud8xx\udcxx` (non-BMP, e.g. Emoji).
fn write_python_ensure_ascii_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) < 0x80 => {
                out.push(c as u8);
            }
            c if (c as u32) <= 0xFFFF => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{:04x}", *u);
                }
            }
        }
    }
    out.push(b'"');
}

/// Compute the 0.6.2 `failover.py` per-proxy definition tuple `(type_lower, sha256_hex)`
/// matching Ruby's `[p.fetch('type').downcase, Digest::SHA256.hexdigest(JSON.generate(p.sort.to_h))]`.
///
/// Top-level keys of `node` are sorted by UTF-8 order, while all nested object keys
/// strictly preserve their original insertion order.
pub fn v1_compat_node_digest(node: &OrderedValue) -> Result<(String, String), MihomoError> {
    let entries = node.as_object().ok_or_else(|| {
        MihomoError::Digest("proxy definition must be a YAML/JSON mapping".into())
    })?;

    let mut name: Option<&str> = None;
    let mut kind: Option<&str> = None;
    let mut seen_keys = BTreeSet::new();
    let mut top_level: Vec<(&str, &OrderedValue)> = Vec::with_capacity(entries.len());

    for (k, v) in entries {
        validate_ordered_key(k)?;
        if !seen_keys.insert(k.as_str()) {
            return Err(MihomoError::Digest(format!(
                "duplicate top-level key {k:?} in proxy node"
            )));
        }
        if k == "name" {
            name = v.as_str();
        } else if k == "type" {
            kind = v.as_str();
        }
        top_level.push((k.as_str(), v));
    }

    let name_str = name
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MihomoError::Digest("proxy definition missing non-empty string 'name'".into()))?;
    let kind_str = kind
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MihomoError::Digest("proxy definition missing non-empty string 'type'".into()))?;
    if name_str.as_bytes().contains(&0) || kind_str.as_bytes().contains(&0) {
        return Err(MihomoError::Digest(
            "proxy 'name' and 'type' must not contain NUL bytes".into(),
        ));
    }

    // Sort ONLY top-level keys (matching Ruby `p.sort.to_h`), leaving nested objects in insertion order.
    top_level.sort_by(|(ka, _), (kb, _)| ka.cmp(kb));

    let mut buf = Vec::with_capacity(256);
    buf.push(b'{');
    for (idx, (k, v)) in top_level.iter().enumerate() {
        if idx > 0 {
            buf.push(b',');
        }
        serde_json::to_writer(&mut buf, k)
            .map_err(|e| MihomoError::Digest(format!("key serialization failed: {e}")))?;
        buf.push(b':');
        v.write_ruby_json(&mut buf, 1)?;
    }
    buf.push(b'}');

    Ok((kind_str.to_ascii_lowercase(), sha256_hex(&buf)))
}

/// Candidate external Clash Verge failover group supplied for V1→V2 verification
/// and migration (`migrate_or_read_external_pin`).
#[derive(Debug, Clone)]
pub struct ExternalFailoverCandidate {
    /// Dedicated entry selector group name (e.g. `"Protected"`).
    pub entry_group: String,
    /// Dedicated fallback pool group name (e.g. `"AutoPool"`).
    pub fallback_group: String,
    /// Configured `testUrl` (may be empty `""` or one of `TEST_URLS`).
    pub test_url: String,
    /// Ordered leaf proxy node definitions in exact fallback priority order, preserving
    /// original nested key insertion order from `clash-verge.yaml`.
    pub ordered_members: Vec<OrderedValue>,
}

impl ExternalFailoverCandidate {
    /// Parse a `clash-verge.yaml` (or JSON) document and extract the ordered leaf
    /// definitions for `member_names` while checking for duplicate proxy names,
    /// budgets, and YAML 1.1 scalar ambiguities.
    pub fn from_yaml_bytes(
        yaml_bytes: &[u8],
        entry_group: impl Into<String>,
        fallback_group: impl Into<String>,
        test_url: impl Into<String>,
        member_names: &[&str],
    ) -> Result<Self, MihomoError> {
        let doc = parse_ordered_yaml_bytes(yaml_bytes)?;
        let proxies = doc
            .get("proxies")
            .and_then(OrderedValue::as_array)
            .ok_or_else(|| {
                MihomoError::Digest("external config missing 'proxies' array".into())
            })?;

        let mut by_name: HashMap<&str, &OrderedValue> = HashMap::with_capacity(proxies.len());
        for entry in proxies {
            let name = entry
                .get("name")
                .and_then(OrderedValue::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    MihomoError::Digest("proxy entry missing non-empty string 'name'".into())
                })?;
            if by_name.insert(name, entry).is_some() {
                return Err(MihomoError::Digest(format!(
                    "duplicate proxy definition {name:?} in external config"
                )));
            }
        }

        let mut ordered_members = Vec::with_capacity(member_names.len());
        for &member_name in member_names {
            let node = by_name.get(member_name).ok_or_else(|| {
                MihomoError::InvalidNode(format!(
                    "fallback member {member_name:?} not found in proxies"
                ))
            })?;
            ordered_members.push((*node).clone());
        }

        Ok(Self {
            entry_group: entry_group.into(),
            fallback_group: fallback_group.into(),
            test_url: test_url.into(),
            ordered_members,
        })
    }

    /// Validate V2 structural and safety invariants on this external failover candidate
    /// and compute its Config Digest V2 (`cm-digest-v2:external-failover`).
    pub fn validate_and_digest_v2(&self) -> Result<String, MihomoError> {
        if self.entry_group == self.fallback_group {
            return Err(MihomoError::InvalidNode(
                "entry_group and fallback_group must be distinct".into(),
            ));
        }
        if self
            .test_url
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(MihomoError::InvalidNode(
                "test_url contains forbidden control characters".into(),
            ));
        }
        if !(MIN_FALLBACK_MEMBERS..=MAX_FALLBACK_MEMBERS).contains(&self.ordered_members.len()) {
            return Err(MihomoError::InvalidNode(format!(
                "external failover must have {MIN_FALLBACK_MEMBERS}..={MAX_FALLBACK_MEMBERS} members, got {}",
                self.ordered_members.len()
            )));
        }

        let mut json_members = Vec::with_capacity(self.ordered_members.len());
        for member in &self.ordered_members {
            // Reject external-leaf hazards checked by `failover.py::describe`:
            // `dialer-proxy`, `provider-name`, nested group `all`.
            if member.get("dialer-proxy").is_some_and(|v| {
                !matches!(v, OrderedValue::Null)
                    && !matches!(v, OrderedValue::String(s) if s.is_empty())
            }) {
                return Err(MihomoError::InvalidNode(
                    "failover leaf member must not set dialer-proxy".into(),
                ));
            }
            if member.get("provider-name").is_some_and(|v| {
                !matches!(v, OrderedValue::Null)
                    && !matches!(v, OrderedValue::String(s) if s.is_empty())
            }) {
                return Err(MihomoError::InvalidNode(
                    "failover leaf member must not reference a proxy-provider".into(),
                ));
            }
            if member.get("all").is_some() {
                return Err(MihomoError::InvalidNode(
                    "failover leaf member must not contain group 'all' field".into(),
                ));
            }
            json_members.push(member.to_json_value()?);
        }

        let digest = external_failover_digest_v2(
            &self.entry_group,
            &self.fallback_group,
            &self.test_url,
            &json_members,
        )?;
        Ok(digest)
    }
}

/// Compute the legacy 0.6.2 `Sources/failover.py` V1 failover pin digest in pure Rust.
///
/// Reproduces `hashlib.sha256(json.dumps([group, pool, approved, url], ensure_ascii=True).encode()).hexdigest()`
/// where each entry of `approved` is `[name, [type_lower, sha256(JSON.generate(p.sort.to_h))]]`
/// using Python's default `", "` list separator and `ensure_ascii=True` escaping.
pub fn v1_compat_digest(candidate: &ExternalFailoverCandidate) -> Result<String, MihomoError> {
    if candidate.entry_group.is_empty()
        || candidate.entry_group == "."
        || candidate.entry_group == ".."
        || candidate.fallback_group.is_empty()
        || candidate.fallback_group == "."
        || candidate.fallback_group == ".."
    {
        return Err(MihomoError::InvalidNode(
            "invalid entry_group or fallback_group name".into(),
        ));
    }
    if !(MIN_FALLBACK_MEMBERS..=MAX_FALLBACK_MEMBERS).contains(&candidate.ordered_members.len()) {
        return Err(MihomoError::InvalidNode(format!(
            "V1 failover digest requires {MIN_FALLBACK_MEMBERS}..={MAX_FALLBACK_MEMBERS} members"
        )));
    }

    let mut seen_members = BTreeSet::new();
    let mut approved: Vec<(&str, String, String)> =
        Vec::with_capacity(candidate.ordered_members.len());

    for member in &candidate.ordered_members {
        let name = member
            .get("name")
            .and_then(OrderedValue::as_str)
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .ok_or_else(|| {
                MihomoError::InvalidNode("member missing valid non-empty string 'name'".into())
            })?;
        if is_reserved_proxy_name(name) {
            return Err(MihomoError::InvalidNode(format!(
                "reserved target {name:?} is forbidden in failover members"
            )));
        }
        if !seen_members.insert(name) {
            return Err(MihomoError::InvalidNode(format!(
                "duplicate failover member {name:?}"
            )));
        }
        let (kind_lower, def_hex) = v1_compat_node_digest(member)?;
        approved.push((name, kind_lower, def_hex));
    }

    // Serialize `[group, pool, approved, url]` identically to Python:
    // `json.dumps([group, pool, approved, url], ensure_ascii=True)`
    // Note: Python's default item separator is `", "` (comma + space).
    let mut out = Vec::with_capacity(512);
    out.push(b'[');
    write_python_ensure_ascii_string(&mut out, &candidate.entry_group);
    out.extend_from_slice(b", ");
    write_python_ensure_ascii_string(&mut out, &candidate.fallback_group);
    out.extend_from_slice(b", [");
    for (idx, (name, kind_lower, def_hex)) in approved.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(b", ");
        }
        out.push(b'[');
        write_python_ensure_ascii_string(&mut out, name);
        out.extend_from_slice(b", [");
        write_python_ensure_ascii_string(&mut out, kind_lower);
        out.extend_from_slice(b", ");
        write_python_ensure_ascii_string(&mut out, def_hex);
        out.extend_from_slice(b"]]");
    }
    out.extend_from_slice(b"], ");
    write_python_ensure_ascii_string(&mut out, &candidate.test_url);
    out.push(b']');

    Ok(sha256_hex(&out))
}

/// Result of the 4-state fail-closed external failover pin state machine (§5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalPinState {
    /// State 1: Valid 68-byte `fallback-v2.sha256` exists (`fallback-v1.sha256` was NOT read).
    ValidV2 { digest_v2: String },
    /// State 3: No `fallback-v2.sha256`; valid 65-byte `fallback-v1.sha256` cryptographically
    /// matched `v1_compat_digest` AND all V2 checks passed; atomically persisted `fallback-v2.sha256`.
    MigratedFromV1 {
        digest_v2: String,
        matched_v1: String,
    },
    /// State 4: Neither `fallback-v2.sha256` nor `fallback-v1.sha256` exists (unenrolled).
    Unenrolled,
}

impl ExternalPinState {
    /// Return the active V2 digest if enrolled or newly migrated, or `None` if unenrolled.
    pub fn digest_v2(&self) -> Option<&str> {
        match self {
            Self::ValidV2 { digest_v2 } | Self::MigratedFromV1 { digest_v2, .. } => {
                Some(digest_v2.as_str())
            }
            Self::Unenrolled => None,
        }
    }
}

fn read_v2_pin_file(
    support_dir: &Path,
    filename: &'static str,
) -> Result<Option<String>, MihomoError> {
    let bytes = match read_private_regular_file(
        support_dir,
        filename,
        PIN_V2_BYTE_LEN,
        Some(PIN_V2_BYTE_LEN),
    )? {
        PrivateReadOutcome::Missing => return Ok(None),
        PrivateReadOutcome::Violation(detail) => {
            return Err(MihomoError::CorruptPinFile {
                file: filename,
                detail,
            });
        }
        PrivateReadOutcome::Data(b) => b,
    };

    if bytes.len() != PIN_V2_BYTE_LEN || !bytes.starts_with(PIN_V2_PREFIX.as_bytes()) || bytes[67] != b'\n' {
        return Err(MihomoError::CorruptPinFile {
            file: filename,
            detail: "content must match exact 68-byte format ^v2:[a-f0-9]{64}\\n$".into(),
        });
    }
    let hex_str = std::str::from_utf8(&bytes[3..67]).map_err(|_| MihomoError::CorruptPinFile {
        file: filename,
        detail: "pin digest is not valid ASCII".into(),
    })?;
    if !is_valid_sha256_lower_hex(hex_str) {
        return Err(MihomoError::CorruptPinFile {
            file: filename,
            detail: "pin digest must be 64 lowercase hexadecimal characters".into(),
        });
    }
    Ok(Some(hex_str.to_owned()))
}

fn read_v1_pin_file(support_dir: &Path) -> Result<Option<String>, MihomoError> {
    let bytes = match read_private_regular_file(
        support_dir,
        EXTERNAL_PIN_V1_FILE,
        PIN_V1_BYTE_LEN,
        Some(PIN_V1_BYTE_LEN),
    )? {
        PrivateReadOutcome::Missing => return Ok(None),
        PrivateReadOutcome::Violation(detail) => {
            return Err(MihomoError::CorruptPinFile {
                file: EXTERNAL_PIN_V1_FILE,
                detail,
            });
        }
        PrivateReadOutcome::Data(b) => b,
    };

    if bytes.len() != PIN_V1_BYTE_LEN || bytes[64] != b'\n' {
        return Err(MihomoError::CorruptPinFile {
            file: EXTERNAL_PIN_V1_FILE,
            detail: "content must match exact 65-byte format ^[a-f0-9]{64}\\n$".into(),
        });
    }
    let hex_str = std::str::from_utf8(&bytes[0..64]).map_err(|_| MihomoError::CorruptPinFile {
        file: EXTERNAL_PIN_V1_FILE,
        detail: "pin digest is not valid ASCII".into(),
    })?;
    if !is_valid_sha256_lower_hex(hex_str) {
        return Err(MihomoError::CorruptPinFile {
            file: EXTERNAL_PIN_V1_FILE,
            detail: "pin digest must be 64 lowercase hexadecimal characters".into(),
        });
    }
    Ok(Some(hex_str.to_owned()))
}

fn write_v2_pin_file(
    support_dir: &Path,
    filename: &'static str,
    digest_v2: &str,
) -> Result<(), MihomoError> {
    if !is_valid_sha256_lower_hex(digest_v2) {
        return Err(MihomoError::InvalidDigestHex);
    }
    let payload = format!("{PIN_V2_PREFIX}{digest_v2}\n");
    debug_assert_eq!(payload.len(), PIN_V2_BYTE_LEN);
    atomic_write_private_file(support_dir, filename, payload.as_bytes())
}

/// Execute the 4-state fail-closed external failover V1→V2 pin state machine (§5.2):
///
/// - **State 1** (`fallback-v2.sha256` exists and is valid): returns
///   [`ExternalPinState::ValidV2`] immediately and **NEVER** reads `fallback-v1.sha256`.
/// - **State 2** (`fallback-v2.sha256` exists and is corrupt/wrong perms/symlink/wrong size):
///   fails closed immediately with `Err` and **NEVER** falls back to `fallback-v1.sha256`.
/// - **State 3** (no `fallback-v2.sha256`, valid 65-byte `fallback-v1.sha256`):
///   verifies exact constant-time cryptographic match against [`v1_compat_digest`] AND
///   full V2 structural validity; upgrades atomically to `fallback-v2.sha256` (`0o600`,
///   68 bytes) ONLY when both pass. Any mismatch or error fails closed without writing V2.
/// - **State 4** (neither V2 nor V1 exists): returns [`ExternalPinState::Unenrolled`].
pub fn migrate_or_read_external_pin(
    support_dir: &Path,
    candidate: Option<&ExternalFailoverCandidate>,
) -> Result<ExternalPinState, MihomoError> {
    // State 1 & State 2: Inspect `fallback-v2.sha256` FIRST.
    // Any error here (corrupt content, bad mode, symlink, wrong size) MUST fail closed
    // immediately and NEVER fall back to `fallback-v1.sha256`.
    if let Some(digest_v2) = read_v2_pin_file(support_dir, EXTERNAL_PIN_V2_FILE)? {
        return Ok(ExternalPinState::ValidV2 { digest_v2 });
    }

    // State 4 vs State 3: `fallback-v2.sha256` is strictly absent (`ENOENT`).
    let Some(v1_pin) = read_v1_pin_file(support_dir)? else {
        return Ok(ExternalPinState::Unenrolled);
    };

    // State 3: Read-only cryptographic verification against the live external candidate.
    let Some(cand) = candidate else {
        return Err(MihomoError::MigrationCandidateRequired);
    };

    let computed_v1 = v1_compat_digest(cand)?;
    if !ct_eq_slices(computed_v1.as_bytes(), v1_pin.as_bytes()) {
        return Err(MihomoError::V1MigrationMismatch);
    }

    // Require full V2 structural/security validation before persisting V2.
    let digest_v2 = cand.validate_and_digest_v2()?;
    write_v2_pin_file(support_dir, EXTERNAL_PIN_V2_FILE, &digest_v2)?;

    Ok(ExternalPinState::MigratedFromV1 {
        digest_v2,
        matched_v1: v1_pin,
    })
}

/// Strictly isolated disk pin store for External (`fallback-v2.sha256`) and
/// Built-in (`managed-fallback-v2.sha256`) failover trust pins.
#[derive(Debug, Clone)]
pub struct PinStore {
    support_dir: PathBuf,
}

impl PinStore {
    /// Create a pin store anchored at `support_dir`.
    pub fn new(support_dir: impl Into<PathBuf>) -> Self {
        Self {
            support_dir: support_dir.into(),
        }
    }

    /// Return the support directory path.
    pub fn support_dir(&self) -> &Path {
        &self.support_dir
    }

    /// Read the V2 pin strictly isolated to `mode`:
    /// - `ProxyMode::ExternalTun` -> `fallback-v2.sha256` ONLY (does not migrate V1)
    /// - `ProxyMode::BuiltinAppOnly` -> `managed-fallback-v2.sha256` ONLY (never reads V1 or external V2)
    pub fn read_v2_pin(&self, mode: ProxyMode) -> Result<Option<String>, MihomoError> {
        read_v2_pin_file(&self.support_dir, mode.v2_pin_filename())
    }

    /// Atomically enroll/write a 64-char lowercase V2 digest pin strictly isolated to `mode`.
    pub fn write_v2_pin(&self, mode: ProxyMode, digest_v2: &str) -> Result<(), MihomoError> {
        write_v2_pin_file(&self.support_dir, mode.v2_pin_filename(), digest_v2)
    }

    /// Run the 4-state fail-closed V1→V2 migrator for External mode ONLY.
    pub fn migrate_or_read_external_pin(
        &self,
        candidate: Option<&ExternalFailoverCandidate>,
    ) -> Result<ExternalPinState, MihomoError> {
        migrate_or_read_external_pin(&self.support_dir, candidate)
    }

    /// Read the Built-in mode pin (`managed-fallback-v2.sha256`).
    /// Never reads external `fallback-v1.sha256` or `fallback-v2.sha256`.
    pub fn read_managed_pin(&self) -> Result<Option<String>, MihomoError> {
        read_v2_pin_file(&self.support_dir, MANAGED_PIN_V2_FILE)
    }

    /// Atomically enroll/write the Built-in mode pin (`managed-fallback-v2.sha256`).
    pub fn write_managed_pin(&self, digest_v2: &str) -> Result<(), MihomoError> {
        write_v2_pin_file(&self.support_dir, MANAGED_PIN_V2_FILE, digest_v2)
    }

    /// Revoke the trust pin for `mode`.
    ///
    /// For `ProxyMode::ExternalTun`, removes both `fallback-v2.sha256` and any legacy
    /// `fallback-v1.sha256` so an explicit user revocation cannot silently resurrect
    /// from an old V1 pin on the next check.
    /// For `ProxyMode::BuiltinAppOnly`, removes strictly `managed-fallback-v2.sha256`.
    pub fn revoke_pin(&self, mode: ProxyMode) -> Result<bool, MihomoError> {
        match mode {
            ProxyMode::ExternalTun => {
                let removed_v2 =
                    remove_private_file_if_exists(&self.support_dir, EXTERNAL_PIN_V2_FILE)?;
                let removed_v1 =
                    remove_private_file_if_exists(&self.support_dir, EXTERNAL_PIN_V1_FILE)?;
                Ok(removed_v2 || removed_v1)
            }
            ProxyMode::BuiltinAppOnly => {
                remove_private_file_if_exists(&self.support_dir, MANAGED_PIN_V2_FILE)
            }
        }
    }
}

// ===========================================================================
// 3. Built-in Config Snapshot & Rollback Store (0o600, O_NOFOLLOW, atomic swap)
// ===========================================================================

/// Explicit bootstrap DNS tier for built-in Mihomo (`M-1-ARCHITECTURE-DECISIONS.md` §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapPolicy {
    /// Tier 1 (recommended default): all proxy servers are global IP literals and
    /// `proxy-server-nameserver` is locked to `["tcp://127.0.0.1:1"]` (0 direct DNS).
    IpOnlyZeroBootstrapDns,
    /// Tier 2 (explicit opt-in): at least one proxy uses a hostname; `proxy-server-nameserver`
    /// uses validated public IP-literal DoH/DoT endpoints only.
    ExplicitBootstrapDns,
}

impl BootstrapPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IpOnlyZeroBootstrapDns => "ip_only_zero_bootstrap_dns",
            Self::ExplicitBootstrapDns => "explicit_bootstrap_dns",
        }
    }
}

impl fmt::Display for BootstrapPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Zero-credential snapshot metadata view safe for `console-v2.sock` broadcasts,
/// `proxy.rollback_info`, SwiftUI `ProxyPage`, and logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotMetadata {
    /// Unique opaque snapshot identifier (e.g. `"snap-<unix_secs>-<16hex>"`).
    pub snapshot_id: String,
    /// Config Digest V2 (`cm-digest-v2:managed-config`, 64 lowercase hex chars).
    pub digest_v2: String,
    /// Creation timestamp (UTC Unix epoch seconds).
    pub created_at: u64,
    /// Active bootstrap DNS policy tier.
    pub bootstrap_policy: BootstrapPolicy,
    /// Number of validated leaf proxy nodes (`1..=64`).
    pub node_count: usize,
    /// Dedicated entry selector group name bound to `listeners[0].proxy`.
    pub entry_group: String,
}

/// Full verified built-in Mihomo configuration snapshot.
///
/// Custom [`fmt::Debug`] unconditionally redacts the inner config JSON so node
/// credentials (`uuid`, `password`, `reality-opts`) can never leak into logs.
#[derive(Clone, PartialEq)]
pub struct ManagedConfigSnapshot {
    metadata: SnapshotMetadata,
    config: Value,
}

impl ManagedConfigSnapshot {
    /// Zero-credential metadata view of this snapshot.
    pub fn metadata(&self) -> &SnapshotMetadata {
        &self.metadata
    }

    /// Validated Stage-1 sanitized Mihomo JSON configuration.
    pub fn config(&self) -> &Value {
        &self.config
    }

    /// Serialize the validated Stage-1 configuration into canonical compact JSON bytes
    /// suitable for transmitting over `helper.sock` (`ApplyManagedConfigBytes`).
    pub fn canonical_config_bytes(&self) -> Result<Vec<u8>, MihomoError> {
        Ok(canonical_json_bytes(&self.config)?)
    }
}

impl fmt::Debug for ManagedConfigSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedConfigSnapshot")
            .field("metadata", &self.metadata)
            .field("config", &"[REDACTED]")
            .finish()
    }
}

/// Zero-credential status summary of active and rollback snapshots (`status.proxy.config`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotStatus {
    pub active: Option<SnapshotMetadata>,
    pub rollback_available: bool,
    pub previous: Option<SnapshotMetadata>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSnapshotEnvelope {
    version: u32,
    #[serde(flatten)]
    metadata: SnapshotMetadata,
    config: Value,
}

fn derive_bootstrap_policy(sanitized_config: &Value) -> Result<BootstrapPolicy, MihomoError> {
    let psn = sanitized_config
        .get("dns")
        .and_then(|d| d.get("proxy-server-nameserver"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            MihomoError::HelperValidation(
                "sanitized config missing dns.proxy-server-nameserver array".into(),
            )
        })?;
    if psn.len() == 1 && psn[0].as_str() == Some(TIER1_IP_ONLY_BOOTSTRAP_NAMESERVER) {
        Ok(BootstrapPolicy::IpOnlyZeroBootstrapDns)
    } else if !psn.is_empty() {
        Ok(BootstrapPolicy::ExplicitBootstrapDns)
    } else {
        Err(MihomoError::HelperValidation(
            "dns.proxy-server-nameserver must not be empty".into(),
        ))
    }
}

/// Persistence and atomic rollback store for built-in Mihomo configurations
/// (`managed-config-active.json` and `managed-config-previous.json`).
#[derive(Debug, Clone)]
pub struct ManagedConfigStore {
    support_dir: PathBuf,
}

impl ManagedConfigStore {
    /// Create a snapshot store anchored at `support_dir`.
    pub fn new(support_dir: impl Into<PathBuf>) -> Self {
        Self {
            support_dir: support_dir.into(),
        }
    }

    /// Return the support directory path.
    pub fn support_dir(&self) -> &Path {
        &self.support_dir
    }

    /// Sanitize raw user config JSON (`digest::sanitize_managed_config`), validate via
    /// `ipc::validate_helper_config_payload`, and atomically commit it as the active
    /// snapshot while retaining the prior active snapshot in `managed-config-previous.json`.
    pub fn commit_raw_config(
        &self,
        raw_input: &Value,
        created_at: Option<u64>,
    ) -> Result<SnapshotMetadata, MihomoError> {
        let sanitized = sanitize_managed_config(raw_input)?;
        self.commit_sanitized_config(&sanitized, created_at)
    }

    /// Re-validate an already-sanitized Stage-1 built-in config, promote any valid
    /// existing active snapshot to `managed-config-previous.json`, and atomically write
    /// the new active snapshot to `managed-config-active.json` (`0o600`, `O_NOFOLLOW`).
    pub fn commit_sanitized_config(
        &self,
        sanitized: &Value,
        created_at: Option<u64>,
    ) -> Result<SnapshotMetadata, MihomoError> {
        let canonical_bytes = canonical_json_bytes(sanitized)?;
        let summary = validate_helper_config_payload(&canonical_bytes)?;
        let digest_v2 = managed_config_digest_v2(sanitized)?;
        let bootstrap_policy = derive_bootstrap_policy(sanitized)?;

        let ts = created_at.unwrap_or_else(unix_now_secs);
        let rand_tag = random_hex(8)?;
        let snapshot_id = format!("snap-{ts}-{rand_tag}");

        let metadata = SnapshotMetadata {
            snapshot_id,
            digest_v2,
            created_at: ts,
            bootstrap_policy,
            node_count: summary.proxy_count,
            entry_group: summary.entry_group,
        };

        let new_bytes = encode_stored_snapshot(&metadata, sanitized)?;
        let dir_handle = ensure_validated_support_dir(&self.support_dir)?;

        // Check existing active target is never a symlink; if it is a valid snapshot,
        // promote it to `previous`. If it is a corrupt regular file, leave any existing
        // valid `previous` untouched so committing a fresh valid config can recover cleanly.
        let active_target = self.support_dir.join(MANAGED_CONFIG_ACTIVE_FILE);
        if let Ok(meta) = fs::symlink_metadata(&active_target) {
            if meta.file_type().is_symlink() {
                return Err(MihomoError::CorruptSnapshot {
                    file: MANAGED_CONFIG_ACTIVE_FILE,
                    detail: "refusing to overwrite symlink".into(),
                });
            }
        }
        let prior_active = match self.load_snapshot_file(MANAGED_CONFIG_ACTIVE_FILE) {
            Ok(snap) => snap,
            Err(MihomoError::CorruptSnapshot { .. }) => None,
            Err(e) => return Err(e),
        };
        let tmp_prev = if let Some(prev_snap) = &prior_active {
            let prev_bytes = encode_stored_snapshot(&prev_snap.metadata, &prev_snap.config)?;
            Some(write_synced_private_temp(
                &self.support_dir,
                MANAGED_CONFIG_PREVIOUS_FILE,
                &prev_bytes,
            )?)
        } else {
            None
        };

        let tmp_active = match write_synced_private_temp(
            &self.support_dir,
            MANAGED_CONFIG_ACTIVE_FILE,
            &new_bytes,
        ) {
            Ok(p) => p,
            Err(e) => {
                if let Some(tp) = tmp_prev {
                    let _ = fs::remove_file(tp);
                }
                return Err(e);
            }
        };

        // Commit previous first (if present), then atomically swap active into place.
        if let Some(tp) = tmp_prev {
            let prev_target = self.support_dir.join(MANAGED_CONFIG_PREVIOUS_FILE);
            if let Ok(meta) = fs::symlink_metadata(&prev_target) {
                if meta.file_type().is_symlink() {
                    let _ = fs::remove_file(&tp);
                    let _ = fs::remove_file(&tmp_active);
                    return Err(MihomoError::CorruptSnapshot {
                        file: MANAGED_CONFIG_PREVIOUS_FILE,
                        detail: "refusing to overwrite symlink".into(),
                    });
                }
            }
            if let Err(e) = fs::rename(&tp, &prev_target) {
                let _ = fs::remove_file(&tp);
                let _ = fs::remove_file(&tmp_active);
                return Err(MihomoError::Io(format!(
                    "atomic promotion to {MANAGED_CONFIG_PREVIOUS_FILE} failed: {e}"
                )));
            }
        }

        let active_target = self.support_dir.join(MANAGED_CONFIG_ACTIVE_FILE);
        if let Ok(meta) = fs::symlink_metadata(&active_target) {
            if meta.file_type().is_symlink() {
                let _ = fs::remove_file(&tmp_active);
                return Err(MihomoError::CorruptSnapshot {
                    file: MANAGED_CONFIG_ACTIVE_FILE,
                    detail: "refusing to overwrite symlink".into(),
                });
            }
        }
        if let Err(e) = fs::rename(&tmp_active, &active_target) {
            let _ = fs::remove_file(&tmp_active);
            return Err(MihomoError::Io(format!(
                "atomic rename into {MANAGED_CONFIG_ACTIVE_FILE} failed: {e}"
            )));
        }

        sync_dir_best_effort(&dir_handle);
        Ok(metadata)
    }

    /// Load and cryptographically verify `managed-config-active.json`.
    pub fn load_active(&self) -> Result<Option<ManagedConfigSnapshot>, MihomoError> {
        self.load_snapshot_file(MANAGED_CONFIG_ACTIVE_FILE)
    }

    /// Load and cryptographically verify `managed-config-previous.json`.
    pub fn load_previous(&self) -> Result<Option<ManagedConfigSnapshot>, MihomoError> {
        self.load_snapshot_file(MANAGED_CONFIG_PREVIOUS_FILE)
    }

    /// Return zero-credential status metadata for active and previous snapshots.
    pub fn status(&self) -> Result<SnapshotStatus, MihomoError> {
        let active = self.load_active()?.map(|s| s.metadata);
        let previous = self.load_previous()?.map(|s| s.metadata);
        Ok(SnapshotStatus {
            rollback_available: previous.is_some(),
            active,
            previous,
        })
    }

    /// Atomically roll back to `managed-config-previous.json` by swapping
    /// `managed-config-previous.json` <-> `managed-config-active.json`.
    ///
    /// - Optionally enforces optimistic concurrency preconditions `expected_snapshot_id`
    ///   and `expected_digest_v2` (as required by `proxy.rollback` in §10.3).
    /// - Fails closed on missing previous snapshot, tampered files, or mismatched
    ///   preconditions without modifying either file.
    /// - Never restores any prior admission lease or gate state.
    pub fn rollback(
        &self,
        expected_snapshot_id: Option<&str>,
        expected_digest_v2: Option<&str>,
    ) -> Result<ManagedConfigSnapshot, MihomoError> {
        let dir_handle = open_validated_support_dir_if_exists(&self.support_dir)?
            .ok_or(MihomoError::NoRollbackSnapshot)?;

        let prev = self
            .load_snapshot_file(MANAGED_CONFIG_PREVIOUS_FILE)?
            .ok_or(MihomoError::NoRollbackSnapshot)?;

        if let Some(exp_id) = expected_snapshot_id {
            if prev.metadata.snapshot_id != exp_id {
                return Err(MihomoError::SnapshotIdMismatch {
                    expected: exp_id.to_owned(),
                    actual: prev.metadata.snapshot_id,
                });
            }
        }
        if let Some(exp_digest) = expected_digest_v2 {
            if !is_valid_sha256_lower_hex(exp_digest)
                || !ct_eq_slices(prev.metadata.digest_v2.as_bytes(), exp_digest.as_bytes())
            {
                return Err(MihomoError::DigestMismatch);
            }
        }

        let cur_active = self.load_snapshot_file(MANAGED_CONFIG_ACTIVE_FILE)?;

        // Prepare both synced temp files BEFORE renaming either destination so no crash
        // can leave `active` missing or half-written.
        let new_active_bytes = encode_stored_snapshot(&prev.metadata, &prev.config)?;
        let tmp_active = write_synced_private_temp(
            &self.support_dir,
            MANAGED_CONFIG_ACTIVE_FILE,
            &new_active_bytes,
        )?;

        let tmp_prev = if let Some(ref cur) = cur_active {
            let new_prev_bytes = encode_stored_snapshot(&cur.metadata, &cur.config)?;
            match write_synced_private_temp(
                &self.support_dir,
                MANAGED_CONFIG_PREVIOUS_FILE,
                &new_prev_bytes,
            ) {
                Ok(p) => Some(p),
                Err(e) => {
                    let _ = fs::remove_file(&tmp_active);
                    return Err(e);
                }
            }
        } else {
            None
        };

        let active_target = self.support_dir.join(MANAGED_CONFIG_ACTIVE_FILE);
        let prev_target = self.support_dir.join(MANAGED_CONFIG_PREVIOUS_FILE);

        if let Err(e) = fs::rename(&tmp_active, &active_target) {
            let _ = fs::remove_file(&tmp_active);
            if let Some(tp) = tmp_prev {
                let _ = fs::remove_file(tp);
            }
            return Err(MihomoError::Io(format!(
                "rollback atomic activation failed: {e}"
            )));
        }

        if let Some(tp) = tmp_prev {
            if let Err(e) = fs::rename(&tp, &prev_target) {
                let _ = fs::remove_file(&tp);
                sync_dir_best_effort(&dir_handle);
                return Err(MihomoError::Io(format!(
                    "rollback atomic previous-swap failed: {e}"
                )));
            }
        } else {
            let _ = remove_private_file_if_exists(&self.support_dir, MANAGED_CONFIG_PREVIOUS_FILE);
        }

        sync_dir_best_effort(&dir_handle);
        Ok(prev)
    }

    fn load_snapshot_file(
        &self,
        filename: &'static str,
    ) -> Result<Option<ManagedConfigSnapshot>, MihomoError> {
        let bytes = match read_private_regular_file(
            &self.support_dir,
            filename,
            MAX_SNAPSHOT_FILE_BYTES,
            None,
        )? {
            PrivateReadOutcome::Missing => return Ok(None),
            PrivateReadOutcome::Violation(detail) => {
                return Err(MihomoError::CorruptSnapshot {
                    file: filename,
                    detail,
                });
            }
            PrivateReadOutcome::Data(b) => b,
        };

        // Strict parse rejects BOM, duplicate keys, deep nesting, and trailing tokens.
        let canonical = parse_strict_json_bytes(&bytes).map_err(|e| {
            MihomoError::CorruptSnapshot {
                file: filename,
                detail: e.to_string(),
            }
        })?;
        let val = canonical
            .to_json_value()
            .map_err(|e| MihomoError::CorruptSnapshot {
                file: filename,
                detail: e.to_string(),
            })?;
        let envelope: StoredSnapshotEnvelope = serde_json::from_value(val).map_err(|e| {
            MihomoError::CorruptSnapshot {
                file: filename,
                detail: e.to_string(),
            }
        })?;

        if envelope.version != STORED_SNAPSHOT_VERSION {
            return Err(MihomoError::CorruptSnapshot {
                file: filename,
                detail: format!(
                    "unsupported snapshot version {} (expected {STORED_SNAPSHOT_VERSION})",
                    envelope.version
                ),
            });
        }
        if envelope.metadata.snapshot_id.is_empty()
            || envelope.metadata.snapshot_id.len() > 128
            || envelope
                .metadata
                .snapshot_id
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f)
        {
            return Err(MihomoError::CorruptSnapshot {
                file: filename,
                detail: "invalid snapshot_id".into(),
            });
        }
        if !is_valid_sha256_lower_hex(&envelope.metadata.digest_v2) {
            return Err(MihomoError::CorruptSnapshot {
                file: filename,
                detail: "invalid digest_v2 format".into(),
            });
        }

        // Re-validate the stored Stage-1 config and verify metadata + Digest V2 integrity.
        let canonical_cfg =
            canonical_json_bytes(&envelope.config).map_err(|e| MihomoError::CorruptSnapshot {
                file: filename,
                detail: e.to_string(),
            })?;
        let summary = validate_helper_config_payload(&canonical_cfg).map_err(|e| {
            MihomoError::CorruptSnapshot {
                file: filename,
                detail: format!("stored config failed closed-world validation: {e}"),
            }
        })?;
        let actual_digest = managed_config_digest_v2(&envelope.config).map_err(|e| {
            MihomoError::CorruptSnapshot {
                file: filename,
                detail: e.to_string(),
            }
        })?;
        if !ct_eq_slices(
            actual_digest.as_bytes(),
            envelope.metadata.digest_v2.as_bytes(),
        ) {
            return Err(MihomoError::CorruptSnapshot {
                file: filename,
                detail: "stored digest_v2 does not match config contents".into(),
            });
        }
        let derived_policy = derive_bootstrap_policy(&envelope.config).map_err(|e| {
            MihomoError::CorruptSnapshot {
                file: filename,
                detail: e.to_string(),
            }
        })?;
        if derived_policy != envelope.metadata.bootstrap_policy
            || summary.proxy_count != envelope.metadata.node_count
            || summary.entry_group != envelope.metadata.entry_group
        {
            return Err(MihomoError::CorruptSnapshot {
                file: filename,
                detail: "stored snapshot metadata does not match config contents".into(),
            });
        }

        Ok(Some(ManagedConfigSnapshot {
            metadata: envelope.metadata,
            config: envelope.config,
        }))
    }
}

fn encode_stored_snapshot(
    metadata: &SnapshotMetadata,
    config: &Value,
) -> Result<Vec<u8>, MihomoError> {
    let envelope = StoredSnapshotEnvelope {
        version: STORED_SNAPSHOT_VERSION,
        metadata: metadata.clone(),
        config: config.clone(),
    };
    let mut bytes = serde_json::to_vec(&envelope)
        .map_err(|e| MihomoError::Io(format!("failed to serialize snapshot: {e}")))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_SNAPSHOT_FILE_BYTES {
        return Err(MihomoError::HelperValidation(format!(
            "encoded snapshot size {} exceeds maximum {MAX_SNAPSHOT_FILE_BYTES}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

// ===========================================================================
// 4. Bounded Restart Backoff Tracker ([1s, 2s, 5s, 15s], max 5 / 5-min window)
// ===========================================================================

/// Action decided after a built-in Mihomo crash (`M-1-ARCHITECTURE-DECISIONS.md` §3.4).
///
/// Built-in failure NEVER falls back to external port `7893` or direct connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartDecision {
    /// Block gate immediately and schedule a built-in Mihomo restart on port `17893`
    /// after `delay_ns` (earliest restart time `retry_at_ns`).
    ScheduleRestart {
        /// 1-based restart index inside the current 5-minute window (`1..=5`).
        attempt_in_window: usize,
        /// Backoff delay in exact integer nanoseconds (`1s`, `2s`, `5s`, or `15s`).
        delay_ns: MonotonicNs,
        /// Monotonic timestamp (`CLOCK_MONOTONIC`) at which restart may proceed.
        retry_at_ns: MonotonicNs,
        /// Always [`MANAGED_UPSTREAM_PORT`] (`17893`); never falls back to `7893` or direct.
        upstream_port: u16,
    },
    /// Exceeded 5 restarts within 5 minutes: hard error latched permanently until
    /// explicit user intervention ([`RestartBackoff::acknowledge_user_reset`]).
    /// Traffic MUST stay blocked; NEVER falls back to external `7893` or direct.
    LatchedHardError {
        restarts_in_window: usize,
        reason: String,
    },
}

/// Pure, sleep-safe (`CLOCK_MONOTONIC` integer nanosecond) bounded restart backoff
/// tracker for built-in Mihomo (`[1s, 2s, 5s, 15s]`, max 5 restarts per 5-minute window).
#[derive(Debug, Clone)]
pub struct RestartBackoff {
    /// Monotonic timestamps (`MonotonicNs`) of restarts scheduled inside the active window.
    restart_timestamps: VecDeque<MonotonicNs>,
    /// Earliest monotonic timestamp at which the pending restart may execute.
    next_restart_at_ns: Option<MonotonicNs>,
    /// Hard-error latch set when a crash occurs with 5 restarts already in the 5-min window.
    /// Remains latched indefinitely until explicit user intervention.
    latched: bool,
    /// Human-readable reason captured when latched.
    latch_reason: Option<String>,
    /// Lifetime count of scheduled restarts (informational telemetry).
    total_restarts: u64,
}

impl Default for RestartBackoff {
    fn default() -> Self {
        Self::new()
    }
}

impl RestartBackoff {
    /// Construct a fresh, unlatched backoff tracker.
    pub const fn new() -> Self {
        Self {
            restart_timestamps: VecDeque::new(),
            next_restart_at_ns: None,
            latched: false,
            latch_reason: None,
            total_restarts: 0,
        }
    }

    /// Prune restart entries strictly aged out (`now_ns >= ts && now_ns - ts >= 300s`).
    /// Never prunes timestamps in the future (`ts > now_ns`) to stay fail-closed on clock anomalies.
    fn prune_window(&mut self, now_ns: MonotonicNs) {
        while let Some(&oldest) = self.restart_timestamps.front() {
            if now_ns >= oldest && now_ns - oldest >= RESTART_WINDOW_NS {
                self.restart_timestamps.pop_front();
            } else {
                break;
            }
        }
    }

    /// Record a built-in Mihomo crash at monotonic timestamp `now_ns` (`CLOCK_MONOTONIC`).
    ///
    /// - Schedules restarts with delays `[1s, 2s, 5s, 15s, 15s]` for up to 5 restarts
    ///   in any sliding 5-minute window.
    /// - On the next crash while 5 restarts are already in the 5-minute window (or if
    ///   already latched), latches a hard error requiring explicit user intervention.
    /// - NEVER returns port `7893` or direct fallback.
    pub fn record_crash(
        &mut self,
        now_ns: MonotonicNs,
        reason: impl Into<String>,
    ) -> RestartDecision {
        let reason_str = reason.into();
        if self.latched {
            return RestartDecision::LatchedHardError {
                restarts_in_window: self.restart_timestamps.len(),
                reason: self
                    .latch_reason
                    .clone()
                    .unwrap_or_else(|| reason_str),
            };
        }

        self.prune_window(now_ns);

        if self.restart_timestamps.len() >= MAX_RESTARTS_PER_WINDOW {
            self.latched = true;
            self.next_restart_at_ns = None;
            let latch_msg = format!(
                "built-in Mihomo crashed repeatedly ({MAX_RESTARTS_PER_WINDOW} restarts within 5 minutes); manual user intervention required ({reason_str})"
            );
            self.latch_reason = Some(latch_msg.clone());
            return RestartDecision::LatchedHardError {
                restarts_in_window: self.restart_timestamps.len(),
                reason: latch_msg,
            };
        }

        let prior = self.restart_timestamps.len();
        let delay_ns = RESTART_BACKOFF_SCHEDULE_NS
            [prior.min(RESTART_BACKOFF_SCHEDULE_NS.len() - 1)];
        let retry_at_ns = now_ns.saturating_add(delay_ns);

        self.restart_timestamps.push_back(now_ns);
        self.next_restart_at_ns = Some(retry_at_ns);
        self.total_restarts = self.total_restarts.saturating_add(1);

        RestartDecision::ScheduleRestart {
            attempt_in_window: self.restart_timestamps.len(),
            delay_ns,
            retry_at_ns,
            upstream_port: MANAGED_UPSTREAM_PORT,
        }
    }

    /// Returns `true` if a hard error is latched (requires explicit user intervention).
    pub const fn is_latched(&self) -> bool {
        self.latched
    }

    /// Returns the latched hard error explanation, if latched.
    pub fn latch_reason(&self) -> Option<&str> {
        self.latch_reason.as_deref()
    }

    /// Returns `true` iff a scheduled restart is due at `now_ns` and not latched.
    pub fn is_restart_due(&self, now_ns: MonotonicNs) -> bool {
        if self.latched {
            return false;
        }
        match self.next_restart_at_ns {
            Some(due) => now_ns >= due,
            None => false,
        }
    }

    /// Earliest monotonic timestamp at which a pending restart may run, if any.
    pub const fn next_restart_at_ns(&self) -> Option<MonotonicNs> {
        if self.latched {
            None
        } else {
            self.next_restart_at_ns
        }
    }

    /// Number of restarts currently within the 5-minute sliding window as of `now_ns`.
    pub fn restarts_in_window(&self, now_ns: MonotonicNs) -> usize {
        self.restart_timestamps
            .iter()
            .filter(|&&ts| ts > now_ns || now_ns - ts < RESTART_WINDOW_NS)
            .count()
    }

    /// Total number of restarts scheduled over the lifetime of this tracker.
    pub const fn total_restarts(&self) -> u64 {
        self.total_restarts
    }

    /// Clear the pending restart timestamp once the restart attempt has been launched.
    pub fn mark_restart_started(&mut self) {
        self.next_restart_at_ns = None;
    }

    /// Explicit user intervention hook (e.g. user re-imports config, clicks retry, or
    /// re-enables built-in mode): clears the hard-error latch and resets the 5-min window.
    pub fn acknowledge_user_reset(&mut self) {
        self.latched = false;
        self.latch_reason = None;
        self.restart_timestamps.clear();
        self.next_restart_at_ns = None;
    }
}

// ===========================================================================
// 5. Single-Shot Leaf Delay Probe Rate-Limiter & Unix HTTP Controller Client
// ===========================================================================

/// Validated non-secret view of Mihomo `GET /configs` (used for external Verge
/// readonly TUN/mode inspection and mock testing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerConfigsView {
    pub mode: String,
    pub allow_lan: bool,
    pub tun_enable: bool,
    pub tun_auto_route: bool,
    pub tun_device: Option<String>,
    pub tun_inet4_addresses: Vec<String>,
    pub tun_inet6_addresses: Vec<String>,
}

/// Validated non-secret view of a single proxy entry from Mihomo `GET /proxies`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerProxyEntry {
    pub name: String,
    pub kind: String,
    pub now: Option<String>,
    pub all: Vec<String>,
    pub alive: Option<bool>,
    pub dialer_proxy: Option<String>,
    pub provider_name: Option<String>,
    pub test_url: Option<String>,
}

impl ControllerProxyEntry {
    /// Returns `true` iff this controller entry is a selectable leaf proxy node
    /// (not a group with `all` members, not a group type, and not a reserved target).
    pub fn is_leaf(&self) -> bool {
        if !self.all.is_empty() || is_reserved_proxy_name(&self.name) {
            return false;
        }
        !matches!(
            self.kind.to_ascii_lowercase().as_str(),
            "selector"
                | "fallback"
                | "urltest"
                | "loadbalance"
                | "relay"
                | "direct"
                | "reject"
                | "rejectdrop"
                | "pass"
                | "compatible"
        )
    }
}

/// Informational outcome of a single-shot leaf delay probe.
///
/// Strictly for UI/diagnostics — NEVER grants or extends any admission lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelayProbeResult {
    pub node: String,
    pub test_url: String,
    pub delay_ms: u64,
    pub probed_at_ns: MonotonicNs,
}

#[derive(Debug, Default)]
struct DelayLimiterInner {
    in_flight: bool,
    last_probed_ns: HashMap<String, MonotonicNs>,
}

/// Single-shot leaf delay probe rate-limiter (`docs/M-1-ARCHITECTURE-DECISIONS.md` §0, §10.3):
/// - Global cap: `1` concurrent probe ([`DELAY_PROBE_MAX_CONCURRENT`]).
/// - Per-node cooldown: `3s` ([`DELAY_PROBE_NODE_COOLDOWN_NS`]) on `CLOCK_MONOTONIC`.
/// - Fixed `TEST_URLS` allowlist, `timeout=3500ms`, `expected=204`, outer `4s` cap.
#[derive(Debug, Clone)]
pub struct DelayLimiter {
    clock: Arc<dyn Clock>,
    inner: Arc<Mutex<DelayLimiterInner>>,
}

impl Default for DelayLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl DelayLimiter {
    /// Create a rate-limiter backed by `SystemMonotonicClock` (`CLOCK_MONOTONIC`).
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemMonotonicClock::new()))
    }

    /// Create a rate-limiter backed by a custom [`Clock`] (e.g. [`crate::clock::VirtualClock`]).
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            inner: Arc::new(Mutex::new(DelayLimiterInner::default())),
        }
    }

    /// Validate that `url` belongs to the server-side fixed [`TEST_URLS`] allowlist.
    pub fn validate_test_url(url: &str) -> Result<(), MihomoError> {
        if TEST_URLS.contains(&url) {
            Ok(())
        } else {
            Err(MihomoError::DisallowedTestUrl)
        }
    }

    /// Validate that `leaf_name` is a safe single-segment proxy node identifier.
    pub fn validate_leaf_name(leaf_name: &str) -> Result<(), MihomoError> {
        if leaf_name.is_empty()
            || leaf_name.len() > MAX_LEAF_NAME_BYTES
            || leaf_name == "."
            || leaf_name == ".."
            || leaf_name.trim() != leaf_name
            || leaf_name
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f || b == b'/' || b == b'\\')
        {
            return Err(MihomoError::InvalidNode(
                "leaf proxy name is empty, oversized, or contains forbidden characters".into(),
            ));
        }
        if is_reserved_proxy_name(leaf_name) {
            return Err(MihomoError::InvalidNode(format!(
                "reserved proxy target {leaf_name:?} cannot be delay-probed"
            )));
        }
        Ok(())
    }

    /// Return remaining per-node cooldown in milliseconds (0 if ready now).
    pub fn cooldown_remaining_ms(&self, node: &str) -> u64 {
        let now = self.clock.now_ns();
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(&last_ns) = guard.last_probed_ns.get(node) else {
            return 0;
        };
        if now < last_ns {
            return DELAY_PROBE_NODE_COOLDOWN_NS / NS_PER_MS;
        }
        let elapsed = now - last_ns;
        if elapsed >= DELAY_PROBE_NODE_COOLDOWN_NS {
            0
        } else {
            let rem_ns = DELAY_PROBE_NODE_COOLDOWN_NS - elapsed;
            rem_ns.div_ceil(NS_PER_MS).max(1)
        }
    }

    /// Returns `true` if a global delay probe permit is currently held.
    pub fn is_busy(&self) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.in_flight
    }

    /// Attempt to acquire the global single-probe permit for `(leaf_name, test_url)`.
    ///
    /// Fails immediately (non-blocking) with:
    /// - [`MihomoError::InvalidNode`] if `leaf_name` is invalid or reserved,
    /// - [`MihomoError::DisallowedTestUrl`] if `test_url` is not in [`TEST_URLS`],
    /// - [`MihomoError::ProbeBusy`] if another probe is currently in flight,
    /// - [`MihomoError::NodeRateLimited`] if `leaf_name` was probed `< 3s` ago.
    pub fn try_acquire(
        &self,
        leaf_name: &str,
        test_url: &str,
    ) -> Result<DelayProbePermit, MihomoError> {
        Self::validate_leaf_name(leaf_name)?;
        Self::validate_test_url(test_url)?;

        let now = self.clock.now_ns();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if guard.in_flight {
            return Err(MihomoError::ProbeBusy);
        }

        if let Some(&last_ns) = guard.last_probed_ns.get(leaf_name) {
            if now < last_ns {
                return Err(MihomoError::NodeRateLimited {
                    retry_after_ms: DELAY_PROBE_NODE_COOLDOWN_NS / NS_PER_MS,
                });
            }
            let elapsed = now - last_ns;
            if elapsed < DELAY_PROBE_NODE_COOLDOWN_NS {
                let rem_ns = DELAY_PROBE_NODE_COOLDOWN_NS - elapsed;
                return Err(MihomoError::NodeRateLimited {
                    retry_after_ms: rem_ns.div_ceil(NS_PER_MS).max(1),
                });
            }
        }

        // Bound cooldown map size by evicting expired entries if needed.
        if guard.last_probed_ns.len() >= MAX_COOLDOWN_TRACKED_NODES {
            guard.last_probed_ns.retain(|_, &mut ts| {
                ts > now || now.saturating_sub(ts) < DELAY_PROBE_NODE_COOLDOWN_NS
            });
            if guard.last_probed_ns.len() >= MAX_COOLDOWN_TRACKED_NODES {
                // Evict oldest entry to keep memory strictly bounded.
                if let Some(oldest_key) = guard
                    .last_probed_ns
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(k, _)| k.clone())
                {
                    guard.last_probed_ns.remove(&oldest_key);
                }
            }
        }

        guard.in_flight = true;
        guard.last_probed_ns.insert(leaf_name.to_owned(), now);

        Ok(DelayProbePermit {
            clock: Arc::clone(&self.clock),
            inner: Arc::clone(&self.inner),
            node: leaf_name.to_owned(),
            test_url: test_url.to_owned(),
            acquired_at_ns: now,
        })
    }

    /// Execute a rate-limited single-shot leaf delay probe via `client`, enforcing
    /// global concurrency = 1, 3s per-node cooldown, fixed `TEST_URLS`,
    /// `timeout=3500ms`, `expected=204`, and the outer 4s timeout cap.
    pub async fn probe_leaf_delay(
        &self,
        client: &UnixHttpClient,
        leaf_name: &str,
        test_url: &str,
    ) -> Result<DelayProbeResult, MihomoError> {
        self.probe_leaf_delay_with_cap(
            client,
            leaf_name,
            test_url,
            Duration::from_millis(DELAY_PROBE_OUTER_CAP_MS),
        )
        .await
    }

    async fn probe_leaf_delay_with_cap(
        &self,
        client: &UnixHttpClient,
        leaf_name: &str,
        test_url: &str,
        outer_cap: Duration,
    ) -> Result<DelayProbeResult, MihomoError> {
        let permit = self.try_acquire(leaf_name, test_url)?;
        let capped = outer_cap.min(Duration::from_millis(DELAY_PROBE_OUTER_CAP_MS));
        let delay_ms = client
            .get_leaf_delay(
                permit.node(),
                permit.test_url(),
                DELAY_PROBE_TIMEOUT_MS,
                capped,
            )
            .await?;
        let probed_at_ns = self.clock.now_ns();
        Ok(DelayProbeResult {
            node: permit.node().to_owned(),
            test_url: permit.test_url().to_owned(),
            delay_ms,
            probed_at_ns,
        })
    }

    /// Same as [`Self::probe_leaf_delay`], additionally verifying against a live
    /// `/proxies` map that `leaf_name` exists and is a true leaf node (never a group).
    pub async fn probe_leaf_delay_checked(
        &self,
        client: &UnixHttpClient,
        proxies: &BTreeMap<String, ControllerProxyEntry>,
        leaf_name: &str,
        test_url: &str,
    ) -> Result<DelayProbeResult, MihomoError> {
        let entry = proxies.get(leaf_name).ok_or_else(|| {
            MihomoError::InvalidNode(format!("proxy node {leaf_name:?} not found"))
        })?;
        if !entry.is_leaf() {
            return Err(MihomoError::InvalidNode(format!(
                "target {leaf_name:?} is a proxy group or built-in target, not a leaf node"
            )));
        }
        self.probe_leaf_delay(client, leaf_name, test_url).await
    }
}

/// RAII permit guaranteeing the global concurrency slot is released on normal
/// completion, error, timeout, or async task cancellation.
#[derive(Debug)]
pub struct DelayProbePermit {
    clock: Arc<dyn Clock>,
    inner: Arc<Mutex<DelayLimiterInner>>,
    node: String,
    test_url: String,
    acquired_at_ns: MonotonicNs,
}

impl DelayProbePermit {
    pub fn node(&self) -> &str {
        &self.node
    }

    pub fn test_url(&self) -> &str {
        &self.test_url
    }

    pub const fn acquired_at_ns(&self) -> MonotonicNs {
        self.acquired_at_ns
    }
}

impl Drop for DelayProbePermit {
    fn drop(&mut self) {
        let finished_ns = self.clock.now_ns();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.in_flight = false;
        // Anchor cooldown to the later of acquire or completion time so slow probes
        // cannot immediately re-fire after dropping.
        let entry = guard
            .last_probed_ns
            .entry(self.node.clone())
            .or_insert(finished_ns);
        if finished_ns > *entry {
            *entry = finished_ns;
        }
    }
}

// ---------------------------------------------------------------------------
// UnixHttpClient: Bounded HTTP/1.1 over Unix Domain Socket (httparse + Tokio)
// ---------------------------------------------------------------------------

/// Raw HTTP response returned by [`UnixHttpClient::request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixHttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Strictly bounded async HTTP/1.1 client over a local Unix domain socket for
/// external Clash Verge readonly inspection and mock controller testing.
#[derive(Debug, Clone)]
pub struct UnixHttpClient {
    socket_path: PathBuf,
    default_timeout: Duration,
}

impl UnixHttpClient {
    /// Construct a client targeting `socket_path` with default 600ms timeout.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            default_timeout: Duration::from_millis(DEFAULT_CONTROLLER_TIMEOUT_MS),
        }
    }

    /// Override the default timeout for convenience queries (`/configs`, `/proxies`, `PUT`).
    pub fn with_default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = timeout;
        self
    }

    /// Return the configured Unix socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Execute a bounded HTTP/1.1 request over the Unix domain socket with an outer timeout.
    pub async fn request(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<&[u8]>,
        max_body_bytes: usize,
        timeout: Duration,
    ) -> Result<UnixHttpResponse, MihomoError> {
        validate_http_request_line_parts(method, path_and_query)?;
        validate_unix_socket_path(&self.socket_path)?;

        let socket_path = self.socket_path.clone();
        let req_bytes = build_http11_request(method, path_and_query, body);

        tokio::time::timeout(timeout, async move {
            let mut stream = UnixStream::connect(&socket_path)
                .await
                .map_err(|e| MihomoError::Io(format!("unix socket connect failed: {e}")))?;

            stream
                .write_all(&req_bytes)
                .await
                .map_err(|e| MihomoError::Io(format!("unix socket write failed: {e}")))?;

            read_http11_response(&mut stream, max_body_bytes).await
        })
        .await
        .map_err(|_| {
            MihomoError::Timeout(format!(
                "controller request {method} {path_and_query} exceeded {}ms",
                timeout.as_millis()
            ))
        })?
    }

    /// Readonly `GET /configs` returning a sanitized [`ControllerConfigsView`]
    /// (bounded at 64 KiB, drops any secrets/credentials).
    pub async fn get_configs(&self) -> Result<ControllerConfigsView, MihomoError> {
        let resp = self
            .request(
                "GET",
                "/configs",
                None,
                MAX_CONTROLLER_CONFIGS_BODY,
                self.default_timeout,
            )
            .await?;
        if resp.status != 200 {
            return Err(MihomoError::ControllerProtocol(format!(
                "GET /configs returned HTTP {}",
                resp.status
            )));
        }
        let val: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MihomoError::ControllerProtocol(format!("invalid /configs JSON: {e}")))?;
        let obj = val.as_object().ok_or_else(|| {
            MihomoError::ControllerProtocol("/configs payload must be a JSON object".into())
        })?;
        let mode = obj
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let allow_lan = obj
            .get("allow-lan")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let tun = obj.get("tun").and_then(Value::as_object);
        let tun_enable = tun
            .and_then(|t| t.get("enable"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let tun_auto_route = tun
            .and_then(|t| t.get("auto-route"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let tun_device = tun
            .and_then(|t| t.get("device"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let tun_inet4_addresses = extract_string_array(tun.and_then(|t| t.get("inet4-address")));
        let tun_inet6_addresses = extract_string_array(tun.and_then(|t| t.get("inet6-address")));

        Ok(ControllerConfigsView {
            mode,
            allow_lan,
            tun_enable,
            tun_auto_route,
            tun_device,
            tun_inet4_addresses,
            tun_inet6_addresses,
        })
    }

    /// Readonly `GET /proxies` returning sanitized proxy entries (bounded at 1 MiB,
    /// zero node secrets).
    pub async fn get_proxies(
        &self,
    ) -> Result<BTreeMap<String, ControllerProxyEntry>, MihomoError> {
        let resp = self
            .request(
                "GET",
                "/proxies",
                None,
                MAX_CONTROLLER_PROXIES_BODY,
                self.default_timeout,
            )
            .await?;
        if resp.status != 200 {
            return Err(MihomoError::ControllerProtocol(format!(
                "GET /proxies returned HTTP {}",
                resp.status
            )));
        }
        let val: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MihomoError::ControllerProtocol(format!("invalid /proxies JSON: {e}")))?;
        let proxies_obj = val
            .get("proxies")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                MihomoError::ControllerProtocol("/proxies missing 'proxies' object".into())
            })?;

        let mut out = BTreeMap::new();
        for (name, raw) in proxies_obj {
            let Some(pobj) = raw.as_object() else {
                continue;
            };
            let kind = pobj
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let now = pobj
                .get("now")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let all = extract_string_array(pobj.get("all"));
            let alive = pobj.get("alive").and_then(Value::as_bool);
            let dialer_proxy = pobj
                .get("dialer-proxy")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let provider_name = pobj
                .get("provider-name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let test_url = pobj
                .get("testUrl")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);

            out.insert(
                name.clone(),
                ControllerProxyEntry {
                    name: name.clone(),
                    kind,
                    now,
                    all,
                    alive,
                    dialer_proxy,
                    provider_name,
                    test_url,
                },
            );
        }
        Ok(out)
    }

    /// Execute a single-shot leaf delay query:
    /// `GET /proxies/<percent_encoded_leaf>/delay?url=<encoded_url>&timeout=<ms>&expected=204`.
    ///
    /// Callers in production should invoke this through [`DelayLimiter::probe_leaf_delay`]
    /// so global concurrency (1) and per-node cooldown (3s) are enforced.
    pub async fn get_leaf_delay(
        &self,
        leaf_name: &str,
        test_url: &str,
        timeout_ms: u64,
        outer_timeout: Duration,
    ) -> Result<u64, MihomoError> {
        DelayLimiter::validate_leaf_name(leaf_name)?;
        DelayLimiter::validate_test_url(test_url)?;
        if !(500..=5_000).contains(&timeout_ms) {
            return Err(MihomoError::ControllerProtocol(
                "delay timeout_ms must be within 500..=5000".into(),
            ));
        }

        let capped_outer = outer_timeout.min(Duration::from_millis(DELAY_PROBE_OUTER_CAP_MS));
        let path = format!(
            "/proxies/{}/delay?url={}&timeout={timeout_ms}&expected={DELAY_PROBE_EXPECTED_STATUS}",
            percent_encode_component(leaf_name),
            percent_encode_component(test_url),
        );

        let resp = self
            .request("GET", &path, None, MAX_CONTROLLER_DELAY_BODY, capped_outer)
            .await?;

        if resp.status != 200 {
            return Err(MihomoError::ProbeNoResponse {
                status: resp.status,
                detail: "controller delay probe did not return HTTP 200".into(),
            });
        }
        let val: Value = serde_json::from_slice(&resp.body).map_err(|e| {
            MihomoError::ControllerProtocol(format!("invalid /delay JSON response: {e}"))
        })?;
        let delay = val.get("delay").and_then(Value::as_u64).unwrap_or(0);
        if delay == 0 {
            return Err(MihomoError::ProbeNoResponse {
                status: resp.status,
                detail: "controller reported zero/missing delay".into(),
            });
        }
        Ok(delay)
    }

    /// Issue a controlled `PUT /proxies/<encoded_group>` with `{"name": member}`
    /// (forbids `GLOBAL` and reserved targets; callers MUST revoke gate before calling).
    pub async fn put_select(&self, group: &str, member: &str) -> Result<(), MihomoError> {
        DelayLimiter::validate_leaf_name(group)?;
        DelayLimiter::validate_leaf_name(member)?;
        let body = serde_json::to_vec(&serde_json::json!({ "name": member }))
            .map_err(|e| MihomoError::ControllerProtocol(e.to_string()))?;
        let path = format!("/proxies/{}", percent_encode_component(group));
        let resp = self
            .request(
                "PUT",
                &path,
                Some(&body),
                MAX_CONTROLLER_DELAY_BODY,
                self.default_timeout,
            )
            .await?;
        if resp.status != 200 && resp.status != 204 {
            return Err(MihomoError::ControllerProtocol(format!(
                "PUT /proxies/<group> rejected with HTTP {}",
                resp.status
            )));
        }
        Ok(())
    }
}

fn extract_string_array(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Percent-encode a URL path segment or query value identically to Python `urllib.parse.quote(s, safe='')`
/// (RFC 3986 unreserved characters `A-Z a-z 0-9 - _ . ~` kept verbatim, all other UTF-8 bytes `%XX`).
pub fn percent_encode_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn validate_unix_socket_path(path: &Path) -> Result<(), MihomoError> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err(MihomoError::InvalidSocketPath(
            "socket path is empty or contains NUL".into(),
        ));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| {
        MihomoError::InvalidSocketPath(format!("cannot stat controller socket: {e}"))
    })?;
    if meta.file_type().is_symlink() {
        return Err(MihomoError::InvalidSocketPath(
            "controller socket path must not be a symlink".into(),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(MihomoError::InvalidSocketPath(
            "controller path is not a Unix domain socket".into(),
        ));
    }
    Ok(())
}

fn validate_http_request_line_parts(method: &str, path: &str) -> Result<(), MihomoError> {
    if !matches!(method, "GET" | "PUT" | "POST" | "DELETE" | "HEAD") {
        return Err(MihomoError::ControllerProtocol(format!(
            "unsupported HTTP method {method:?}"
        )));
    }
    if !path.starts_with('/')
        || path.len() > 2048
        || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(MihomoError::ControllerProtocol(
            "invalid HTTP request target".into(),
        ));
    }
    Ok(())
}

fn build_http11_request(method: &str, path_and_query: &str, body: Option<&[u8]>) -> Vec<u8> {
    let payload = body.unwrap_or(&[]);
    let mut req = Vec::with_capacity(128 + path_and_query.len() + payload.len());
    let _ = write!(
        req,
        "{method} {path_and_query} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
    );
    if !payload.is_empty() || method == "PUT" || method == "POST" {
        let _ = write!(
            req,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        );
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(payload);
    req
}

async fn read_http11_response(
    stream: &mut UnixStream,
    max_body_bytes: usize,
) -> Result<UnixHttpResponse, MihomoError> {
    let mut raw = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];

    // 1. Read response headers up to MAX_CONTROLLER_HEADER_BYTES.
    let (status, header_end, content_length, is_chunked) = loop {
        let mut headers = [httparse::EMPTY_HEADER; MAX_CONTROLLER_HEADERS];
        let mut parsed = httparse::Response::new(&mut headers);
        match parsed.parse(&raw) {
            Ok(httparse::Status::Complete(body_offset)) => {
                let code = parsed.code.ok_or_else(|| {
                    MihomoError::ControllerProtocol("HTTP response missing status code".into())
                })?;

                let mut cl: Option<usize> = None;
                let mut chunked = false;
                let mut saw_te = false;

                for h in parsed.headers.iter() {
                    if h.name.eq_ignore_ascii_case("content-length") {
                        let val_str = std::str::from_utf8(h.value)
                            .map_err(|_| {
                                MihomoError::ControllerProtocol(
                                    "non-UTF-8 Content-Length header".into(),
                                )
                            })?
                            .trim();
                        if val_str.is_empty() || !val_str.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(MihomoError::ControllerProtocol(
                                "malformed Content-Length header".into(),
                            ));
                        }
                        let len: usize = val_str.parse().map_err(|_| {
                            MihomoError::ControllerProtocol("Content-Length overflow".into())
                        })?;
                        if let Some(prev) = cl {
                            if prev != len {
                                return Err(MihomoError::ControllerProtocol(
                                    "conflicting duplicate Content-Length headers".into(),
                                ));
                            }
                        } else {
                            cl = Some(len);
                        }
                    } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                        saw_te = true;
                        let val_str = std::str::from_utf8(h.value)
                            .map_err(|_| {
                                MihomoError::ControllerProtocol(
                                    "non-UTF-8 Transfer-Encoding header".into(),
                                )
                            })?
                            .trim()
                            .to_ascii_lowercase();
                        if val_str == "chunked" {
                            chunked = true;
                        } else {
                            return Err(MihomoError::ControllerProtocol(format!(
                                "unsupported Transfer-Encoding {val_str:?}"
                            )));
                        }
                    }
                }

                // RFC 9112 smuggling defense: forbid simultaneous Content-Length + Transfer-Encoding.
                if saw_te && cl.is_some() {
                    return Err(MihomoError::ControllerProtocol(
                        "response contains both Content-Length and Transfer-Encoding".into(),
                    ));
                }

                break (code, body_offset, cl, chunked);
            }
            Ok(httparse::Status::Partial) => {
                if raw.len() >= MAX_CONTROLLER_HEADER_BYTES {
                    return Err(MihomoError::ControllerProtocol(format!(
                        "HTTP response headers exceed {MAX_CONTROLLER_HEADER_BYTES} bytes"
                    )));
                }
                let n = stream
                    .read(&mut tmp)
                    .await
                    .map_err(|e| MihomoError::Io(format!("unix socket read failed: {e}")))?;
                if n == 0 {
                    return Err(MihomoError::ControllerProtocol(
                        "unexpected EOF before complete HTTP response headers".into(),
                    ));
                }
                raw.extend_from_slice(&tmp[..n]);
                if raw.len() > MAX_CONTROLLER_HEADER_BYTES && !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    return Err(MihomoError::ControllerProtocol(format!(
                        "HTTP response headers exceed {MAX_CONTROLLER_HEADER_BYTES} bytes"
                    )));
                }
            }
            Err(e) => {
                return Err(MihomoError::ControllerProtocol(format!(
                    "malformed HTTP response: {e}"
                )));
            }
        }
    };

    // HTTP 204 / 304 / 1xx have no body.
    if status == 204 || status == 304 || (100..200).contains(&status) {
        return Ok(UnixHttpResponse {
            status,
            body: Vec::new(),
        });
    }

    let mut leftover = raw.split_off(header_end);

    if is_chunked {
        let body = read_chunked_body(stream, &mut leftover, max_body_bytes).await?;
        return Ok(UnixHttpResponse { status, body });
    }

    if let Some(expected_len) = content_length {
        if expected_len > max_body_bytes {
            return Err(MihomoError::ControllerProtocol(format!(
                "response Content-Length {expected_len} exceeds limit {max_body_bytes}"
            )));
        }
        if leftover.len() > expected_len {
            leftover.truncate(expected_len);
        }
        while leftover.len() < expected_len {
            let need = expected_len - leftover.len();
            let to_read = need.min(tmp.len());
            let n = stream
                .read(&mut tmp[..to_read])
                .await
                .map_err(|e| MihomoError::Io(format!("unix socket body read failed: {e}")))?;
            if n == 0 {
                return Err(MihomoError::ControllerProtocol(format!(
                    "truncated HTTP body: got {} of {expected_len} bytes",
                    leftover.len()
                )));
            }
            leftover.extend_from_slice(&tmp[..n]);
        }
        return Ok(UnixHttpResponse {
            status,
            body: leftover,
        });
    }

    // Close-delimited body (bounded strictly at max_body_bytes).
    if leftover.len() > max_body_bytes {
        return Err(MihomoError::ControllerProtocol(format!(
            "response body exceeds limit {max_body_bytes}"
        )));
    }
    loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| MihomoError::Io(format!("unix socket body read failed: {e}")))?;
        if n == 0 {
            break;
        }
        if leftover.len().saturating_add(n) > max_body_bytes {
            return Err(MihomoError::ControllerProtocol(format!(
                "response body exceeds limit {max_body_bytes}"
            )));
        }
        leftover.extend_from_slice(&tmp[..n]);
    }
    Ok(UnixHttpResponse {
        status,
        body: leftover,
    })
}

async fn read_chunked_body(
    stream: &mut UnixStream,
    buf: &mut Vec<u8>,
    max_body_bytes: usize,
) -> Result<Vec<u8>, MihomoError> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let mut tmp = [0u8; 4096];

    loop {
        // Ensure we have a full chunk-size line ending in `\r\n`.
        let line_end = loop {
            if let Some(pos) = find_crlf(&buf[cursor..]) {
                break cursor + pos;
            }
            if buf.len() - cursor > 1024 {
                return Err(MihomoError::ControllerProtocol(
                    "chunk header line too long".into(),
                ));
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| MihomoError::Io(format!("chunked read failed: {e}")))?;
            if n == 0 {
                return Err(MihomoError::ControllerProtocol(
                    "unexpected EOF while reading chunk header".into(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[cursor..line_end]).map_err(|_| {
            MihomoError::ControllerProtocol("non-UTF-8 chunk size line".into())
        })?;
        // Strip optional chunk extensions `;...`.
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(MihomoError::ControllerProtocol(
                "invalid hex chunk size".into(),
            ));
        }
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| MihomoError::ControllerProtocol("chunk size overflow".into()))?;
        cursor = line_end + 2;

        if chunk_size == 0 {
            // Drain optional trailers until empty CRLF line (bounded).
            let mut trailer_bytes = 0usize;
            loop {
                let end = loop {
                    if let Some(pos) = find_crlf(&buf[cursor..]) {
                        break cursor + pos;
                    }
                    let n = stream
                        .read(&mut tmp)
                        .await
                        .map_err(|e| MihomoError::Io(format!("chunk trailer read failed: {e}")))?;
                    if n == 0 {
                        break buf.len();
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() - cursor > 4096 {
                        return Err(MihomoError::ControllerProtocol(
                            "chunk trailers exceed limit".into(),
                        ));
                    }
                };
                if end == cursor || end == buf.len() {
                    break;
                }
                trailer_bytes = trailer_bytes.saturating_add(end - cursor + 2);
                if trailer_bytes > 4096 {
                    return Err(MihomoError::ControllerProtocol(
                        "chunk trailers exceed limit".into(),
                    ));
                }
                cursor = end + 2;
            }
            return Ok(out);
        }

        if out.len().saturating_add(chunk_size) > max_body_bytes {
            return Err(MihomoError::ControllerProtocol(format!(
                "chunked response exceeds limit {max_body_bytes}"
            )));
        }

        let needed = chunk_size + 2; // payload + trailing CRLF
        while buf.len() - cursor < needed {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| MihomoError::Io(format!("chunk payload read failed: {e}")))?;
            if n == 0 {
                return Err(MihomoError::ControllerProtocol(
                    "unexpected EOF inside chunk payload".into(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }

        out.extend_from_slice(&buf[cursor..cursor + chunk_size]);
        if &buf[cursor + chunk_size..cursor + chunk_size + 2] != b"\r\n" {
            return Err(MihomoError::ControllerProtocol(
                "missing CRLF after chunk payload".into(),
            ));
        }
        cursor += needed;

        // Compact already-consumed buffer bytes periodically.
        if cursor >= 8192 {
            buf.drain(..cursor);
            cursor = 0;
        }
    }
}

fn find_crlf(slice: &[u8]) -> Option<usize> {
    slice.windows(2).position(|w| w == b"\r\n")
}

// ===========================================================================
// 6. Comprehensive Pure-Rust Unit Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::VirtualClock;
    use serde_json::json;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;
    use tokio::net::UnixListener;

    const SAMPLE_UUID_A: &str = "550e8400-e29b-41d4-a716-446655440000";
    const SAMPLE_UUID_B: &str = "660e8400-e29b-41d4-a716-446655440111";
    const SAMPLE_REALITY_KEY: &str = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";

    fn private_temp_support_dir() -> TempDir {
        let dir = tempfile::Builder::new()
            .prefix("cm-mihomo-test-")
            .tempdir_in("/private/tmp")
            .expect("create temp support dir in /private/tmp");
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn write_raw_file(dir: &Path, name: &str, bytes: &[u8], mode: u32) {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
    }

    fn sample_tier1_raw_config(tag: &str) -> Value {
        json!({
            "proxies": [
                {
                    "name": format!("ip-vless-{tag}"),
                    "type": "vless",
                    "server": "203.0.113.10",
                    "port": 443,
                    "uuid": SAMPLE_UUID_A,
                    "tls": true,
                    "flow": "xtls-rprx-vision",
                    "network": "tcp",
                    "servername": "edge.example.com",
                    "client-fingerprint": "chrome",
                    "udp": false,
                    "skip-cert-verify": false,
                    "reality-opts": {
                        "public-key": SAMPLE_REALITY_KEY,
                        "short-id": "a1b2c3d4"
                    }
                },
                {
                    "name": format!("ip-trojan-{tag}"),
                    "type": "trojan",
                    "server": "198.51.100.20",
                    "port": 443,
                    "password": format!("super-secret-trojan-{tag}"),
                    "sni": "grpc.example.com",
                    "network": "grpc",
                    "udp": false,
                    "client-fingerprint": "firefox",
                    "alpn": ["h2"],
                    "skip-cert-verify": false,
                    "grpc-opts": {
                        "grpc-service-name": "tunService"
                    }
                }
            ],
            "proxy-groups": [
                {
                    "name": format!("Entry-{tag}"),
                    "type": "select",
                    "proxies": [format!("Auto-{tag}"), format!("ip-vless-{tag}"), format!("ip-trojan-{tag}")]
                },
                {
                    "name": format!("Auto-{tag}"),
                    "type": "fallback",
                    "proxies": [format!("ip-vless-{tag}"), format!("ip-trojan-{tag}")],
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": 300,
                    "timeout": 3500,
                    "lazy": true
                }
            ]
        })
    }

    fn sample_tier2_raw_config() -> Value {
        json!({
            "proxy-server-nameserver": [
                "https://1.1.1.1/dns-query",
                "tls://9.9.9.9:853"
            ],
            "proxies": [
                {
                    "name": "domain-vless",
                    "type": "vless",
                    "server": "node.example.com",
                    "port": 443,
                    "uuid": SAMPLE_UUID_B,
                    "tls": true,
                    "network": "ws",
                    "servername": "node.example.com",
                    "ws-opts": {
                        "path": "/ws",
                        "headers": { "Host": "node.example.com" }
                    }
                }
            ],
            "proxy-groups": [
                {
                    "name": "DomainEntry",
                    "type": "select",
                    "proxies": ["domain-vless"]
                }
            ]
        })
    }

    // -----------------------------------------------------------------------
    // 1. Explicit Persisted Proxy Mode Tests
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_mode_defaults_to_external_tun_and_never_auto_selects_builtin() {
        let dir = private_temp_support_dir();
        let store = ProxyModeStore::new(dir.path());

        // Absent proxy-mode.json -> ExternalTun default.
        assert_eq!(store.load_mode().unwrap(), ProxyMode::ExternalTun);
        assert_eq!(store.load_record().unwrap(), None);

        // Even if built-in config snapshots, managed pin, and directories exist,
        // proxy mode MUST STILL default to ExternalTun when proxy-mode.json is absent!
        let cfg_store = ManagedConfigStore::new(dir.path());
        cfg_store
            .commit_raw_config(&sample_tier1_raw_config("v1"), Some(1_700_000_000))
            .unwrap();
        let pin_store = PinStore::new(dir.path());
        pin_store
            .write_managed_pin(&"a".repeat(64))
            .unwrap();
        fs::create_dir(dir.path().join("mihomo-runtime")).unwrap();

        assert_eq!(store.load_mode().unwrap(), ProxyMode::ExternalTun);
        assert_eq!(ProxyMode::ExternalTun.upstream_port(), EXTERNAL_UPSTREAM_PORT);
        assert_eq!(ProxyMode::BuiltinAppOnly.upstream_port(), MANAGED_UPSTREAM_PORT);
        assert_eq!(ProxyMode::ExternalTun.to_policy_mode(), Mode::External);
        assert_eq!(ProxyMode::BuiltinAppOnly.to_policy_mode(), Mode::Managed);
    }

    #[test]
    fn proxy_mode_opt_in_persistence_permissions_and_fail_closed_checks() {
        let dir = private_temp_support_dir();
        let store = ProxyModeStore::new(dir.path());

        // Switching to BuiltinAppOnly without experimental acknowledgement MUST fail.
        assert_eq!(
            store.save_mode(ProxyMode::BuiltinAppOnly, false),
            Err(MihomoError::ExperimentalAckRequired)
        );
        assert!(!dir.path().join(PROXY_MODE_FILE).exists());

        // Explicit opt-in succeeds and writes 0o600 regular file atomically.
        let saved = store.save_mode(ProxyMode::BuiltinAppOnly, true).unwrap();
        assert_eq!(saved.mode, ProxyMode::BuiltinAppOnly);
        assert!(saved.acknowledge_experimental);
        let meta = fs::symlink_metadata(dir.path().join(PROXY_MODE_FILE)).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(store.load_mode().unwrap(), ProxyMode::BuiltinAppOnly);

        // Switching back to ExternalTun persists cleanly.
        let back = store.save_mode(ProxyMode::ExternalTun, false).unwrap();
        assert_eq!(back.mode, ProxyMode::ExternalTun);
        assert_eq!(store.load_mode().unwrap(), ProxyMode::ExternalTun);

        // Bad permissions (0o644) -> fail closed.
        fs::set_permissions(dir.path().join(PROXY_MODE_FILE), Permissions::from_mode(0o644))
            .unwrap();
        assert!(matches!(
            store.load_mode(),
            Err(MihomoError::CorruptModeFile(_))
        ));

        // Unknown field -> fail closed (`deny_unknown_fields`).
        write_raw_file(
            dir.path(),
            PROXY_MODE_FILE,
            br#"{"version":1,"mode":"external_tun","extra":true}"#,
            0o600,
        );
        assert!(matches!(
            store.load_mode(),
            Err(MihomoError::CorruptModeFile(_))
        ));

        // Unacknowledged builtin_app_only on disk -> fail closed.
        write_raw_file(
            dir.path(),
            PROXY_MODE_FILE,
            br#"{"version":1,"mode":"builtin_app_only","acknowledge_experimental":false}"#,
            0o600,
        );
        assert_eq!(store.load_mode(), Err(MihomoError::ExperimentalAckRequired));

        // Symlink -> fail closed (`O_NOFOLLOW`).
        let real = dir.path().join("other-mode.json");
        write_raw_file(
            dir.path(),
            "other-mode.json",
            br#"{"version":1,"mode":"external_tun"}"#,
            0o600,
        );
        fs::remove_file(dir.path().join(PROXY_MODE_FILE)).unwrap();
        symlink(&real, dir.path().join(PROXY_MODE_FILE)).unwrap();
        assert!(matches!(
            store.load_mode(),
            Err(MihomoError::CorruptModeFile(_))
        ));
    }

    // -----------------------------------------------------------------------
    // 2. V1 Compat Digest & 4-State Fail-Closed V1 -> V2 Migration Tests
    // -----------------------------------------------------------------------

    #[test]
    fn v1_compat_digest_matches_ruby_and_python_failover_py_golden_vectors() {
        // Golden Case 1: ASCII VLESS + Trojan with nested reality-opts keys NOT sorted
        // (`short-id` before `public-key`). Cross-verified against Ruby 0.6.2 + failover.py.
        let yaml_case1 = r#"proxies:
  - type: Vless
    name: node-a
    server: 203.0.113.10
    port: 443
    uuid: 550e8400-e29b-41d4-a716-446655440000
    tls: true
    network: tcp
    servername: edge.example.com
    client-fingerprint: chrome
    udp: false
    reality-opts:
      short-id: a1b2c3d4
      public-key: abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG
  - name: node-b
    type: Trojan
    server: 198.51.100.20
    port: 443
    password: fixture-password-1
    sni: grpc.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: tunService
    alpn:
      - h2
      - http/1.1
"#;
        let cand1 = ExternalFailoverCandidate::from_yaml_bytes(
            yaml_case1.as_bytes(),
            "Protected",
            "AutoPool",
            "https://www.gstatic.com/generate_204",
            &["node-a", "node-b"],
        )
        .unwrap();
        let (t_a, h_a) = v1_compat_node_digest(&cand1.ordered_members[0]).unwrap();
        let (t_b, h_b) = v1_compat_node_digest(&cand1.ordered_members[1]).unwrap();
        assert_eq!(t_a, "vless");
        assert_eq!(
            h_a,
            "3075662c8d9a96df79501608ec6c0e0e51c1c73dd7a2bcb283b7d7ee2a085e52"
        );
        assert_eq!(t_b, "trojan");
        assert_eq!(
            h_b,
            "341521326f7eb577093f7c7b693a7f202829fa46d1eeba161a2097a70bfc3617"
        );
        assert_eq!(
            v1_compat_digest(&cand1).unwrap(),
            "753eef9e273f86b95160c6a6da4036fa4f64bfc25e1350f8bb13ba648c615627"
        );

        // Golden Case 2: Reordering nested keys in `reality-opts` MUST change V1 digest
        // (matching Ruby shallow `p.sort.to_h`) while producing the IDENTICAL V2 digest!
        let yaml_case2 = yaml_case1.replace(
            "      short-id: a1b2c3d4\n      public-key: abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
            "      public-key: abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n      short-id: a1b2c3d4",
        );
        let cand2 = ExternalFailoverCandidate::from_yaml_bytes(
            yaml_case2.as_bytes(),
            "Protected",
            "AutoPool",
            "https://www.gstatic.com/generate_204",
            &["node-a", "node-b"],
        )
        .unwrap();
        assert_eq!(
            v1_compat_digest(&cand2).unwrap(),
            "647cec01be7b7b5ae6f97b4248956c5ff133447260d647b7dfac515822008721"
        );
        assert_eq!(
            cand1.validate_and_digest_v2().unwrap(),
            cand2.validate_and_digest_v2().unwrap(),
            "Config Digest V2 must be invariant to nested key reordering"
        );

        // Golden Case 3: CJK + Emoji surrogate pairs + ws-opts nested headers + quotes/slashes.
        let yaml_case3 = r#"proxies:
  - name: "香港节点 🇭🇰 #1"
    type: vless
    server: ws.example.com
    port: 8443
    uuid: 660e8400-e29b-41d4-a716-446655440111
    tls: true
    network: ws
    servername: ws.example.com
    ws-opts:
      headers:
        X-Custom: "val\"quote\\slash/"
        Host: ws.example.com
      path: "/tunnel/v2"
      max-early-data: 2048
  - name: "日本 🚀 备用"
    type: trojan
    server: jp.example.com
    port: 443
    password: "p@ss/word"
    sni: jp.example.com
"#;
        let cand3 = ExternalFailoverCandidate::from_yaml_bytes(
            yaml_case3.as_bytes(),
            "专用分组 🌏",
            "自动切换 ⚡",
            "http://www.gstatic.com/generate_204",
            &["香港节点 🇭🇰 #1", "日本 🚀 备用"],
        )
        .unwrap();
        assert_eq!(
            v1_compat_digest(&cand3).unwrap(),
            "9150a07ae35e964d5894b473a15ef28741e2d93bfcdf3bbc6a4dcdaa8733e15a"
        );

        // Golden Case 4: JSON fixture matching `tests/test_failover.py`.
        let json_case4 = r#"{"proxies":[{"name":"aa","type":"vless","server":"aa.test","port":443,"uuid":"fixture-secret"},{"name":"bb","type":"vless","server":"bb.test","port":443,"uuid":"fixture-secret"}]}"#;
        let cand4 = ExternalFailoverCandidate::from_yaml_bytes(
            json_case4.as_bytes(),
            "mine",
            "switch",
            "http://www.gstatic.com/generate_204",
            &["aa", "bb"],
        )
        .unwrap();
        assert_eq!(
            v1_compat_digest(&cand4).unwrap(),
            "308ade2e1b3dcbf35a1f2ac606812191075654eb1d1c01693a9efcdc306e11db"
        );

        // Golden Case 5: Swapping member order `[bb, aa]` flips BOTH V1 and V2 digests!
        let cand5 = ExternalFailoverCandidate::from_yaml_bytes(
            json_case4.as_bytes(),
            "mine",
            "switch",
            "http://www.gstatic.com/generate_204",
            &["bb", "aa"],
        )
        .unwrap();
        assert_eq!(
            v1_compat_digest(&cand5).unwrap(),
            "37fe189df0a48a56a698890ee30859f02cabee0fa9ca52da907bd77d7af1fb83"
        );
        assert_ne!(
            cand4.validate_and_digest_v2().unwrap(),
            cand5.validate_and_digest_v2().unwrap()
        );

        // Golden Case 6: Empty testUrl, null, bools, negative ints, nested arrays, tabs/newlines,
        // Latin-1 (`é`), Greek (`Ω`), and Emoji (`😀`) surrogate pair.
        let json_case6 = r#"{"proxies":[{"name":"n1","type":"vless","server":"1.example.com","port":443,"meta":{"z":null,"a":[true,false,-5,0],"esc":"a\tb\nc"}},{"name":"n2","type":"trojan","server":"2.example.com","port":8443,"password":"pw"},{"name":"n3-é-Ω-😀","type":"ss","server":"3.example.com","port":1080,"cipher":"aes-256-gcm"}]}"#;
        let cand6 = ExternalFailoverCandidate::from_yaml_bytes(
            json_case6.as_bytes(),
            "G",
            "F",
            "",
            &["n1", "n2", "n3-é-Ω-😀"],
        )
        .unwrap();
        assert_eq!(
            v1_compat_digest(&cand6).unwrap(),
            "b18068a1ba1d42b31bc50540af662ad5f5694e7bd7c14cb313936707281a2e31"
        );
    }

    #[test]
    fn four_state_v1_to_v2_migration_and_corrupt_v2_fail_closed() {
        let dir = private_temp_support_dir();
        let json_cfg = r#"{"proxies":[{"name":"aa","type":"vless","server":"aa.test","port":443,"uuid":"fixture-secret"},{"name":"bb","type":"vless","server":"bb.test","port":443,"uuid":"fixture-secret"}]}"#;
        let cand = ExternalFailoverCandidate::from_yaml_bytes(
            json_cfg.as_bytes(),
            "mine",
            "switch",
            "http://www.gstatic.com/generate_204",
            &["aa", "bb"],
        )
        .unwrap();
        let expected_v1 = v1_compat_digest(&cand).unwrap();
        let expected_v2 = cand.validate_and_digest_v2().unwrap();

        // --- State 4: Neither V2 nor V1 exists -> Unenrolled ---
        assert_eq!(
            migrate_or_read_external_pin(dir.path(), Some(&cand)).unwrap(),
            ExternalPinState::Unenrolled
        );

        // --- State 3 (mismatch): Valid V1 exists, but candidate does NOT match -> fail closed, no V2 ---
        write_raw_file(
            dir.path(),
            EXTERNAL_PIN_V1_FILE,
            format!("{expected_v1}\n").as_bytes(),
            0o600,
        );
        let tampered_cfg = json_cfg.replace("aa.test", "evil.test");
        let tampered_cand = ExternalFailoverCandidate::from_yaml_bytes(
            tampered_cfg.as_bytes(),
            "mine",
            "switch",
            "http://www.gstatic.com/generate_204",
            &["aa", "bb"],
        )
        .unwrap();
        assert_eq!(
            migrate_or_read_external_pin(dir.path(), Some(&tampered_cand)),
            Err(MihomoError::V1MigrationMismatch)
        );
        assert!(!dir.path().join(EXTERNAL_PIN_V2_FILE).exists());

        // State 3 without candidate -> fail closed, no V2 written.
        assert_eq!(
            migrate_or_read_external_pin(dir.path(), None),
            Err(MihomoError::MigrationCandidateRequired)
        );
        assert!(!dir.path().join(EXTERNAL_PIN_V2_FILE).exists());

        // --- State 3 (exact match + V2 valid): Upgrades atomically to 68-byte 0o600 V2 ---
        let migrated = migrate_or_read_external_pin(dir.path(), Some(&cand)).unwrap();
        assert_eq!(
            migrated,
            ExternalPinState::MigratedFromV1 {
                digest_v2: expected_v2.clone(),
                matched_v1: expected_v1.clone(),
            }
        );
        let v2_path = dir.path().join(EXTERNAL_PIN_V2_FILE);
        let v2_meta = fs::symlink_metadata(&v2_path).unwrap();
        assert_eq!(v2_meta.mode() & 0o777, 0o600);
        assert_eq!(v2_meta.size(), PIN_V2_BYTE_LEN as u64);
        assert_eq!(fs::read_to_string(&v2_path).unwrap(), format!("v2:{expected_v2}\n"));

        // --- State 1: Valid V2 exists -> uses V2 directly and NEVER reads V1 (even if V1 is corrupt!) ---
        write_raw_file(dir.path(), EXTERNAL_PIN_V1_FILE, b"CORRUPT-V1", 0o644);
        assert_eq!(
            migrate_or_read_external_pin(dir.path(), None).unwrap(),
            ExternalPinState::ValidV2 {
                digest_v2: expected_v2.clone(),
            }
        );

        // --- State 2: Corrupt V2 MUST fail closed and NEVER fall back to valid matching V1! ---
        // Restore a completely valid, cryptographically matching V1 pin alongside corrupt V2 variants.
        write_raw_file(
            dir.path(),
            EXTERNAL_PIN_V1_FILE,
            format!("{expected_v1}\n").as_bytes(),
            0o600,
        );

        // 2a: Wrong permissions (0o644) on V2.
        fs::set_permissions(&v2_path, Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            migrate_or_read_external_pin(dir.path(), Some(&cand)),
            Err(MihomoError::CorruptPinFile { file: EXTERNAL_PIN_V2_FILE, .. })
        ));

        // 2b: Truncated V2 (67 bytes, missing newline).
        write_raw_file(
            dir.path(),
            EXTERNAL_PIN_V2_FILE,
            format!("v2:{expected_v2}").as_bytes(),
            0o600,
        );
        assert!(matches!(
            migrate_or_read_external_pin(dir.path(), Some(&cand)),
            Err(MihomoError::CorruptPinFile { file: EXTERNAL_PIN_V2_FILE, .. })
        ));

        // 2c: Uppercase hex in V2.
        write_raw_file(
            dir.path(),
            EXTERNAL_PIN_V2_FILE,
            format!("v2:{}\n", expected_v2.to_ascii_uppercase()).as_bytes(),
            0o600,
        );
        assert!(matches!(
            migrate_or_read_external_pin(dir.path(), Some(&cand)),
            Err(MihomoError::CorruptPinFile { file: EXTERNAL_PIN_V2_FILE, .. })
        ));

        // 2d: Symlink at `fallback-v2.sha256` -> rejected by O_NOFOLLOW, NEVER falls back to V1!
        let target_v2 = dir.path().join("real-v2.sha256");
        write_raw_file(
            dir.path(),
            "real-v2.sha256",
            format!("v2:{expected_v2}\n").as_bytes(),
            0o600,
        );
        fs::remove_file(&v2_path).unwrap();
        symlink(&target_v2, &v2_path).unwrap();
        assert!(matches!(
            migrate_or_read_external_pin(dir.path(), Some(&cand)),
            Err(MihomoError::CorruptPinFile { file: EXTERNAL_PIN_V2_FILE, .. })
        ));

        // 2e: Directory at `fallback-v2.sha256` -> rejected by S_ISREG, NEVER falls back to V1!
        fs::remove_file(&v2_path).unwrap();
        fs::create_dir(&v2_path).unwrap();
        fs::set_permissions(&v2_path, Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            migrate_or_read_external_pin(dir.path(), Some(&cand)),
            Err(MihomoError::CorruptPinFile { file: EXTERNAL_PIN_V2_FILE, .. })
        ));

        // 2f: Named pipe (FIFO) at `fallback-v2.sha256` -> rejected non-blocking (O_NONBLOCK + S_ISREG),
        // NEVER hangs and NEVER falls back to V1!
        fs::remove_dir(&v2_path).unwrap();
        let c_fifo = std::ffi::CString::new(v2_path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path in our private temp directory.
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        assert!(matches!(
            migrate_or_read_external_pin(dir.path(), Some(&cand)),
            Err(MihomoError::CorruptPinFile { file: EXTERNAL_PIN_V2_FILE, .. })
        ));
    }

    #[test]
    fn insecure_or_symlink_support_directory_fails_closed() {
        let dir = private_temp_support_dir();
        let mode_store = ProxyModeStore::new(dir.path());
        let pin_store = PinStore::new(dir.path());
        let snap_store = ManagedConfigStore::new(dir.path());

        // Group/other readable directory (0o755) MUST be rejected across all stores.
        fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            mode_store.load_mode(),
            Err(MihomoError::InsecureDirectory(_))
        ));
        assert!(matches!(
            pin_store.read_managed_pin(),
            Err(MihomoError::InsecureDirectory(_))
        ));
        assert!(matches!(
            snap_store.load_active(),
            Err(MihomoError::InsecureDirectory(_))
        ));
        assert!(matches!(
            mode_store.save_mode(ProxyMode::ExternalTun, false),
            Err(MihomoError::InsecureDirectory(_))
        ));

        // Symlinked support directory MUST be rejected by O_DIRECTORY | O_NOFOLLOW.
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let parent = private_temp_support_dir();
        let link_dir = parent.path().join("support-link");
        symlink(dir.path(), &link_dir).unwrap();
        assert!(matches!(
            ProxyModeStore::new(&link_dir).load_mode(),
            Err(MihomoError::InsecureDirectory(_))
        ));
        assert!(matches!(
            PinStore::new(&link_dir).write_managed_pin(&"a".repeat(64)),
            Err(MihomoError::InsecureDirectory(_))
        ));
    }

    #[test]
    fn yaml_11_ambiguity_rejected_while_quoted_scalars_pass() {
        for bad_yaml in [
            "proxies:\n  - name: a\n    type: vless\n    tls: yes\n",
            "proxies:\n  - name: a\n    type: vless\n    udp: no\n",
            "proxies:\n  - name: a\n    type: vless\n    short-id: 0123\n",
            "proxies:\n  - name: a\n    type: vless\n    port: 0o673\n",
            "proxies:\n  - name: a\n    type: vless\n    interval: 1_000\n",
            "proxies:\n  - name: a\n    type: vless\n    extra: {flag: on}\n",
        ] {
            assert!(
                matches!(
                    parse_ordered_yaml_bytes(bad_yaml.as_bytes()),
                    Err(MihomoError::Yaml11Ambiguity(_))
                ),
                "expected YAML 1.1 ambiguity rejection for: {bad_yaml}"
            );
        }

        // Quoted scalars (`"yes"`, `'0123'`, `"1_000"`) and URLs MUST be accepted.
        let good_yaml = r#"proxies:
  - name: a
    type: vless
    tls: true
    udp: false
    url: https://www.gstatic.com/generate_204
    note: "yes"
    short-id: '01234567'
    label: "1_000"
"#;
        let parsed = parse_ordered_yaml_bytes(good_yaml.as_bytes()).unwrap();
        assert!(parsed.get("proxies").is_some());

        // Security hardening via YamlBackend prescan + BudgetedOrderedSeed:
        // Billion Laughs alias bomb, interior U+FEFF, Unicode line breaks, custom tags,
        // and embedded NUL bytes (in both YAML and JSON escaped strings) MUST fail closed.
        let alias_bomb = concat!(
            "a: &a [\"lol\", \"lol\", \"lol\", \"lol\"]\n",
            "b: &b [*a, *a, *a, *a]\n",
            "c: &c [*b, *b, *b, *b]\n",
            "d: &d [*c, *c, *c, *c]\n",
            "e: &e [*d, *d, *d, *d]\n",
            "f: &f [*e, *e, *e, *e]\n",
            "root: *f\n",
        );
        assert!(parse_ordered_yaml_bytes(alias_bomb.as_bytes()).is_err());
        assert!(parse_ordered_yaml_bytes("a: 1\n\u{FEFF}b: 2\n".as_bytes()).is_err());
        for sep in ['\u{0085}', '\u{2028}', '\u{2029}'] {
            let line_break_yaml = format!("a: 1\n# comment{sep}b: 2\n");
            assert!(parse_ordered_yaml_bytes(line_break_yaml.as_bytes()).is_err());
        }
        assert!(parse_ordered_yaml_bytes(b"k: !custom val\n").is_err());
        assert!(parse_ordered_yaml_bytes(b"k: \"a\\0b\"\n").is_err());
        assert!(parse_ordered_json_bytes(br#"{"k":"a\u0000b"}"#).is_err());
    }

    #[test]
    fn external_and_builtin_disk_pins_are_strictly_isolated() {
        let dir = private_temp_support_dir();
        let store = PinStore::new(dir.path());
        let ext_digest = "1".repeat(64);
        let mgd_digest = "2".repeat(64);

        // Write external V2 + legacy V1 pins; Builtin MUST NOT see either.
        store
            .write_v2_pin(ProxyMode::ExternalTun, &ext_digest)
            .unwrap();
        write_raw_file(
            dir.path(),
            EXTERNAL_PIN_V1_FILE,
            format!("{}\n", "3".repeat(64)).as_bytes(),
            0o600,
        );
        assert_eq!(store.read_managed_pin().unwrap(), None);
        assert_eq!(
            store.read_v2_pin(ProxyMode::BuiltinAppOnly).unwrap(),
            None
        );

        // Write Builtin pin; External MUST still see only ext_digest.
        store.write_managed_pin(&mgd_digest).unwrap();
        assert_eq!(
            store.read_v2_pin(ProxyMode::ExternalTun).unwrap(),
            Some(ext_digest)
        );
        assert_eq!(
            store.read_v2_pin(ProxyMode::BuiltinAppOnly).unwrap(),
            Some(mgd_digest.clone())
        );

        // Revoking External pin removes both V2 and legacy V1 (preventing V1 resurrection),
        // without touching Builtin pin.
        assert!(store.revoke_pin(ProxyMode::ExternalTun).unwrap());
        assert!(!dir.path().join(EXTERNAL_PIN_V2_FILE).exists());
        assert!(!dir.path().join(EXTERNAL_PIN_V1_FILE).exists());
        assert_eq!(store.read_managed_pin().unwrap(), Some(mgd_digest));
    }

    // -----------------------------------------------------------------------
    // 3. Built-in Config Snapshot & Rollback Store Tests
    // -----------------------------------------------------------------------

    #[test]
    fn snapshot_commit_rollback_swap_zero_credentials_and_tamper_detection() {
        let dir = private_temp_support_dir();
        let store = ManagedConfigStore::new(dir.path());

        // Empty store -> no active, no rollback.
        let empty = store.status().unwrap();
        assert!(empty.active.is_none());
        assert!(!empty.rollback_available);
        assert_eq!(store.rollback(None, None), Err(MihomoError::NoRollbackSnapshot));

        // Commit #1 (Tier 1 IP-only zero bootstrap DNS).
        let meta1 = store
            .commit_raw_config(&sample_tier1_raw_config("one"), Some(1_700_000_001))
            .unwrap();
        assert_eq!(meta1.bootstrap_policy, BootstrapPolicy::IpOnlyZeroBootstrapDns);
        assert_eq!(meta1.node_count, 2);
        assert_eq!(meta1.entry_group, "Entry-one");
        assert_eq!(meta1.created_at, 1_700_000_001);
        assert!(is_valid_sha256_lower_hex(&meta1.digest_v2));

        let active_meta_fs = fs::symlink_metadata(dir.path().join(MANAGED_CONFIG_ACTIVE_FILE)).unwrap();
        assert_eq!(active_meta_fs.mode() & 0o777, 0o600);
        assert!(!dir.path().join(MANAGED_CONFIG_PREVIOUS_FILE).exists());

        // Verify zero credentials in metadata JSON and Debug output!
        let snap1 = store.load_active().unwrap().unwrap();
        let meta_json = serde_json::to_string(snap1.metadata()).unwrap();
        let snap_debug = format!("{snap1:?}");
        for secret in [SAMPLE_UUID_A, SAMPLE_REALITY_KEY, "super-secret-trojan-one"] {
            assert!(!meta_json.contains(secret), "secret leaked into metadata JSON");
            assert!(!snap_debug.contains(secret), "secret leaked into Debug output");
        }
        assert!(snap_debug.contains("[REDACTED]"));

        // Commit #2 (Tier 2 explicit DoH/DoT bootstrap DNS).
        let meta2 = store
            .commit_raw_config(&sample_tier2_raw_config(), Some(1_700_000_002))
            .unwrap();
        assert_eq!(meta2.bootstrap_policy, BootstrapPolicy::ExplicitBootstrapDns);
        assert_eq!(meta2.node_count, 1);
        assert_eq!(meta2.entry_group, "DomainEntry");
        assert_ne!(meta1.snapshot_id, meta2.snapshot_id);
        assert_ne!(meta1.digest_v2, meta2.digest_v2);

        let st = store.status().unwrap();
        assert!(st.rollback_available);
        assert_eq!(st.active.as_ref(), Some(&meta2));
        assert_eq!(st.previous.as_ref(), Some(&meta1));
        assert_eq!(
            fs::symlink_metadata(dir.path().join(MANAGED_CONFIG_PREVIOUS_FILE))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );

        // Rollback with mismatched snapshot_id or digest fails closed without modifying disk.
        assert!(matches!(
            store.rollback(Some("wrong-id"), Some(&meta1.digest_v2)),
            Err(MihomoError::SnapshotIdMismatch { .. })
        ));
        assert_eq!(
            store.rollback(Some(&meta1.snapshot_id), Some(&"f".repeat(64))),
            Err(MihomoError::DigestMismatch)
        );
        assert_eq!(store.load_active().unwrap().unwrap().metadata(), &meta2);

        // Valid rollback atomically swaps active <-> previous.
        let rolled = store
            .rollback(Some(&meta1.snapshot_id), Some(&meta1.digest_v2))
            .unwrap();
        assert_eq!(rolled.metadata(), &meta1);
        let st_after = store.status().unwrap();
        assert_eq!(st_after.active.as_ref(), Some(&meta1));
        assert_eq!(st_after.previous.as_ref(), Some(&meta2));

        // Second rollback swaps cleanly back to meta2.
        let rolled_back = store
            .rollback(Some(&meta2.snapshot_id), Some(&meta2.digest_v2))
            .unwrap();
        assert_eq!(rolled_back.metadata(), &meta2);

        // Tampering with stored config on disk fails digest verification closed.
        let raw_active = fs::read_to_string(dir.path().join(MANAGED_CONFIG_ACTIVE_FILE)).unwrap();
        let tampered = raw_active.replace("node.example.com", "attacker.example.com");
        write_raw_file(
            dir.path(),
            MANAGED_CONFIG_ACTIVE_FILE,
            tampered.as_bytes(),
            0o600,
        );
        assert!(matches!(
            store.load_active(),
            Err(MihomoError::CorruptSnapshot {
                file: MANAGED_CONFIG_ACTIVE_FILE,
                ..
            })
        ));

        // Committing a fresh valid config when `active` is corrupt recovers `active`
        // while preserving the healthy `previous` snapshot untouched (never promoting corruption).
        let meta3 = store
            .commit_raw_config(&sample_tier1_raw_config("recovered"), Some(1_700_000_003))
            .unwrap();
        let st_recovered = store.status().unwrap();
        assert_eq!(st_recovered.active.as_ref(), Some(&meta3));
        assert_eq!(st_recovered.previous.as_ref(), Some(&meta1));

        // Verify zero leftover temporary files in support_dir.
        for entry in fs::read_dir(dir.path()).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".tmp"), "leftover temp file {name}");
        }
    }

    // -----------------------------------------------------------------------
    // 4. Bounded Restart Backoff Tracker Tests
    // -----------------------------------------------------------------------

    #[test]
    fn restart_backoff_schedule_latching_sliding_window_and_no_fallback_to_7893() {
        let mut backoff = RestartBackoff::new();
        let t0 = 1_000 * NS_PER_SEC;

        let expected_delays = [
            NS_PER_SEC,
            2 * NS_PER_SEC,
            5 * NS_PER_SEC,
            15 * NS_PER_SEC,
            15 * NS_PER_SEC,
        ];

        for (idx, &expected_delay) in expected_delays.iter().enumerate() {
            let now = t0 + (idx as u64) * 10 * NS_PER_SEC;
            let dec = backoff.record_crash(now, format!("exit code {}", idx + 1));
            assert_eq!(
                dec,
                RestartDecision::ScheduleRestart {
                    attempt_in_window: idx + 1,
                    delay_ns: expected_delay,
                    retry_at_ns: now + expected_delay,
                    upstream_port: MANAGED_UPSTREAM_PORT,
                }
            );
            assert_ne!(MANAGED_UPSTREAM_PORT, EXTERNAL_UPSTREAM_PORT);
            assert!(!backoff.is_latched());
            assert!(!backoff.is_restart_due(now + expected_delay - 1));
            assert!(backoff.is_restart_due(now + expected_delay));
        }

        // 6th crash within the 5-minute window latches a hard error requiring user intervention!
        let t_latch = t0 + 50 * NS_PER_SEC;
        let latched = backoff.record_crash(t_latch, "segfault");
        assert!(matches!(
            latched,
            RestartDecision::LatchedHardError {
                restarts_in_window: 5,
                ..
            }
        ));
        assert!(backoff.is_latched());
        assert!(backoff.latch_reason().is_some());
        assert!(!backoff.is_restart_due(t_latch + 10_000 * NS_PER_SEC));

        // Even after advancing 1 full hour (> 5 min), hard error MUST remain latched!
        let t_much_later = t_latch + 3_600 * NS_PER_SEC;
        assert!(matches!(
            backoff.record_crash(t_much_later, "still latched"),
            RestartDecision::LatchedHardError { .. }
        ));
        assert!(backoff.is_latched());

        // Only explicit user reset clears the latch and restarts schedule at 1s.
        backoff.acknowledge_user_reset();
        assert!(!backoff.is_latched());
        assert_eq!(backoff.restarts_in_window(t_much_later), 0);
        assert_eq!(
            backoff.record_crash(t_much_later, "fresh crash"),
            RestartDecision::ScheduleRestart {
                attempt_in_window: 1,
                delay_ns: NS_PER_SEC,
                retry_at_ns: t_much_later + NS_PER_SEC,
                upstream_port: MANAGED_UPSTREAM_PORT,
            }
        );

        // Sliding window expiry: crashes aged >= 300s expire so infrequent crashes never latch.
        let mut sliding = RestartBackoff::new();
        for i in 0..5u64 {
            let dec = sliding.record_crash(100 * NS_PER_SEC + i * 10 * NS_PER_SEC, "transient");
            assert!(matches!(dec, RestartDecision::ScheduleRestart { .. }));
        }
        // At t = 400s, crash at t = 100s is exactly 300s old -> pruned, leaving 4 in window!
        let dec = sliding.record_crash(400 * NS_PER_SEC, "after oldest expired");
        assert_eq!(
            dec,
            RestartDecision::ScheduleRestart {
                attempt_in_window: 5,
                delay_ns: 15 * NS_PER_SEC,
                retry_at_ns: 415 * NS_PER_SEC,
                upstream_port: MANAGED_UPSTREAM_PORT,
            }
        );
        assert!(!sliding.is_latched());
    }

    // -----------------------------------------------------------------------
    // 5. DelayLimiter & UnixHttpClient Tests (Concurrency, Cooldown, Mock Socket)
    // -----------------------------------------------------------------------

    #[test]
    fn delay_limiter_enforces_single_concurrency_3s_cooldown_and_url_allowlist() {
        let clock = Arc::new(VirtualClock::from_secs(1_000));
        let limiter = DelayLimiter::with_clock(clock.clone());
        let url = TEST_URLS[1];

        // Disallowed URLs and reserved names are rejected before touching permits.
        assert_eq!(
            limiter.try_acquire("node-a", "http://127.0.0.1/private").unwrap_err(),
            MihomoError::DisallowedTestUrl
        );
        assert_eq!(
            limiter.try_acquire("node-a", "https://evil.example/generate_204").unwrap_err(),
            MihomoError::DisallowedTestUrl
        );
        assert!(matches!(
            limiter.try_acquire("DIRECT", url).unwrap_err(),
            MihomoError::InvalidNode(_)
        ));
        assert!(matches!(
            limiter.try_acquire("GLOBAL", url).unwrap_err(),
            MihomoError::InvalidNode(_)
        ));

        // Acquire global concurrency slot (1).
        let permit = limiter.try_acquire("node-a", url).unwrap();
        assert!(limiter.is_busy());

        // Second concurrent probe (even for a different node!) is immediately rejected.
        assert_eq!(
            limiter.try_acquire("node-b", url).unwrap_err(),
            MihomoError::ProbeBusy
        );

        // Dropping permit frees the global slot; node-b can probe immediately.
        drop(permit);
        assert!(!limiter.is_busy());
        let permit_b = limiter.try_acquire("node-b", url).unwrap();
        drop(permit_b);

        // node-a is still within its 3s cooldown at +2999ms.
        clock.advance_ms(2_999);
        assert_eq!(limiter.cooldown_remaining_ms("node-a"), 1);
        assert_eq!(
            limiter.try_acquire("node-a", url).unwrap_err(),
            MihomoError::NodeRateLimited { retry_after_ms: 1 }
        );

        // At exact +3000ms (elapsed == 3s), node-a is allowed again.
        clock.advance_ms(1);
        assert_eq!(limiter.cooldown_remaining_ms("node-a"), 0);
        let permit_a2 = limiter.try_acquire("node-a", url).unwrap();
        drop(permit_a2);
    }

    #[tokio::test]
    async fn unix_http_client_and_delay_limiter_against_mock_controller() {
        let dir = private_temp_support_dir();
        let sock_path = dir.path().join("mock-mihomo.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let captured_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_clone = Arc::clone(&captured_paths);

        let server = tokio::spawn(async move {
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let target = first_line.split_whitespace().nth(1).unwrap_or("").to_owned();
                captured_clone.lock().unwrap().push(target.clone());

                if target == "/configs" {
                    let body = br#"{"mode":"Global","allow-lan":false,"tun":{"enable":true,"auto-route":true,"device":"utun4","inet4-address":["198.18.0.1/30"]},"secret":"should-never-appear"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(resp.as_bytes()).await.unwrap();
                    stream.write_all(body).await.unwrap();
                } else if target == "/proxies" {
                    // Use chunked Transfer-Encoding to exercise the streaming chunk decoder!
                    let body = r#"{"proxies":{"Protected":{"type":"Selector","now":"AutoPool","all":["AutoPool","香港 🇭🇰"]},"AutoPool":{"type":"Fallback","now":"香港 🇭🇰","all":["香港 🇭🇰"],"testUrl":"https://www.gstatic.com/generate_204"},"香港 🇭🇰":{"type":"Vless","alive":true}}}"#.as_bytes();
                    let mid = body.len() / 2;
                    let chunk1 = &body[..mid];
                    let chunk2 = &body[mid..];
                    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                    stream.write_all(head.as_bytes()).await.unwrap();
                    stream
                        .write_all(format!("{:x}\r\n", chunk1.len()).as_bytes())
                        .await
                        .unwrap();
                    stream.write_all(chunk1).await.unwrap();
                    stream.write_all(b"\r\n").await.unwrap();
                    stream
                        .write_all(format!("{:x}\r\n", chunk2.len()).as_bytes())
                        .await
                        .unwrap();
                    stream.write_all(chunk2).await.unwrap();
                    stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
                } else if target.starts_with("/proxies/") && target.contains("/delay?") {
                    let body = br#"{"delay":87}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(resp.as_bytes()).await.unwrap();
                    stream.write_all(body).await.unwrap();
                } else if target == "/smuggle" {
                    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\nok";
                    stream.write_all(resp).await.unwrap();
                } else {
                    // Slow stall to test timeout / permit cleanup.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        });

        let client = UnixHttpClient::new(&sock_path);

        // 1. Readonly /configs inspection
        let cfg = client.get_configs().await.unwrap();
        assert_eq!(cfg.mode, "global");
        assert!(cfg.tun_enable);
        assert!(cfg.tun_auto_route);
        assert_eq!(cfg.tun_device.as_deref(), Some("utun4"));
        assert_eq!(cfg.tun_inet4_addresses, vec!["198.18.0.1/30"]);

        // 2. Readonly /proxies inspection (chunked response!)
        let proxies = client.get_proxies().await.unwrap();
        assert!(!proxies["Protected"].is_leaf());
        assert!(!proxies["AutoPool"].is_leaf());
        assert!(proxies["香港 🇭🇰"].is_leaf());

        // 3. Checked leaf delay probe rejects groups and accepts leaf with exact query params.
        let clock = Arc::new(VirtualClock::from_secs(2_000));
        let limiter = DelayLimiter::with_clock(clock.clone());
        assert!(matches!(
            limiter
                .probe_leaf_delay_checked(&client, &proxies, "AutoPool", DEFAULT_DELAY_TEST_URL)
                .await
                .unwrap_err(),
            MihomoError::InvalidNode(_)
        ));
        let probed = limiter
            .probe_leaf_delay_checked(&client, &proxies, "香港 🇭🇰", DEFAULT_DELAY_TEST_URL)
            .await
            .unwrap();
        assert_eq!(probed.delay_ms, 87);
        assert_eq!(probed.node, "香港 🇭🇰");
        assert!(!limiter.is_busy());

        // 4. Rejects conflicting Content-Length + Transfer-Encoding smuggling response.
        assert!(matches!(
            client
                .request("GET", "/smuggle", None, 1024, Duration::from_secs(1))
                .await
                .unwrap_err(),
            MihomoError::ControllerProtocol(_)
        ));

        // 5. Enforces timeout cleanly.
        assert!(matches!(
            client
                .request("GET", "/stall", None, 1024, Duration::from_millis(50))
                .await
                .unwrap_err(),
            MihomoError::Timeout(_)
        ));

        server.await.unwrap();

        let paths = captured_paths.lock().unwrap();
        let delay_req = paths.iter().find(|p| p.contains("/delay?")).unwrap();
        assert_eq!(
            delay_req,
            "/proxies/%E9%A6%99%E6%B8%AF%20%F0%9F%87%AD%F0%9F%87%B0/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=3500&expected=204"
        );

        // Symlink to Unix socket MUST be rejected fail-closed.
        let link_path = dir.path().join("link.sock");
        symlink(&sock_path, &link_path).unwrap();
        let link_client = UnixHttpClient::new(&link_path);
        assert!(matches!(
            link_client.get_configs().await.unwrap_err(),
            MihomoError::InvalidSocketPath(_)
        ));
    }

    #[tokio::test]
    async fn delay_limiter_cancellation_safety_outer_4s_cap_oversize_and_put_select() {
        let dir = private_temp_support_dir();
        let sock_path = dir.path().join("mock-edge.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let parts: Vec<&str> = first.split_whitespace().collect();
                    let (method, target) = (
                        parts.first().copied().unwrap_or(""),
                        parts.get(1).copied().unwrap_or(""),
                    );
                    if target == "/oversize-cl" {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n")
                            .await;
                    } else if target == "/oversize-chunk" {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1000\r\n",
                            )
                            .await;
                    } else if method == "PUT" && target == "/proxies/Protected" {
                        let _ = stream
                            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                            .await;
                    } else {
                        // Stall indefinitely until client cancels or hits outer cap.
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                });
            }
        });

        let client = UnixHttpClient::new(&sock_path);

        // Oversized Content-Length and oversized chunked body rejected before allocation.
        assert!(matches!(
            client
                .request("GET", "/oversize-cl", None, 256, Duration::from_secs(1))
                .await
                .unwrap_err(),
            MihomoError::ControllerProtocol(_)
        ));
        assert!(matches!(
            client
                .request("GET", "/oversize-chunk", None, 256, Duration::from_secs(1))
                .await
                .unwrap_err(),
            MihomoError::ControllerProtocol(_)
        ));

        // PUT /proxies/<group> accepts 204 and forbids reserved targets (`GLOBAL`, `DIRECT`).
        client.put_select("Protected", "node-a").await.unwrap();
        assert!(matches!(
            client.put_select("GLOBAL", "node-a").await.unwrap_err(),
            MihomoError::InvalidNode(_)
        ));
        assert!(matches!(
            client.put_select("Protected", "DIRECT").await.unwrap_err(),
            MihomoError::InvalidNode(_)
        ));

        // Cancellation safety: cancelling an in-flight probe MUST drop DelayProbePermit
        // and immediately release global concurrency (1) so another node can probe.
        let clock = Arc::new(VirtualClock::from_secs(3_000));
        let limiter = DelayLimiter::with_clock(clock.clone());
        let stall_fut = limiter.probe_leaf_delay(&client, "slow-node", DEFAULT_DELAY_TEST_URL);
        let cancel_res = tokio::time::timeout(Duration::from_millis(40), stall_fut).await;
        assert!(cancel_res.is_err(), "probe should have been cancelled mid-flight");
        assert!(
            !limiter.is_busy(),
            "global probe permit MUST be released immediately when probe future is cancelled"
        );
        // slow-node is still on 3s cooldown, while other-node can acquire immediately.
        assert!(matches!(
            limiter.try_acquire("slow-node", DEFAULT_DELAY_TEST_URL),
            Err(MihomoError::NodeRateLimited { .. })
        ));
        let ok_permit = limiter
            .try_acquire("other-node", DEFAULT_DELAY_TEST_URL)
            .unwrap();
        drop(ok_permit);

        // Verify outer cap timeout path releases the permit and enforces exact spec constants.
        assert_eq!(DELAY_PROBE_TIMEOUT_MS, 3_500);
        assert_eq!(DELAY_PROBE_OUTER_CAP_MS, 4_000);
        assert_eq!(DELAY_PROBE_EXPECTED_STATUS, "204");
        let cap_err = limiter
            .probe_leaf_delay_with_cap(
                &client,
                "stall-cap",
                DEFAULT_DELAY_TEST_URL,
                Duration::from_millis(80),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(cap_err, MihomoError::Timeout(_)),
            "expected outer cap Timeout, got {cap_err:?}"
        );
        assert!(!limiter.is_busy());

        server.abort();
    }
}

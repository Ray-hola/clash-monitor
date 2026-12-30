//! Zero-Python release verification, Mach-O digesting, safe ZIP validation,
//! atomic multi-bundle swapping (`renamex_np`), Santa package verification, and
//! release-check scheduling for Claude Monitor 0.7 (`cfc-gateway`).
//!
//! Direct native Rust port of:
//! - `Sources/delivery.py` (pinned release constants, `ssh-keygen -Y verify`,
//!   Santa installer hash + `pkgutil` + `spctl` verification, URL validation)
//! - `Sources/handoff.py` (`native_digest`, forward-compatible 0.7.0
//!   `resident_fingerprint`, strict ZIP validation, `renamex_np(RENAME_SWAP)`
//!   atomic bundle swap with full reverse rollback)
//! - `Sources/desktop_update.py` (strict semver parsing, GitHub & Claude Desktop
//!   release metadata validators)
//! - `Sources/update_checks.py` (non-blocking release-check schedule and retry
//!   backoff using sleep-advancing `CLOCK_MONOTONIC` integer nanoseconds)
//!
//! Safety guarantees:
//! - Uses `crate::clock::monotonic_now_ns()` (`libc::clock_gettime(CLOCK_MONOTONIC)`)
//!   for all subprocess timeouts and check schedules — NEVER `std::time::Instant`.
//! - Zero Python, zero Ruby, zero outbound network calls, zero `Cargo.toml`
//!   additions (pure `std` + already-pinned `libc`, `sha2`, `serde`, `serde_json`).
//! - All file opens for integrity checks use `O_NOFOLLOW` and `fstat` stamping
//!   to eliminate symlink redirection and TOCTOU swaps.

use crate::clock::{monotonic_now_ns, Clock, SystemMonotonicClock};
use crate::gate::Gate;
use crate::internal_proxy::UPDATER_EXACT_HOSTS;
use crate::ipc::SessionSecret;
use crate::types::{
    MonotonicNs, EXTERNAL_UPSTREAM_PORT, MANAGED_UPSTREAM_PORT, NS_PER_MS, NS_PER_SEC,
};
use reqwest::{redirect::Policy, Client, Proxy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, CString};
use std::fmt;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Canonical Constants (`delivery.py`, `handoff.py`, M-1 §7.3–§7.4)
// ---------------------------------------------------------------------------

/// Official GitHub repository for Clash Monitor releases.
pub const REPO: &str = "Ray-hola/clash-monitor";

/// Official GitHub repository for North Pole Security Santa releases.
pub const SANTA_REPO: &str = "northpolesec/santa";

/// Exact pinned Santa installer version (`Sources/delivery.py::SANTA_PIN`).
pub const SANTA_PIN: &str = "2026.11";

/// Exact byte size of `santa-2026.11.pkg` (`Sources/delivery.py::SANTA_SIZE`).
pub const SANTA_SIZE: u64 = 58_524_602;

/// Exact lowercase SHA-256 hex digest of `santa-2026.11.pkg` (`Sources/delivery.py::SANTA_HASH`).
pub const SANTA_HASH: &str =
    "c72408b27bc6d1e03ba04e1636a76b68b59be2fa462d3ff02e216caf3867bf22";

/// Pinned Santa installer package filename.
pub const SANTA_FILE: &str = "santa-2026.11.pkg";

/// Expected Apple Developer ID Installer team identifier for Santa.
pub const SANTA_TEAM_ID: &str = "ZMCG7MLDV9";

/// Maximum accepted release archive size in bytes (`64 MiB`, `delivery.py::MAX_ARCHIVE`).
pub const MAX_ARCHIVE: usize = 64 << 20;

/// Maximum accepted total unpacked release size in bytes (`160 MiB`, `handoff.py`).
pub const MAX_UNPACKED: u64 = 160 << 20;

/// Maximum accepted entry count inside a release ZIP (`1024`, `handoff.py`).
pub const MAX_ENTRIES: usize = 1024;

/// Maximum manifest (`SHA256SUMS.txt`) payload size in bytes (`delivery.py`).
pub const MAX_MANIFEST_BYTES: usize = 1024;

/// Maximum detached SSH signature (`SHA256SUMS.txt.sig`) payload size in bytes (`delivery.py`).
pub const MAX_SIGNATURE_BYTES: usize = 4096;

/// Maximum `release_signers` file size in bytes.
pub const MAX_SIGNERS_BYTES: usize = 16 * 1024;

/// Maximum GitHub release metadata JSON size in bytes (`256 KiB`).
pub const MAX_RELEASE_JSON_BYTES: usize = 262_144;

/// Maximum Claude Desktop release archive size in bytes (`768 MiB`, `desktop_update.py::LIMIT`).
pub const DESKTOP_ARCHIVE_LIMIT: u64 = 768 << 20;

/// Maximum total unpacked Claude Desktop archive size (`2304 MiB`, `desktop_update.py::EXPANDED`).
pub const DESKTOP_ARCHIVE_EXPANDED_LIMIT: u64 = 2304 << 20;

/// Maximum Claude Desktop entry count (`desktop_update.py::unpack`).
pub const DESKTOP_MAX_ENTRIES: usize = 50_000;

/// Maximum `release.json` receipt size in bytes (`desktop_update.py::receipt`).
pub const DESKTOP_RECEIPT_MAX_BYTES: u64 = 1024;

/// Official Claude Desktop CFBundleIdentifier (`Sources/claude_runtime.py::DESKTOP`).
pub const CLAUDE_DESKTOP_BUNDLE_ID: &str = "com.anthropic.claudefordesktop";

/// Official Anthropic Apple Developer Team ID (`Sources/claude_runtime.py::TEAM`).
pub const CLAUDE_DESKTOP_TEAM_ID: &str = "Q6L2SF6YDW";

/// Claude Desktop official redirect endpoint path (`desktop_update.py::FEED`).
pub const DESKTOP_FEED_PATH: &str = "/api/desktop/darwin/universal/zip/latest/redirect";

/// Connect timeout for Listener 1B updater requests (`15s`).
pub const UPDATER_CONNECT_TIMEOUT_SECS: u64 = 15;

/// Per-request timeout for Listener 1B updater metadata calls (`25s`).
pub const UPDATER_REQUEST_TIMEOUT_SECS: u64 = 25;

/// Total download deadline for monitor/Santa packages (`300s`, `delivery.py::get`).
pub const UPDATER_DOWNLOAD_DEADLINE_NS: MonotonicNs = 300 * NS_PER_SEC;

/// Total download deadline for Claude Desktop packages (`900s`, `desktop_update.py::TIMEOUT`).
pub const DESKTOP_DOWNLOAD_DEADLINE_NS: MonotonicNs = 900 * NS_PER_SEC;

/// `ssh-keygen -Y verify` expected principal identity (`-I`).
pub const RELEASE_SIGNER_IDENTITY: &str = "clash-monitor";

/// `ssh-keygen -Y verify` expected signature namespace (`-n`).
pub const RELEASE_SIGNER_NAMESPACE: &str = "clash-monitor-release";

/// Main application bundle filename (preserved across 0.6.2 -> 0.7.0).
pub const MAIN_APP: &str = "Clash Monitor.app";

/// Co-installed checks helper bundle filename.
pub const CHECKS_APP: &str = "Clash Monitor Checks.app";

/// Co-installed protected Claude launcher bundle filename.
pub const GATEWAY_APP: &str = "Claude Gateway.app";

/// Canonical atomic swap order matching `Sources/handoff.py::APPS`.
pub const APPS: [&str; 3] = [GATEWAY_APP, CHECKS_APP, MAIN_APP];

/// Exact 4 top-level notice files permitted in a release ZIP (`handoff.py:89`, M-1 §7.3–§7.4).
pub const ALLOWED_TOP_LEVEL_NOTICES: [&str; 4] = [
    "SOURCE.txt",
    "INSTALL.md",
    "Rust-Notices.html",
    "Third-Party-Notices.txt",
];

/// Bundled release signing key (`Sources/release_signers`).
pub const BUNDLED_RELEASE_SIGNERS: &[u8] = include_bytes!("../../Sources/release_signers");

/// Darwin `renamex_np` atomic exchange flag (`RENAME_SWAP == 2`).
pub const RENAME_SWAP_FLAG: libc::c_uint = 2;

// Mach-O 64-bit arm64 constants (`handoff.py::native_digest`).
const MH_MAGIC_64: u32 = 0xfeed_facf;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const LC_UUID: u32 = 0x1b;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const MACH_HEADER_64_SIZE: usize = 32;
const MAX_MACHO_LOAD_COMMANDS: u32 = 256;

// ZIP format signatures (PKWARE APPNOTE).
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_CDFH_SIG: u32 = 0x0201_4b50;
const ZIP_LFH_SIG: u32 = 0x0403_4b50;
const ZIP_EOCD_MIN_LEN: usize = 22;
const ZIP_CDFH_MIN_LEN: usize = 46;
const ZIP_LFH_MIN_LEN: usize = 30;
const ZIP_HOST_OS_UNIX: u16 = 3;
/// Benign flag bits permitted in ZIP entries: DEFLATE compression level (bits 1..2)
/// and UTF-8 filename encoding (bit 11). Forbids bit 0 (encrypted), bit 3 (data
/// descriptor), bit 6 (strong encryption), and bit 13 (central directory encryption).
const ZIP_ALLOWED_FLAG_BITS: u16 = 0x0002 | 0x0004 | 0x0800;

// Subprocess timeouts in exact integer nanoseconds (`CLOCK_MONOTONIC`).
const SSH_KEYGEN_TIMEOUT_NS: MonotonicNs = 8 * NS_PER_SEC;
const CODESIGN_TIMEOUT_NS: MonotonicNs = 10 * NS_PER_SEC;
const PKGUTIL_TIMEOUT_NS: MonotonicNs = 40 * NS_PER_SEC;
const SPCTL_TIMEOUT_NS: MonotonicNs = 60 * NS_PER_SEC;
const SUBPROCESS_MAX_OUTPUT_BYTES: usize = 512 * 1024;

// Check schedule backoff constants (`update_checks.py`).
const FIRST_FAILURE_DELAY_NS: MonotonicNs = 900 * NS_PER_SEC;
const SECOND_FAILURE_DELAY_NS: MonotonicNs = 3600 * NS_PER_SEC;

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

/// Structured, fail-closed error returned by release verification and handoff helpers.
#[derive(Debug)]
pub enum UpdateError {
    /// Manifest format failed strict single-line validation.
    ManifestFormat(&'static str),
    /// `ssh-keygen -Y verify` rejected the detached signature.
    ManifestSignature(String),
    /// Version string failed strict numeric validation.
    InvalidVersion(String),
    /// Mach-O binary failed architecture, load-command, or signature-range checks.
    MachoFormat(&'static str),
    /// `codesign --verify --strict` rejected a native executable or library.
    CodesignFailed(String),
    /// Resident component fingerprint could not be established safely.
    FingerprintFailed(String),
    /// Release ZIP violated size, entry-count, path, permission, or structure rules.
    ZipRejected(String),
    /// Santa package failed non-symlink, exact size, or SHA-256 verification.
    SantaIntegrity(&'static str),
    /// `pkgutil --check-signature` did not confirm North Pole Security (`ZMCG7MLDV9`).
    SantaSignature(&'static str),
    /// `spctl --assess --type install` rejected the Santa package.
    SantaAssessment(&'static str),
    /// Pre-swap safety preconditions were not satisfied (nothing was swapped).
    SwapPrecondition(String),
    /// A partial swap failed and was cleanly rolled back in reverse order.
    SwapRolledBack {
        failed_app: String,
        reason: String,
    },
    /// A partial swap failed AND rollback failed; caller must preserve backups.
    RollbackFailed {
        failed_app: String,
        original_error: String,
        rollback_error: String,
    },
    /// Untrusted URL, redirect, or release metadata payload.
    InvalidReleaseMetadata(&'static str),
    /// Unsupported check interval configuration.
    InvalidSchedule(&'static str),
    /// System tool subprocess exceeded its `CLOCK_MONOTONIC` deadline.
    SubprocessTimeout(&'static str),
    /// Gateway was not permitted or revoked during update check/download.
    GateBlocked,
    /// User or service cancelled the in-flight update operation.
    Cancelled,
    /// HTTP transport, proxy, status, or response integrity failure via Listener 1B.
    Http(String),
    /// Live monitor handoff rejected because resident-protected components changed.
    ManualUpgradeRequired(String),
    /// Claude Desktop update lifecycle, slot, or verification failure.
    DesktopUpdate(String),
    /// Underlying filesystem or OS error.
    Io {
        context: &'static str,
        source: io::Error,
    },
}

impl UpdateError {
    /// Fixed, non-sensitive Chinese summary suitable for UI presentation.
    pub fn user_message(&self) -> &'static str {
        match self {
            Self::ManifestFormat(_) => "校验清单与目标版本不符",
            Self::ManifestSignature(_) => "未通过 Clash Monitor 发布签名验证",
            Self::InvalidVersion(_) => "无法确认发布版本号",
            Self::MachoFormat(_) => "原生组件格式或签名记录异常",
            Self::CodesignFailed(_) => "原生组件代码签名验证失败",
            Self::FingerprintFailed(_) => "无法建立常驻保护组件基线",
            Self::ZipRejected(_) => "更新包路径、权限或组件校验失败",
            Self::SantaIntegrity(msg) => msg,
            Self::SantaSignature(msg) => msg,
            Self::SantaAssessment(msg) => msg,
            Self::SwapPrecondition(_) => "安装目录或备份状态不满足安全切换条件",
            Self::SwapRolledBack { .. } => "应用原子切换未完成，已自动回滚到原版本",
            Self::RollbackFailed { .. } => "回滚文件复核异常，请保留控制台和备份，勿重启网关",
            Self::InvalidReleaseMetadata(msg) => msg,
            Self::InvalidSchedule(msg) => msg,
            Self::SubprocessTimeout(_) => "下载或核验超时，请稍后重试",
            Self::GateBlocked => "网关未放行，已中止更新请求",
            Self::Cancelled => "已取消更新操作",
            Self::Http(_) => "受保护更新通道请求失败或中断",
            Self::ManualUpgradeRequired(_) => "新版涉及常驻保护组件，请在方便中断时手动升级。现有连接未变",
            Self::DesktopUpdate(_) => "桌面端安全更新校验失败",
            Self::Io { .. } => "更新文件操作失败",
        }
    }
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ManifestFormat(msg) => write!(f, "manifest format error: {msg}"),
            Self::ManifestSignature(msg) => write!(f, "manifest signature verification failed: {msg}"),
            Self::InvalidVersion(ver) => write!(f, "invalid version string: {ver}"),
            Self::MachoFormat(msg) => write!(f, "invalid arm64 Mach-O binary: {msg}"),
            Self::CodesignFailed(msg) => write!(f, "codesign verification failed: {msg}"),
            Self::FingerprintFailed(msg) => write!(f, "resident fingerprint error: {msg}"),
            Self::ZipRejected(msg) => write!(f, "release archive rejected: {msg}"),
            Self::SantaIntegrity(msg) => write!(f, "santa package integrity error: {msg}"),
            Self::SantaSignature(msg) => write!(f, "santa package signature error: {msg}"),
            Self::SantaAssessment(msg) => write!(f, "santa package assessment error: {msg}"),
            Self::SwapPrecondition(msg) => write!(f, "atomic swap precondition failed: {msg}"),
            Self::SwapRolledBack { failed_app, reason } => {
                write!(f, "atomic swap failed on {failed_app} (cleanly rolled back): {reason}")
            }
            Self::RollbackFailed {
                failed_app,
                original_error,
                rollback_error,
            } => write!(
                f,
                "atomic swap failed on {failed_app} ({original_error}) AND rollback failed ({rollback_error})"
            ),
            Self::InvalidReleaseMetadata(msg) => write!(f, "invalid release metadata: {msg}"),
            Self::InvalidSchedule(msg) => write!(f, "invalid update check schedule: {msg}"),
            Self::SubprocessTimeout(tool) => write!(f, "subprocess timed out: {tool}"),
            Self::GateBlocked => f.write_str("gateway is not permitted"),
            Self::Cancelled => f.write_str("update operation cancelled"),
            Self::Http(msg) => write!(f, "updater HTTP error: {msg}"),
            Self::ManualUpgradeRequired(msg) => write!(f, "manual upgrade required: {msg}"),
            Self::DesktopUpdate(msg) => write!(f, "desktop update error: {msg}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for UpdateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Internal Utilities: Random Hex, Private Temp Dir, Bounded Subprocess, Stamps
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl FileStamp {
    fn from_meta(meta: &Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

fn random_hex_16() -> Result<String, UpdateError> {
    let mut bytes = [0u8; 16];
    let mut f = File::open("/dev/urandom").map_err(|source| UpdateError::Io {
        context: "open /dev/urandom",
        source,
    })?;
    f.read_exact(&mut bytes).map_err(|source| UpdateError::Io {
        context: "read /dev/urandom",
        source,
    })?;
    Ok(encode_hex_lower(&bytes))
}

/// Encode bytes as lowercase hexadecimal.
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// RAII `0o700` temporary directory created without needing the `tempfile` crate
/// in production builds (`tempfile` is a dev-dependency only).
struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    fn new_in(parent: &Path, prefix: &str) -> Result<Self, UpdateError> {
        for _ in 0..16 {
            let suffix = random_hex_16()?;
            let candidate = parent.join(format!("{prefix}{suffix}"));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(UpdateError::Io {
                        context: "create private temp directory",
                        source,
                    })
                }
            }
        }
        Err(UpdateError::Io {
            context: "create private temp directory",
            source: io::Error::new(io::ErrorKind::AlreadyExists, "exhausted random dir names"),
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_private_file(path: &Path, content: &[u8]) -> Result<(), UpdateError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|source| UpdateError::Io {
            context: "create private temp file",
            source,
        })?;
    file.write_all(content).map_err(|source| UpdateError::Io {
        context: "write private temp file",
        source,
    })?;
    file.flush().map_err(|source| UpdateError::Io {
        context: "flush private temp file",
        source,
    })?;
    Ok(())
}

/// Return a verified safe parent directory for private `0o700` temp dirs:
/// validates `std::env::temp_dir()` is either owned by the current user with
/// no group/other write bits (`(mode & 0o022) == 0`) or owned by root with the
/// sticky bit (`0o1000`); otherwise falls back strictly to `/private/tmp`.
fn trusted_temp_dir() -> Result<PathBuf, UpdateError> {
    let my_uid = unsafe { libc::getuid() };
    let is_safe_parent = |p: &Path| -> bool {
        let Ok(canon) = fs::canonicalize(p) else {
            return false;
        };
        let Ok(meta) = fs::symlink_metadata(&canon) else {
            return false;
        };
        if !meta.file_type().is_dir() {
            return false;
        }
        let mode = meta.mode();
        (meta.uid() == my_uid && (mode & 0o022) == 0)
            || (meta.uid() == 0 && (mode & 0o1000) != 0)
    };

    let env_tmp = std::env::temp_dir();
    if is_safe_parent(&env_tmp) {
        if let Ok(canon) = fs::canonicalize(&env_tmp) {
            return Ok(canon);
        }
    }
    let fallback = Path::new("/private/tmp");
    if is_safe_parent(fallback) {
        return Ok(fallback.to_path_buf());
    }
    Err(UpdateError::Io {
        context: "validate trusted temp directory",
        source: io::Error::new(
            io::ErrorKind::PermissionDenied,
            "neither TMPDIR nor /private/tmp satisfies safe ownership/sticky-bit checks",
        ),
    })
}

fn clear_nonblock_flag(fd: libc::c_int) -> Result<(), UpdateError> {
    // SAFETY: `fcntl(F_GETFL)` / `fcntl(F_SETFL)` on a valid owned file descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(UpdateError::Io {
            context: "fcntl(F_GETFL)",
            source: io::Error::last_os_error(),
        });
    }
    if (flags & libc::O_NONBLOCK) != 0 {
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(UpdateError::Io {
                context: "fcntl(F_SETFL clear O_NONBLOCK)",
                source: io::Error::last_os_error(),
            });
        }
    }
    Ok(())
}

fn open_regular_nofollow(path: &Path) -> Result<(File, Metadata), UpdateError> {
    // Pass `O_NONBLOCK` so passing a FIFO or blocking device node can NEVER hang
    // inside `open(2)` before `fstat` rejects non-regular files!
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|source| UpdateError::Io {
            context: "open file with O_NOFOLLOW",
            source,
        })?;
    let meta = file.metadata().map_err(|source| UpdateError::Io {
        context: "fstat file",
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(UpdateError::Io {
            context: "expected regular file",
            source: io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"),
        });
    }
    clear_nonblock_flag(file.as_raw_fd())?;
    Ok((file, meta))
}

fn open_dir_nofollow(path: &Path) -> Result<(File, Metadata), UpdateError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|source| UpdateError::Io {
            context: "open directory with O_DIRECTORY|O_NOFOLLOW",
            source,
        })?;
    let meta = file.metadata().map_err(|source| UpdateError::Io {
        context: "fstat directory",
        source,
    })?;
    if !meta.file_type().is_dir() {
        return Err(UpdateError::SwapPrecondition(
            "expected a real non-symlink directory".to_string(),
        ));
    }
    Ok((file, meta))
}

fn read_bounded(mut reader: impl Read, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining > 0 {
            let take = n.min(remaining);
            out.extend_from_slice(&buf[..take]);
        }
        // Keep draining if child writes more than cap so child does not block on SIGPIPE/pipe full.
    }
    Ok(out)
}

pub(crate) struct BoundedCmdOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Execute an OS binary with cleared environment, dedicated process group,
/// bounded output, and a strict `CLOCK_MONOTONIC` deadline (NEVER `std::time::Instant`).
pub(crate) fn run_cmd_monotonic(
    program: &'static str,
    args: &[&std::ffi::OsStr],
    env_path: &str,
    stdin_bytes: Option<&[u8]>,
    timeout_ns: MonotonicNs,
) -> Result<BoundedCmdOutput, UpdateError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", env_path)
        .env("LC_ALL", "C")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    // Place the child in its own process group (`pgid == child.id()`) via
    // `posix_spawn` (`POSIX_SPAWN_SETPGROUP`) rather than `pre_exec`+`fork()`,
    // avoiding multi-threaded macOS CoreFoundation/Security `fork()` deadlocks
    // while still letting `killpg` reap grandchildren on timeout.
    cmd.process_group(0);

    let mut child = cmd.spawn().map_err(|source| UpdateError::Io {
        context: program,
        source,
    })?;
    let child_pgid = i32::try_from(child.id()).ok().filter(|&p| p > 1);

    let stdin_handle = if let Some(input) = stdin_bytes {
        let owned = input.to_vec();
        let mut child_stdin = child.stdin.take();
        Some(thread::spawn(move || {
            if let Some(ref mut w) = child_stdin {
                let _ = w.write_all(&owned);
                let _ = w.flush();
            }
            drop(child_stdin);
        }))
    } else {
        None
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = thread::spawn(move || {
        stdout_pipe
            .map(|r| read_bounded(r, SUBPROCESS_MAX_OUTPUT_BYTES).unwrap_or_default())
            .unwrap_or_default()
    });
    let stderr_handle = thread::spawn(move || {
        stderr_pipe
            .map(|r| read_bounded(r, SUBPROCESS_MAX_OUTPUT_BYTES).unwrap_or_default())
            .unwrap_or_default()
    });

    let kill_child_group = |child: &mut std::process::Child| {
        if let Some(pgid) = child_pgid {
            // SAFETY: `pgid > 1` is the dedicated process group created by `setpgid(0, 0)`.
            unsafe {
                libc::killpg(pgid, libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    };

    let deadline = monotonic_now_ns().saturating_add(timeout_ns);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if monotonic_now_ns() >= deadline {
                    kill_child_group(&mut child);
                    // Detach reader/writer threads on timeout rather than blocking
                    // past the CLOCK_MONOTONIC deadline if an escaped grandchild kept a pipe open.
                    drop(stdin_handle);
                    drop(stdout_handle);
                    drop(stderr_handle);
                    return Err(UpdateError::SubprocessTimeout(program));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(source) => {
                kill_child_group(&mut child);
                drop(stdin_handle);
                drop(stdout_handle);
                drop(stderr_handle);
                return Err(UpdateError::Io {
                    context: program,
                    source,
                });
            }
        }
    };

    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();

    Ok(BoundedCmdOutput {
        success: status.success(),
        code: status.code(),
        stdout,
        stderr,
    })
}

/// Ensure a path passed to a CLI tool that does not treat `--` uniformly cannot
/// be misinterpreted as a flag (e.g., `-foo`) or smuggle newlines/control chars.
fn safe_tool_path(path: &Path) -> Result<PathBuf, UpdateError> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(UpdateError::Io {
            context: "invalid path argument",
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty path or control/newline/NUL bytes forbidden",
            ),
        });
    }
    if bytes[0] == b'-' {
        Ok(Path::new(".").join(path))
    } else {
        Ok(path.to_path_buf())
    }
}

// ---------------------------------------------------------------------------
// Version & Release Metadata Parsing (`desktop_update.py`, `delivery.py`)
// ---------------------------------------------------------------------------

/// Parse a strict `MAJOR.MINOR.PATCH` release version matching
/// `desktop_update.py::VERSION` (`(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}`).
pub fn parse_semver(version: &str) -> Result<(u32, u32, u32), UpdateError> {
    let mut parts = version.split('.');
    let p0 = parts
        .next()
        .ok_or_else(|| UpdateError::InvalidVersion(version.to_string()))?;
    let p1 = parts
        .next()
        .ok_or_else(|| UpdateError::InvalidVersion(version.to_string()))?;
    let p2 = parts
        .next()
        .ok_or_else(|| UpdateError::InvalidVersion(version.to_string()))?;
    if parts.next().is_some() {
        return Err(UpdateError::InvalidVersion(version.to_string()));
    }
    let parse_seg = |seg: &str| -> Result<u32, UpdateError> {
        if seg.is_empty() || seg.len() > 9 || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return Err(UpdateError::InvalidVersion(version.to_string()));
        }
        if seg.len() > 1 && seg.starts_with('0') {
            return Err(UpdateError::InvalidVersion(version.to_string()));
        }
        seg.parse::<u32>()
            .map_err(|_| UpdateError::InvalidVersion(version.to_string()))
    };
    Ok((parse_seg(p0)?, parse_seg(p1)?, parse_seg(p2)?))
}

/// Parse a Santa release version matching `20\d{2}\.\d{1,2}(?:\.\d+)?` (`delivery.py`).
pub fn parse_santa_version(version: &str) -> Result<Vec<u32>, UpdateError> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 2 && parts.len() != 3 {
        return Err(UpdateError::InvalidVersion(version.to_string()));
    }
    let year = parts[0];
    if year.len() != 4 || !year.starts_with("20") || !year.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpdateError::InvalidVersion(version.to_string()));
    }
    let minor = parts[1];
    if minor.is_empty() || minor.len() > 2 || !minor.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpdateError::InvalidVersion(version.to_string()));
    }
    let mut nums = vec![
        year.parse::<u32>()
            .map_err(|_| UpdateError::InvalidVersion(version.to_string()))?,
        minor
            .parse::<u32>()
            .map_err(|_| UpdateError::InvalidVersion(version.to_string()))?,
    ];
    if let Some(patch) = parts.get(2) {
        if patch.is_empty() || patch.len() > 9 || !patch.bytes().all(|b| b.is_ascii_digit()) {
            return Err(UpdateError::InvalidVersion(version.to_string()));
        }
        nums.push(
            patch
                .parse::<u32>()
                .map_err(|_| UpdateError::InvalidVersion(version.to_string()))?,
        );
    }
    Ok(nums)
}

/// Validate a GitHub `/repos/Ray-hola/clash-monitor/releases/latest` payload
/// matching `desktop_update.py::monitor_release`.
pub fn validate_monitor_release_json(body: &[u8]) -> Result<String, UpdateError> {
    if body.len() > MAX_RELEASE_JSON_BYTES {
        return Err(UpdateError::InvalidReleaseMetadata(
            "GitHub 发布信息超出大小限制",
        ));
    }
    let record: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| UpdateError::InvalidReleaseMetadata("GitHub 发布信息无法核实"))?;
    let obj = record
        .as_object()
        .ok_or(UpdateError::InvalidReleaseMetadata("GitHub 发布信息无法核实"))?;
    let tag = obj
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or(UpdateError::InvalidReleaseMetadata("GitHub 发布信息无法核实"))?;
    let draft = obj
        .get("draft")
        .and_then(|v| v.as_bool())
        .ok_or(UpdateError::InvalidReleaseMetadata("GitHub 发布信息无法核实"))?;
    let prerelease = obj
        .get("prerelease")
        .and_then(|v| v.as_bool())
        .ok_or(UpdateError::InvalidReleaseMetadata("GitHub 发布信息无法核实"))?;
    let html_url = obj
        .get("html_url")
        .and_then(|v| v.as_str())
        .ok_or(UpdateError::InvalidReleaseMetadata("GitHub 发布信息无法核实"))?;

    let stripped = tag.strip_prefix('v').unwrap_or(tag);
    parse_semver(stripped)
        .map_err(|_| UpdateError::InvalidReleaseMetadata("GitHub 发布信息无法核实"))?;
    let expected_url = format!("https://github.com/{REPO}/releases/tag/{tag}");
    if draft || prerelease || html_url != expected_url {
        return Err(UpdateError::InvalidReleaseMetadata(
            "GitHub 发布信息无法核实",
        ));
    }
    Ok(stripped.to_string())
}

/// Validate a GitHub `/repos/northpolesec/santa/releases/latest` payload
/// matching `delivery.py::santa_latest`.
pub fn validate_santa_release_json(body: &[u8]) -> Result<String, UpdateError> {
    if body.len() > MAX_RELEASE_JSON_BYTES {
        return Err(UpdateError::InvalidReleaseMetadata(
            "未确认 Santa 官方正式版本",
        ));
    }
    let record: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| UpdateError::InvalidReleaseMetadata("未确认 Santa 官方正式版本"))?;
    let obj = record
        .as_object()
        .ok_or(UpdateError::InvalidReleaseMetadata("未确认 Santa 官方正式版本"))?;
    let tag = obj
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or(UpdateError::InvalidReleaseMetadata("未确认 Santa 官方正式版本"))?;
    let draft = obj
        .get("draft")
        .and_then(|v| v.as_bool())
        .ok_or(UpdateError::InvalidReleaseMetadata("未确认 Santa 官方正式版本"))?;
    let prerelease = obj
        .get("prerelease")
        .and_then(|v| v.as_bool())
        .ok_or(UpdateError::InvalidReleaseMetadata("未确认 Santa 官方正式版本"))?;
    let html_url = obj
        .get("html_url")
        .and_then(|v| v.as_str())
        .ok_or(UpdateError::InvalidReleaseMetadata("未确认 Santa 官方正式版本"))?;

    parse_santa_version(tag)
        .map_err(|_| UpdateError::InvalidReleaseMetadata("未确认 Santa 官方正式版本"))?;
    let expected_url = format!("https://github.com/{SANTA_REPO}/releases/tag/{tag}");
    if draft || prerelease || html_url != expected_url {
        return Err(UpdateError::InvalidReleaseMetadata(
            "未确认 Santa 官方正式版本",
        ));
    }
    Ok(tag.to_string())
}

/// Validate a GitHub release asset redirect URL (`delivery.py::get`).
pub fn validate_github_asset_redirect(location: &str) -> Result<String, UpdateError> {
    const PREFIX: &str = "https://release-assets.githubusercontent.com";
    let rest = location
        .strip_prefix(PREFIX)
        .ok_or(UpdateError::InvalidReleaseMetadata("发布包重定向地址异常"))?;
    if !rest.starts_with("/github-production-release-asset/")
        || rest.contains('#')
        || rest.len() > 8192
        || !rest.is_ascii()
        || rest.bytes().any(|b| b < 33)
    {
        return Err(UpdateError::InvalidReleaseMetadata("发布包重定向地址异常"));
    }
    Ok(rest.to_string())
}

/// Validate a Claude Desktop download redirect URL (`desktop_update.py::RELEASE`).
///
/// Expected exact format:
/// `https://downloads.claude.ai/releases/darwin/universal/<semver>/Claude-<40-lower-hex>.zip`
pub fn validate_claude_desktop_redirect(location: &str) -> Result<(String, String), UpdateError> {
    const PREFIX: &str = "https://downloads.claude.ai";
    let path = location
        .strip_prefix(PREFIX)
        .ok_or(UpdateError::InvalidReleaseMetadata(
            "官方返回的下载地址未通过校验",
        ))?;
    let rest = path
        .strip_prefix("/releases/darwin/universal/")
        .ok_or(UpdateError::InvalidReleaseMetadata(
            "官方返回的下载地址未通过校验",
        ))?;
    let (ver, file) = rest
        .split_once('/')
        .ok_or(UpdateError::InvalidReleaseMetadata(
            "官方返回的下载地址未通过校验",
        ))?;
    if file.contains('/') {
        return Err(UpdateError::InvalidReleaseMetadata(
            "官方返回的下载地址未通过校验",
        ));
    }
    parse_semver(ver).map_err(|_| {
        UpdateError::InvalidReleaseMetadata("官方返回的下载地址未通过校验")
    })?;
    let hex_part = file
        .strip_prefix("Claude-")
        .and_then(|s| s.strip_suffix(".zip"))
        .ok_or(UpdateError::InvalidReleaseMetadata(
            "官方返回的下载地址未通过校验",
        ))?;
    if hex_part.len() != 40
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(UpdateError::InvalidReleaseMetadata(
            "官方返回的下载地址未通过校验",
        ));
    }
    Ok((ver.to_string(), path.to_string()))
}

// ---------------------------------------------------------------------------
// 1. Manifest Format & SSH Signature Verification (`delivery.py::verify_manifest`)
// ---------------------------------------------------------------------------

/// Validate the exact single-line `SHA256SUMS.txt` format matching
/// `re.fullmatch(b'[0-9a-f]{64}  ' + re.escape(expected_name.encode()) + b'\n', data)`.
///
/// Returns the lowercase 64-character SHA-256 hex digest on success.
pub fn parse_manifest_line(data: &[u8], expected_name: &str) -> Result<String, UpdateError> {
    if expected_name.is_empty()
        || expected_name.bytes().any(|b| {
            b == 0 || b == b'\n' || b == b'\r' || b == b'/' || b == b'\\'
        })
    {
        return Err(UpdateError::ManifestFormat("invalid expected artifact name"));
    }
    if data.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::ManifestFormat("manifest exceeds 1024-byte limit"));
    }
    let expected_len = 64usize
        .checked_add(2)
        .and_then(|n| n.checked_add(expected_name.len()))
        .and_then(|n| n.checked_add(1))
        .ok_or(UpdateError::ManifestFormat("manifest length overflow"))?;
    if data.len() != expected_len {
        return Err(UpdateError::ManifestFormat(
            "manifest must be a single exact '<64hex>  <name>\\n' line",
        ));
    }
    if !data[..64]
        .iter()
        .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(UpdateError::ManifestFormat(
            "manifest digest must be 64 lowercase hex characters",
        ));
    }
    if &data[64..66] != b"  " {
        return Err(UpdateError::ManifestFormat(
            "manifest separator must be exactly two ASCII spaces",
        ));
    }
    if &data[66..66 + expected_name.len()] != expected_name.as_bytes() {
        return Err(UpdateError::ManifestFormat(
            "manifest artifact filename does not match expected target",
        ));
    }
    if data[expected_len - 1] != b'\n' {
        return Err(UpdateError::ManifestFormat(
            "manifest must terminate with a single LF",
        ));
    }
    Ok(String::from_utf8_lossy(&data[..64]).into_owned())
}

/// Verify a single-line `SHA256SUMS.txt` manifest against its detached OpenSSH
/// signature using `/usr/bin/ssh-keygen -Y verify -I clash-monitor -n clash-monitor-release`.
///
/// Mirrors `Sources/delivery.py::verify_manifest` with zero Python dependencies.
/// Returns the verified 64-character lowercase SHA-256 hex digest on success.
pub fn verify_manifest_sig(
    data: &[u8],
    sig: &[u8],
    expected_name: &str,
    signers_bytes: &[u8],
) -> Result<String, UpdateError> {
    let digest = parse_manifest_line(data, expected_name)?;
    if sig.is_empty() || sig.len() > MAX_SIGNATURE_BYTES {
        return Err(UpdateError::ManifestSignature(
            "detached signature missing or exceeds size limit".to_string(),
        ));
    }
    if signers_bytes.is_empty() || signers_bytes.len() > MAX_SIGNERS_BYTES {
        return Err(UpdateError::ManifestSignature(
            "allowed signers payload missing or exceeds size limit".to_string(),
        ));
    }

    let tmp_parent = trusted_temp_dir()?;
    let tmp = PrivateTempDir::new_in(&tmp_parent, "cm-sig-")?;
    let allowed_path = tmp.path().join("allowed");
    let sig_path = tmp.path().join("sig");
    write_private_file(&allowed_path, signers_bytes)?;
    write_private_file(&sig_path, sig)?;

    let out = run_cmd_monotonic(
        "/usr/bin/ssh-keygen",
        &[
            "-Y".as_ref(),
            "verify".as_ref(),
            "-f".as_ref(),
            allowed_path.as_os_str(),
            "-I".as_ref(),
            RELEASE_SIGNER_IDENTITY.as_ref(),
            "-n".as_ref(),
            RELEASE_SIGNER_NAMESPACE.as_ref(),
            "-s".as_ref(),
            sig_path.as_os_str(),
        ],
        "/usr/bin:/bin",
        Some(data),
        SSH_KEYGEN_TIMEOUT_NS,
    )?;

    if !out.success {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let snippet: String = stderr.trim().chars().take(160).collect();
        return Err(UpdateError::ManifestSignature(if snippet.is_empty() {
            format!("ssh-keygen exited with {:?}", out.code)
        } else {
            snippet
        }));
    }

    Ok(digest)
}

// ---------------------------------------------------------------------------
// 2. Native Mach-O Digest (`handoff.py::native_digest`)
// ---------------------------------------------------------------------------

#[inline]
fn read_u32_le(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

#[inline]
fn read_u16_le(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

/// Pure byte-level port of `Sources/handoff.py::native_digest`.
///
/// Parses an arm64 64-bit Mach-O binary (`MH_MAGIC_64`, `CPU_TYPE_ARM64`),
/// zeroes the 16-byte `LC_UUID` (`0x1b`) payload in memory, truncates at the
/// `LC_CODE_SIGNATURE` (`0x1d`) offset (verifying it reaches exact EOF), and
/// returns the SHA-256 digest of the normalized Mach-O image.
pub fn native_macho_digest_bytes(data: &[u8]) -> Result<[u8; 32], UpdateError> {
    if data.len() < MACH_HEADER_64_SIZE || (data.len() as u64) > MAX_UNPACKED {
        return Err(UpdateError::MachoFormat("原生组件格式不兼容"));
    }
    let magic = read_u32_le(data, 0);
    let cpu = read_u32_le(data, 4);
    let count = read_u32_le(data, 16);
    let sizeofcmds = read_u32_le(data, 20);

    let cmds_end = MACH_HEADER_64_SIZE
        .checked_add(sizeofcmds as usize)
        .ok_or(UpdateError::MachoFormat("原生组件格式不兼容"))?;

    if magic != MH_MAGIC_64
        || cpu != CPU_TYPE_ARM64
        || count > MAX_MACHO_LOAD_COMMANDS
        || cmds_end > data.len()
    {
        return Err(UpdateError::MachoFormat("原生组件格式不兼容"));
    }

    let mut offset = MACH_HEADER_64_SIZE;
    let mut end = data.len();
    let mut uuid_range: Option<(usize, usize)> = None;
    let mut found_sig = false;

    for _ in 0..count {
        if offset
            .checked_add(8)
            .map_or(true, |hdr_end| hdr_end > cmds_end)
        {
            return Err(UpdateError::MachoFormat("原生组件头部异常"));
        }
        let cmd = read_u32_le(data, offset);
        let length = read_u32_le(data, offset + 4) as usize;
        let next_offset = offset
            .checked_add(length)
            .ok_or(UpdateError::MachoFormat("原生组件头部异常"))?;
        if length < 8 || (length % 8) != 0 || next_offset > cmds_end {
            return Err(UpdateError::MachoFormat("原生组件头部异常"));
        }

        if cmd == LC_UUID {
            if uuid_range.is_some() || length != 24 {
                return Err(UpdateError::MachoFormat("原生组件标识异常"));
            }
            uuid_range = Some((offset + 8, offset + 24));
        } else if cmd == LC_CODE_SIGNATURE {
            // Track explicit `found_sig` and reject zero-length `LC_CODE_SIGNATURE`
            // so a zero-length sentinel cannot allow a duplicate signature command.
            if found_sig || length != 16 {
                return Err(UpdateError::MachoFormat("原生组件签名范围异常"));
            }
            let start = read_u32_le(data, offset + 8) as usize;
            let length_sig = read_u32_le(data, offset + 12) as usize;
            if length_sig == 0
                || start < cmds_end
                || start.checked_add(length_sig) != Some(data.len())
            {
                return Err(UpdateError::MachoFormat("原生组件签名范围异常"));
            }
            found_sig = true;
            end = start;
        }
        offset = next_offset;
    }

    if offset != cmds_end || !found_sig || end == data.len() {
        return Err(UpdateError::MachoFormat("原生组件签名记录不完整"));
    }

    // Stream SHA-256 directly over `data[..end]` with a 16-byte stack zero slice
    // in place of `LC_UUID` — zero 160 MiB heap duplication.
    let mut hasher = Sha256::new();
    match uuid_range {
        Some((u_start, u_end)) if u_end <= end => {
            hasher.update(&data[..u_start]);
            hasher.update([0u8; 16]);
            hasher.update(&data[u_end..end]);
        }
        _ => {
            hasher.update(&data[..end]);
        }
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Verify an on-disk arm64 Mach-O binary with `/usr/bin/codesign --verify --strict`,
/// eliminating ancestor-directory A->B->A TOCTOU by reading the bounded binary
/// from an `O_NOFOLLOW | O_NONBLOCK` FD, verifying post-read `fstat` stamp,
/// staging those exact bytes into a private `0o700` temp directory for `codesign`,
/// and computing the normalized Mach-O SHA-256 digest over the exact verified bytes.
pub fn native_macho_digest(path: &Path) -> Result<[u8; 32], UpdateError> {
    let pre_meta = fs::symlink_metadata(path).map_err(|source| UpdateError::Io {
        context: "lstat native binary",
        source,
    })?;
    if !pre_meta.file_type().is_file() {
        return Err(UpdateError::MachoFormat("原生组件路径非普通文件"));
    }
    if pre_meta.len() > MAX_UNPACKED {
        return Err(UpdateError::MachoFormat("原生组件超出大小限制"));
    }
    let pre_stamp = FileStamp::from_meta(&pre_meta);

    let (file, open_meta) = open_regular_nofollow(path)?;
    if FileStamp::from_meta(&open_meta) != pre_stamp {
        return Err(UpdateError::CodesignFailed(
            "binary changed before opening for verification".to_string(),
        ));
    }

    // Strictly bounded read (`MAX_UNPACKED + 1`) prevents OOM on a concurrently growing file.
    let mut data = Vec::with_capacity((open_meta.len() as usize).min(16 * 1024 * 1024));
    (&file)
        .take(MAX_UNPACKED.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|source| UpdateError::Io {
            context: "read native binary",
            source,
        })?;
    if (data.len() as u64) > MAX_UNPACKED || (data.len() as u64) != pre_stamp.size {
        return Err(UpdateError::CodesignFailed(
            "binary size changed while reading".to_string(),
        ));
    }
    let post_meta = file.metadata().map_err(|source| UpdateError::Io {
        context: "post-read fstat native binary",
        source,
    })?;
    if FileStamp::from_meta(&post_meta) != pre_stamp {
        return Err(UpdateError::CodesignFailed(
            "binary modified in place while reading".to_string(),
        ));
    }
    drop(file);

    // Stage the exact read bytes inside a private `0o700` directory before invoking
    // `/usr/bin/codesign --verify --strict` so ancestor-directory swaps on `path`
    // cannot present a different signed binary to `codesign`.
    let tmp_parent = trusted_temp_dir()?;
    let tmp = PrivateTempDir::new_in(&tmp_parent, "cm-cs-")?;
    let staged_path = tmp.path().join("target.macho");
    write_private_file(&staged_path, &data)?;

    let tool_path = safe_tool_path(&staged_path)?;
    let out = run_cmd_monotonic(
        "/usr/bin/codesign",
        &[
            "--verify".as_ref(),
            "--strict".as_ref(),
            tool_path.as_os_str(),
        ],
        "/usr/bin:/bin",
        None,
        CODESIGN_TIMEOUT_NS,
    )?;
    drop(tmp);
    if !out.success {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let snippet: String = stderr.trim().chars().take(160).collect();
        return Err(UpdateError::CodesignFailed(if snippet.is_empty() {
            format!("codesign exited with {:?}", out.code)
        } else {
            snippet
        }));
    }

    native_macho_digest_bytes(&data)
}

// ---------------------------------------------------------------------------
// 3. 0.7.0 Forward-Compatible Resident Fingerprint (M-1 §7.4)
// ---------------------------------------------------------------------------

fn sha256_regular_nofollow(path: &Path, max_bytes: u64) -> Result<[u8; 32], UpdateError> {
    let (mut file, meta) = open_regular_nofollow(path)?;
    if meta.len() > max_bytes {
        return Err(UpdateError::FingerprintFailed(format!(
            "{} exceeds maximum fingerprint file size",
            path.display()
        )));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf).map_err(|source| UpdateError::Io {
            context: "hash resident file",
            source,
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(UpdateError::FingerprintFailed(format!(
                "{} grew past size limit while hashing",
                path.display()
            )));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Compute the 0.7.0 forward-compatible resident component fingerprint for a
/// `Clash Monitor.app/Contents` directory (`docs/M-1-ARCHITECTURE-DECISIONS.md` §7.4).
///
/// Covers:
/// - `MacOS/cfc-gateway` (Mach-O signed digest)
/// - `MacOS/cfc-checks` (Mach-O signed digest)
/// - `MacOS/cm-helper` (Mach-O signed digest)
/// - `MacOS/cfc-cli` (Mach-O signed digest)
/// - `Frameworks/CMStatus.dylib` (Mach-O signed digest)
/// - `Helpers/mihomo` (Mach-O signed digest, included if present; symlinks rejected)
/// - `Resources/release_signers` (raw SHA-256)
/// - `Resources/Claude Code.command` (raw SHA-256)
/// - Any bundled Geo stubs (`Resources/Mihomo/*.mmdb` / `*.dat`) if present
///
/// Any difference between the live installation's fingerprint and a staged
/// release's fingerprint defers hot-handoff to a manual upgrade while keeping
/// active connections protected.
pub fn resident_fingerprint(app_contents: &Path) -> Result<BTreeMap<String, [u8; 32]>, UpdateError> {
    let dir_meta = fs::symlink_metadata(app_contents).map_err(|source| UpdateError::Io {
        context: "lstat app Contents directory",
        source,
    })?;
    if !dir_meta.file_type().is_dir() {
        return Err(UpdateError::FingerprintFailed(
            "app_contents is not a real directory".to_string(),
        ));
    }
    for subdir in ["MacOS", "Frameworks", "Resources"] {
        let sub_meta = fs::symlink_metadata(app_contents.join(subdir)).map_err(|source| {
            UpdateError::Io {
                context: "lstat bundle subdirectory",
                source,
            }
        })?;
        if !sub_meta.file_type().is_dir() {
            return Err(UpdateError::FingerprintFailed(format!(
                "{subdir} is not a real non-symlink directory"
            )));
        }
    }

    let mut fp = BTreeMap::new();

    const REQUIRED_MACHO: [&str; 5] = [
        "MacOS/cfc-gateway",
        "MacOS/cfc-checks",
        "MacOS/cm-helper",
        "MacOS/cfc-cli",
        "Frameworks/CMStatus.dylib",
    ];
    for rel in REQUIRED_MACHO {
        let p = app_contents.join(rel);
        let digest = native_macho_digest(&p)?;
        fp.insert(rel.to_string(), digest);
    }

    // Optional built-in kernel: if `Helpers/` or `Helpers/mihomo` is absent, omit
    // from map; if present, neither `Helpers` nor `mihomo` may be a symlink, and
    // `mihomo` MUST be a verified signed arm64 Mach-O binary.
    let helpers_dir = app_contents.join("Helpers");
    match fs::symlink_metadata(&helpers_dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(UpdateError::FingerprintFailed(
                    "Helpers is not a real non-symlink directory".to_string(),
                ));
            }
            let mihomo_rel = "Helpers/mihomo";
            let mihomo_path = app_contents.join(mihomo_rel);
            match fs::symlink_metadata(&mihomo_path) {
                Ok(_) => {
                    let digest = native_macho_digest(&mihomo_path)?;
                    fp.insert(mihomo_rel.to_string(), digest);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(UpdateError::Io {
                        context: "lstat Helpers/mihomo",
                        source,
                    });
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(UpdateError::Io {
                context: "lstat Helpers directory",
                source,
            });
        }
    }

    const REQUIRED_STATIC: [&str; 2] = [
        "Resources/release_signers",
        "Resources/Claude Code.command",
    ];
    for rel in REQUIRED_STATIC {
        let p = app_contents.join(rel);
        let digest = sha256_regular_nofollow(&p, 1024 * 1024)?;
        fp.insert(rel.to_string(), digest);
    }

    // Optional Geo stub assets under `Resources/Mihomo/` (`*.mmdb`, `*.dat`, ASCII case-insensitive).
    let mihomo_res = app_contents.join("Resources/Mihomo");
    match fs::symlink_metadata(&mihomo_res) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(UpdateError::FingerprintFailed(
                    "Resources/Mihomo is not a real directory".to_string(),
                ));
            }
            let mut seen_geo_lower: HashSet<String> = HashSet::new();
            for entry in fs::read_dir(&mihomo_res).map_err(|source| UpdateError::Io {
                context: "read Resources/Mihomo",
                source,
            })? {
                let entry = entry.map_err(|source| UpdateError::Io {
                    context: "iterate Resources/Mihomo",
                    source,
                })?;
                let name_str = entry.file_name().into_string().map_err(|_| {
                    UpdateError::FingerprintFailed(
                        "Resources/Mihomo contains non-UTF-8 filename".to_string(),
                    )
                })?;
                let lower = name_str.to_ascii_lowercase();
                if lower.ends_with(".mmdb") || lower.ends_with(".dat") {
                    if !seen_geo_lower.insert(lower) {
                        return Err(UpdateError::FingerprintFailed(format!(
                            "Resources/Mihomo contains case-colliding geo asset: {name_str}"
                        )));
                    }
                    let digest = sha256_regular_nofollow(&entry.path(), 64 * 1024 * 1024)?;
                    fp.insert(format!("Resources/Mihomo/{name_str}"), digest);
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(UpdateError::Io {
                context: "lstat Resources/Mihomo",
                source,
            });
        }
    }

    Ok(fp)
}

// ---------------------------------------------------------------------------
// 4. Atomic Multi-Bundle Swap (`renameatx_np`, `RENAME_SWAP = 2`) with Rollback
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
extern "C" {
    fn renameatx_np(
        fromfd: libc::c_int,
        from: *const libc::c_char,
        tofd: libc::c_int,
        to: *const libc::c_char,
        flags: libc::c_uint,
    ) -> libc::c_int;
}

/// Atomically exchange two filesystem paths on the same APFS/HFS+ volume via
/// macOS `renamex_np(first, second, RENAME_SWAP)`.
pub fn renamex_swap(first: &Path, second: &Path) -> Result<(), UpdateError> {
    let c_first = CString::new(first.as_os_str().as_bytes()).map_err(|_| {
        UpdateError::SwapPrecondition("source path contains embedded NUL byte".to_string())
    })?;
    let c_second = CString::new(second.as_os_str().as_bytes()).map_err(|_| {
        UpdateError::SwapPrecondition("destination path contains embedded NUL byte".to_string())
    })?;

    // SAFETY: Both `c_first` and `c_second` are valid NUL-terminated C strings
    // pointing to live memory for the duration of the syscall, and
    // `RENAME_SWAP_FLAG` (`2`, matching `libc::RENAME_SWAP`) is a valid Darwin
    // flag for `renamex_np`.
    let rc = unsafe { libc::renamex_np(c_first.as_ptr(), c_second.as_ptr(), RENAME_SWAP_FLAG) };
    if rc != 0 {
        return Err(UpdateError::Io {
            context: "renamex_np(RENAME_SWAP)",
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// Atomically exchange two directory entries pinned by open directory FDs via
/// macOS `renameatx_np(from_fd, name, to_fd, name, RENAME_SWAP)`.
#[cfg(target_os = "macos")]
fn renameatx_swap_fd(
    from_fd: libc::c_int,
    to_fd: libc::c_int,
    name: &CStr,
) -> Result<(), UpdateError> {
    // SAFETY: `from_fd` and `to_fd` are open directory FDs and `name` is a valid CStr.
    let rc = unsafe {
        renameatx_np(
            from_fd,
            name.as_ptr(),
            to_fd,
            name.as_ptr(),
            RENAME_SWAP_FLAG,
        )
    };
    if rc != 0 {
        return Err(UpdateError::Io {
            context: "renameatx_np(RENAME_SWAP)",
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

fn fstatat_nofollow(dir_fd: libc::c_int, name: &CStr) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is an open directory FD, `name` is a valid CStr, and `st` is writable.
    let rc = unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

/// Core multi-entry atomic swap with up-front FD-pinned precondition validation
/// and full best-effort reverse-order rollback on partial failure.
///
/// Validates EVERY directory and EVERY bundle up-front BEFORE swapping the first
/// bundle so precondition failures NEVER mutate any live bundle.
fn atomic_swap_named_dirs_fd<F>(
    apps_dir: &Path,
    stage_dir: &Path,
    names: &[&str],
    mut swap_fn: F,
) -> Result<(), UpdateError>
where
    F: FnMut(libc::c_int, libc::c_int, &CStr) -> Result<(), UpdateError>,
{
    let my_uid = unsafe { libc::getuid() };
    let my_euid = unsafe { libc::geteuid() };
    if my_uid == 0 || my_euid != my_uid {
        return Err(UpdateError::SwapPrecondition(
            "atomic swap requires an unprivileged non-root process with uid == euid".to_string(),
        ));
    }

    let (apps_file, apps_meta) = open_dir_nofollow(apps_dir).map_err(|_| {
        UpdateError::SwapPrecondition(
            "apps_dir must be a real non-symlink directory".to_string(),
        )
    })?;
    let (stage_file, stage_meta) = open_dir_nofollow(stage_dir).map_err(|_| {
        UpdateError::SwapPrecondition(
            "stage_dir must be a real non-symlink directory".to_string(),
        )
    })?;

    if apps_meta.uid() != my_uid || stage_meta.uid() != my_uid {
        return Err(UpdateError::SwapPrecondition(
            "apps_dir and stage_dir must be owned by the current user".to_string(),
        ));
    }
    if (stage_meta.mode() & 0o077) != 0 {
        return Err(UpdateError::SwapPrecondition(
            "stage_dir must be private (0o700, no group/other permissions)".to_string(),
        ));
    }
    if apps_meta.dev() != stage_meta.dev() {
        return Err(UpdateError::SwapPrecondition(
            "apps_dir and stage_dir must reside on the same filesystem volume".to_string(),
        ));
    }
    if apps_meta.ino() == stage_meta.ino() {
        return Err(UpdateError::SwapPrecondition(
            "apps_dir and stage_dir must be distinct directories".to_string(),
        ));
    }

    let apps_canon = fs::canonicalize(apps_dir).map_err(|source| UpdateError::Io {
        context: "canonicalize apps_dir",
        source,
    })?;
    let stage_canon = fs::canonicalize(stage_dir).map_err(|source| UpdateError::Io {
        context: "canonicalize stage_dir",
        source,
    })?;
    if apps_canon.starts_with(&stage_canon) || stage_canon.starts_with(&apps_canon) {
        return Err(UpdateError::SwapPrecondition(
            "apps_dir and stage_dir must not be nested inside each other".to_string(),
        ));
    }

    let apps_fd = apps_file.as_raw_fd();
    let stage_fd = stage_file.as_raw_fd();

    // Up-front validation of EVERY bundle BEFORE mutating any live entry!
    let mut validated: Vec<(&str, CString)> = Vec::with_capacity(names.len());
    let mut seen_names: HashSet<&str> = HashSet::with_capacity(names.len());
    for &name in names {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\0')
            || !seen_names.insert(name)
        {
            return Err(UpdateError::SwapPrecondition(format!(
                "invalid or duplicate bundle name: {name:?}"
            )));
        }
        let c_name = CString::new(name.as_bytes()).map_err(|_| {
            UpdateError::SwapPrecondition(format!("bundle name contains NUL: {name:?}"))
        })?;
        let live_st = fstatat_nofollow(apps_fd, &c_name).map_err(|e| {
            UpdateError::SwapPrecondition(format!("live bundle {name} unavailable: {e}"))
        })?;
        let staged_st = fstatat_nofollow(stage_fd, &c_name).map_err(|e| {
            UpdateError::SwapPrecondition(format!("staged bundle {name} unavailable: {e}"))
        })?;

        let live_is_dir = (live_st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let staged_is_dir = (staged_st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        if !live_is_dir || !staged_is_dir {
            return Err(UpdateError::SwapPrecondition(format!(
                "{name} must be a real non-symlink bundle directory in both apps_dir and stage_dir"
            )));
        }
        if live_st.st_uid != my_uid || staged_st.st_uid != my_uid {
            return Err(UpdateError::SwapPrecondition(format!(
                "{name} must be owned by the current user"
            )));
        }
        if live_st.st_dev as u64 != apps_meta.dev() || staged_st.st_dev as u64 != apps_meta.dev() {
            return Err(UpdateError::SwapPrecondition(format!(
                "{name} must reside on the same filesystem volume as apps_dir/stage_dir"
            )));
        }
        if live_st.st_ino == staged_st.st_ino {
            return Err(UpdateError::SwapPrecondition(format!(
                "{name} live and staged entries refer to the same inode"
            )));
        }
        validated.push((name, c_name));
    }

    let mut swapped: Vec<(&str, &CStr)> = Vec::with_capacity(validated.len());
    for (name, c_name) in &validated {
        match swap_fn(apps_fd, stage_fd, c_name.as_c_str()) {
            Ok(()) => swapped.push((name, c_name.as_c_str())),
            Err(orig_err) => {
                if swapped.is_empty() {
                    return Err(UpdateError::SwapPrecondition(format!(
                        "swap failed before mutating any bundle on {name}: {orig_err}"
                    )));
                }
                // Best-effort rollback of EVERY previously swapped bundle in reverse order;
                // NEVER stop on the first rollback error so remaining live bundles are restored.
                let mut rollback_errors: Vec<String> = Vec::new();
                for &(prev_name, prev_cname) in swapped.iter().rev() {
                    if let Err(rb_err) = swap_fn(stage_fd, apps_fd, prev_cname) {
                        rollback_errors.push(format!("{prev_name}: {rb_err}"));
                    }
                }
                if !rollback_errors.is_empty() {
                    return Err(UpdateError::RollbackFailed {
                        failed_app: (*name).to_string(),
                        original_error: orig_err.to_string(),
                        rollback_error: format!(
                            "failed rolling back [{}]",
                            rollback_errors.join("; ")
                        ),
                    });
                }
                return Err(UpdateError::SwapRolledBack {
                    failed_app: (*name).to_string(),
                    reason: orig_err.to_string(),
                });
            }
        }
    }

    Ok(())
}

/// Atomically swap all three Clash Monitor `.app` bundles (`Claude Gateway.app`,
/// `Clash Monitor Checks.app`, `Clash Monitor.app`) between `apps_dir` and
/// `stage_dir` using FD-pinned `renameatx_np(..., RENAME_SWAP)`.
///
/// All preconditions are verified up-front before touching any live bundle.
/// If a partial swap fails mid-sequence, every previously swapped bundle is
/// rolled back in reverse order (best-effort across all remaining swapped bundles).
pub fn atomic_swap_apps(apps_dir: &Path, stage_dir: &Path) -> Result<(), UpdateError> {
    atomic_swap_named_dirs_fd(apps_dir, stage_dir, &APPS, renameatx_swap_fd)
}

// ---------------------------------------------------------------------------
// 5. Santa Package Verification (`delivery.py::verify_santa`)
// ---------------------------------------------------------------------------

/// Pure parser for `/usr/sbin/pkgutil --check-signature <pkg>` stdout.
///
/// Strictly requires:
/// 1. An exact `Status: signed by a developer certificate issued by Apple for distribution` line,
/// 2. Followed by a `Certificate Chain:` section header,
/// 3. Followed immediately (as the very next non-empty line) by leaf #1:
///    `1. Developer ID Installer: <non-empty-org> (ZMCG7MLDV9)`.
///
/// Anchoring strictly to the post-`Status:` `Certificate Chain:` section defeats
/// filename-newline spoofing inside the leading `Package "<path>":` line.
pub fn parse_pkgutil_santa_signer(stdout: &str) -> bool {
    let suffix = format!(" ({SANTA_TEAM_ID})");
    let mut saw_valid_status = false;
    let mut expecting_leaf_1 = false;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if expecting_leaf_1 {
            let Some(after_idx) = trimmed.strip_prefix("1.") else {
                return false;
            };
            let after_ws = after_idx.trim_start();
            let Some(after_label) = after_ws.strip_prefix("Developer ID Installer: ") else {
                return false;
            };
            let Some(org) = after_label.strip_suffix(&suffix) else {
                return false;
            };
            return !org.trim().is_empty();
        }
        if !saw_valid_status {
            if trimmed == "Status: signed by a developer certificate issued by Apple for distribution" {
                saw_valid_status = true;
            }
            continue;
        }
        if trimmed == "Certificate Chain:" {
            expecting_leaf_1 = true;
        }
    }
    false
}

/// Verify a local `santa-2026.11.pkg` file with zero Python:
/// 1. `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` open (rejects symlinks and never
///    blocks on FIFOs/devices) + exact size (`SANTA_SIZE == 58_524_602`)
/// 2. Streaming SHA-256 equals exact pinned `SANTA_HASH` (checked BEFORE any
///    subprocess is invoked!)
/// 3. `/usr/sbin/pkgutil --check-signature` confirms `Developer ID Installer`
///    certificate leaf for `ZMCG7MLDV9`
/// 4. `/usr/sbin/spctl --assess --type install` passes macOS security assessment
/// 5. Post-assessment `lstat` stamp matches pre-hash `fstat` stamp (anti-TOCTOU)
pub fn verify_santa_pkg(path: &Path) -> Result<(), UpdateError> {
    let (mut file, meta) = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => {
            let m = f.metadata().map_err(|_| {
                UpdateError::SantaIntegrity("Santa 安装包与受信版本不一致")
            })?;
            (f, m)
        }
        Err(_) => {
            return Err(UpdateError::SantaIntegrity(
                "Santa 安装包与受信版本不一致",
            ))
        }
    };

    if !meta.file_type().is_file() || meta.len() != SANTA_SIZE {
        return Err(UpdateError::SantaIntegrity(
            "Santa 安装包与受信版本不一致",
        ));
    }
    clear_nonblock_flag(file.as_raw_fd()).map_err(|_| {
        UpdateError::SantaIntegrity("Santa 安装包与受信版本不一致")
    })?;
    let stamp = FileStamp::from_meta(&meta);

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total_read: u64 = 0;
    loop {
        let n = file.read(&mut buf).map_err(|_| {
            UpdateError::SantaIntegrity("Santa 安装包与受信版本不一致")
        })?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > SANTA_SIZE {
            return Err(UpdateError::SantaIntegrity(
                "Santa 安装包与受信版本不一致",
            ));
        }
        hasher.update(&buf[..n]);
    }
    if total_read != SANTA_SIZE {
        return Err(UpdateError::SantaIntegrity(
            "Santa 安装包与受信版本不一致",
        ));
    }
    let hex = encode_hex_lower(&hasher.finalize());
    if !ct_eq_bytes(hex.as_bytes(), SANTA_HASH.as_bytes()) {
        return Err(UpdateError::SantaIntegrity(
            "Santa 安装包与受信版本不一致",
        ));
    }

    let tool_path = safe_tool_path(path)?;
    let pkgutil = run_cmd_monotonic(
        "/usr/sbin/pkgutil",
        &["--check-signature".as_ref(), tool_path.as_os_str()],
        "/usr/bin:/bin:/usr/sbin",
        None,
        PKGUTIL_TIMEOUT_NS,
    )?;
    let pkgutil_stdout = String::from_utf8_lossy(&pkgutil.stdout);
    if !pkgutil.success || !parse_pkgutil_santa_signer(&pkgutil_stdout) {
        return Err(UpdateError::SantaSignature("Santa 安装包签名身份异常"));
    }

    let spctl = run_cmd_monotonic(
        "/usr/sbin/spctl",
        &[
            "--assess".as_ref(),
            "--type".as_ref(),
            "install".as_ref(),
            tool_path.as_os_str(),
        ],
        "/usr/bin:/bin:/usr/sbin",
        None,
        SPCTL_TIMEOUT_NS,
    )?;
    if !spctl.success {
        return Err(UpdateError::SantaAssessment(
            "macOS 未通过 Santa 安装包安全评估",
        ));
    }

    let post_meta = fs::symlink_metadata(path).map_err(|_| {
        UpdateError::SantaIntegrity("Santa 安装包与受信版本不一致")
    })?;
    if !post_meta.file_type().is_file() || FileStamp::from_meta(&post_meta) != stamp {
        return Err(UpdateError::SantaIntegrity(
            "Santa 安装包在校验期间发生变化",
        ));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 6. Safe Release ZIP Entry Validator & Pure-Rust Central Directory Parser
// ---------------------------------------------------------------------------

/// Metadata of a single ZIP archive entry used by [`validate_zip_entries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryMeta {
    /// Entry path inside the ZIP archive (UTF-8, forward slashes).
    pub filename: String,
    /// Declared uncompressed byte length.
    pub uncompressed_size: u64,
    /// Declared compressed byte length.
    pub compressed_size: u64,
    /// Raw ZIP external file attributes (upper 16 bits hold POSIX `st_mode`).
    pub external_attr: u32,
    /// General purpose bit flag (bit 0 = encrypted).
    pub flag_bits: u16,
    /// Compression method (`0` = stored, `8` = deflated).
    pub compression_method: u16,
}

/// Summary returned after a release ZIP passes all structural and safety checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipValidationSummary {
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
    pub notice_files: Vec<String>,
    pub app_file_count: usize,
}

/// Validate a sequence of ZIP entry records against every Claude Monitor
/// release-archive security invariant (`Sources/handoff.py:74-94`, M-1 §7.3–§7.4):
/// - Rejects empty archives or `> MAX_ENTRIES` (`1024`) entries
/// - Rejects total unpacked size `> MAX_UNPACKED` (`160 MiB`) or u64 overflow
/// - Rejects duplicate entry paths (ASCII/Unicode case-insensitive for APFS) and
///   file-vs-parent-directory hierarchy collisions
/// - Rejects `..`, `.`, empty segments (`//`), leading `/`, `\`, `:`, NUL, and control chars
/// - Rejects unsupported compression methods (only STORED `0` and DEFLATE `8`),
///   encrypted / data-descriptor / unknown flag bits (`flag_bits & !0x0806 != 0`),
///   STORED size mismatches, and non-zero directory sizes
/// - Rejects symlinks (`S_IFLNK = 0o120000`), special files (FIFO/device/socket),
///   setuid/setgid/sticky (`0o7000`), and group/world-writable (`0o022`) modes
/// - Requires exact root prefix `Clash-Monitor-<version>-macOS-arm64`
/// - Requires presence of all 3 `APPS` bundles (at least one valid regular file each)
/// - Rejects any top-level file outside the exact 4 allowed notices
pub fn validate_zip_entries(
    entries: &[ZipEntryMeta],
    expected_version: &str,
) -> Result<ZipValidationSummary, UpdateError> {
    parse_semver(expected_version)?;

    if entries.is_empty() {
        return Err(UpdateError::ZipRejected("archive contains no entries".to_string()));
    }
    if entries.len() > MAX_ENTRIES {
        return Err(UpdateError::ZipRejected(format!(
            "entry count {} exceeds limit {MAX_ENTRIES}",
            entries.len()
        )));
    }

    let expected_prefix = format!("Clash-Monitor-{expected_version}-macOS-arm64");
    let mut total_uncompressed: u64 = 0;
    let mut seen_lower: HashSet<String> = HashSet::with_capacity(entries.len());
    let mut explicit_files_lower: HashSet<String> = HashSet::with_capacity(entries.len());
    let mut parent_dirs_lower: HashSet<String> = HashSet::with_capacity(entries.len());
    let mut seen_apps: HashSet<&'static str> = HashSet::with_capacity(APPS.len());
    let mut notice_files: Vec<String> = Vec::new();
    let mut app_file_count: usize = 0;

    for entry in entries {
        total_uncompressed = total_uncompressed
            .checked_add(entry.uncompressed_size)
            .ok_or_else(|| {
                UpdateError::ZipRejected("uncompressed size arithmetic overflow".to_string())
            })?;
        if total_uncompressed > MAX_UNPACKED {
            return Err(UpdateError::ZipRejected(format!(
                "total unpacked size {total_uncompressed} exceeds limit {MAX_UNPACKED}"
            )));
        }

        if (entry.flag_bits & !ZIP_ALLOWED_FLAG_BITS) != 0 {
            return Err(UpdateError::ZipRejected(format!(
                "disallowed ZIP flag bits ({:#06x}, encrypted/data-descriptor forbidden): {}",
                entry.flag_bits, entry.filename
            )));
        }
        if entry.compression_method != 0 && entry.compression_method != 8 {
            return Err(UpdateError::ZipRejected(format!(
                "unsupported ZIP compression method {} (only STORED=0 / DEFLATE=8 allowed): {}",
                entry.compression_method, entry.filename
            )));
        }
        if entry.compression_method == 0 && entry.compressed_size != entry.uncompressed_size {
            return Err(UpdateError::ZipRejected(format!(
                "STORED entry compressed_size ({}) != uncompressed_size ({}): {}",
                entry.compressed_size, entry.uncompressed_size, entry.filename
            )));
        }

        let name = entry.filename.as_str();
        if name.is_empty()
            || name.starts_with('/')
            || name
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b':')
        {
            return Err(UpdateError::ZipRejected(format!(
                "illegal characters or leading slash in entry: {name:?}"
            )));
        }
        if !name.is_ascii() && (entry.flag_bits & 0x0800) == 0 {
            return Err(UpdateError::ZipRejected(format!(
                "non-ASCII ZIP entry missing UTF-8 flag bit (0x0800): {name:?}"
            )));
        }

        let is_dir = name.ends_with('/');
        let stripped = name.strip_suffix('/').unwrap_or(name);
        let stripped_lower = stripped.to_lowercase();
        if !seen_lower.insert(stripped_lower.clone()) {
            return Err(UpdateError::ZipRejected(format!(
                "duplicate or case-colliding ZIP entry path: {stripped}"
            )));
        }

        let parts: Vec<&str> = stripped.split('/').collect();
        if parts.is_empty() || parts[0] != expected_prefix {
            return Err(UpdateError::ZipRejected(format!(
                "entry prefix mismatch (expected {expected_prefix}): {name}"
            )));
        }
        if parts.iter().any(|&p| p.is_empty() || p == "." || p == "..") {
            return Err(UpdateError::ZipRejected(format!(
                "path traversal or empty component rejected: {name}"
            )));
        }

        // Enforce strict file-vs-directory hierarchy disjointness (case-insensitive for APFS).
        let mut anc = String::new();
        for (idx, part) in parts.iter().enumerate() {
            if idx > 0 {
                anc.push('/');
            }
            anc.push_str(&part.to_lowercase());
            if idx + 1 < parts.len() {
                if explicit_files_lower.contains(&anc) {
                    return Err(UpdateError::ZipRejected(format!(
                        "ZIP file-vs-directory collision at ancestor: {name}"
                    )));
                }
                parent_dirs_lower.insert(anc.clone());
            }
        }
        if is_dir {
            if explicit_files_lower.contains(&stripped_lower) {
                return Err(UpdateError::ZipRejected(format!(
                    "ZIP directory collides with existing file: {name}"
                )));
            }
            parent_dirs_lower.insert(stripped_lower);
        } else {
            if parent_dirs_lower.contains(&stripped_lower) {
                return Err(UpdateError::ZipRejected(format!(
                    "ZIP file collides with existing directory: {name}"
                )));
            }
            explicit_files_lower.insert(stripped_lower);
        }

        let mode = entry.external_attr >> 16;
        let file_type = mode & 0o170_000;
        if (mode & 0o7000) != 0 {
            return Err(UpdateError::ZipRejected(format!(
                "setuid/setgid/sticky permission bits rejected (mode={mode:#o}): {name}"
            )));
        }
        if (mode & 0o022) != 0 {
            return Err(UpdateError::ZipRejected(format!(
                "group/world-writable permission bits rejected (mode={mode:#o}): {name}"
            )));
        }
        if file_type == 0o120_000 {
            return Err(UpdateError::ZipRejected(format!(
                "symlink entry rejected: {name}"
            )));
        }

        if is_dir {
            if entry.uncompressed_size != 0 || entry.compressed_size != 0 || entry.compression_method != 0 {
                return Err(UpdateError::ZipRejected(format!(
                    "directory entry must be empty STORED: {name}"
                )));
            }
            if file_type != 0 && file_type != 0o040_000 {
                return Err(UpdateError::ZipRejected(format!(
                    "directory entry has non-directory file type ({file_type:#o}): {name}"
                )));
            }
            if parts.len() >= 2 && !APPS.contains(&parts[1]) {
                return Err(UpdateError::ZipRejected(format!(
                    "unexpected top-level directory: {}",
                    parts[1]
                )));
            }
            continue;
        }

        if parts.len() == 2 {
            if !ALLOWED_TOP_LEVEL_NOTICES.contains(&parts[1]) {
                return Err(UpdateError::ZipRejected(format!(
                    "unexpected top-level file outside 4 allowed notices: {}",
                    parts[1]
                )));
            }
            if file_type != 0 && file_type != 0o100_000 {
                return Err(UpdateError::ZipRejected(format!(
                    "top-level notice has special file type ({file_type:#o}): {name}"
                )));
            }
            notice_files.push(parts[1].to_string());
            continue;
        }

        let Some(&matched_app) = APPS.iter().find(|&&app| app == parts[1]) else {
            return Err(UpdateError::ZipRejected(format!(
                "unexpected archive component: {name}"
            )));
        };
        if parts.len() < 3 {
            return Err(UpdateError::ZipRejected(format!(
                "unexpected archive component: {name}"
            )));
        }
        if file_type != 0o100_000 {
            return Err(UpdateError::ZipRejected(format!(
                "bundle entry must be a regular POSIX file (mode={mode:#o}): {name}"
            )));
        }
        seen_apps.insert(matched_app);
        app_file_count += 1;
    }

    if app_file_count == 0 || seen_apps.len() != APPS.len() {
        return Err(UpdateError::ZipRejected(format!(
            "release archive missing required app bundles (found {}/{} apps)",
            seen_apps.len(),
            APPS.len()
        )));
    }

    Ok(ZipValidationSummary {
        entry_count: entries.len(),
        total_uncompressed_bytes: total_uncompressed,
        notice_files,
        app_file_count,
    })
}

/// Strict ZIP extra-field validator:
/// - Rejects any truncated or trailing bytes (`pos != extra.len()`).
/// - Rejects ZIP64 (`0x0001`), Info-ZIP Unicode Path (`0x7075`), ASi Unix (`0x756e`),
///   PKWARE Unix (`0x000d`), WinZip AES (`0x9901`), and ALL unknown header IDs.
/// - Allowlists ONLY benign Extended Timestamp (`0x5455`) and Info-ZIP New Unix
///   UID/GID (`0x7875`), and requires exact byte equality between CD and LFH extras.
fn validate_zip_extra_fields(cd_extra: &[u8], lfh_extra: &[u8]) -> Result<(), UpdateError> {
    let check_one = |extra: &[u8]| -> Result<(), UpdateError> {
        let mut pos = 0usize;
        while pos < extra.len() {
            if pos + 4 > extra.len() {
                return Err(UpdateError::ZipRejected(
                    "malformed trailing bytes in ZIP extra field".to_string(),
                ));
            }
            let header_id = read_u16_le(extra, pos);
            let data_size = read_u16_le(extra, pos + 2) as usize;
            let next = pos
                .checked_add(4)
                .and_then(|v| v.checked_add(data_size))
                .ok_or_else(|| {
                    UpdateError::ZipRejected("ZIP extra field length overflow".to_string())
                })?;
            if next > extra.len() {
                return Err(UpdateError::ZipRejected(
                    "truncated ZIP extra field record".to_string(),
                ));
            }
            match header_id {
                0x5455 | 0x7875 => {}
                _ => {
                    return Err(UpdateError::ZipRejected(format!(
                        "disallowed ZIP extra field header id {header_id:#06x}"
                    )));
                }
            }
            pos = next;
        }
        Ok(())
    };

    check_one(cd_extra)?;
    check_one(lfh_extra)?;
    if cd_extra != lfh_extra {
        return Err(UpdateError::ZipRejected(
            "central directory and local file header extra fields disagree".to_string(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// System `libz` FFI for Streaming Raw DEFLATE Verification & CRC-32 (Zero Crate)
// ---------------------------------------------------------------------------

#[repr(C)]
struct ZStream {
    next_in: *const u8,
    avail_in: libc::c_uint,
    total_in: libc::c_ulong,
    next_out: *mut u8,
    avail_out: libc::c_uint,
    total_out: libc::c_ulong,
    msg: *const libc::c_char,
    state: *mut libc::c_void,
    zalloc: *const libc::c_void,
    zfree: *const libc::c_void,
    opaque: *mut libc::c_void,
    data_type: libc::c_int,
    adler: libc::c_ulong,
    reserved: libc::c_ulong,
}

#[link(name = "z")]
extern "C" {
    fn crc32(crc: libc::c_ulong, buf: *const u8, len: libc::c_uint) -> libc::c_ulong;
    fn inflateInit2_(
        strm: *mut ZStream,
        window_bits: libc::c_int,
        version: *const libc::c_char,
        stream_size: libc::c_int,
    ) -> libc::c_int;
    fn inflate(strm: *mut ZStream, flush: libc::c_int) -> libc::c_int;
    fn inflateEnd(strm: *mut ZStream) -> libc::c_int;
}

const Z_NO_FLUSH: libc::c_int = 0;
const Z_OK: libc::c_int = 0;
const Z_STREAM_END: libc::c_int = 1;
const ZLIB_ABI_VERSION: &[u8] = b"1.2.12\0";

struct InflateGuard(Box<ZStream>);

impl Drop for InflateGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is heap-pinned so its address never moved since `inflateInit2_`.
        unsafe {
            let _ = inflateEnd(&mut *self.0);
        }
    }
}

/// Compute IEEE 802.3 CRC-32 via system `libz` in bounded `u32` chunks.
pub(crate) fn compute_crc32(data: &[u8]) -> u32 {
    let mut crc: libc::c_ulong = 0;
    for chunk in data.chunks(16 * 1024 * 1024) {
        // SAFETY: `chunk` is valid readable memory of length `chunk.len() <= u32::MAX`.
        crc = unsafe { crc32(crc, chunk.as_ptr(), chunk.len() as libc::c_uint) };
    }
    crc as u32
}

/// Stream-verify a single ZIP entry's compressed payload (STORED or raw DEFLATE)
/// against declared `expected_uncompressed`, `expected_crc32`, and remaining
/// cumulative `MAX_UNPACKED` budget without buffering the decompressed output.
fn verify_zip_entry_payload(
    method: u16,
    compressed: &[u8],
    expected_uncompressed: u64,
    expected_crc32: u32,
    cumulative_unpacked: &mut u64,
) -> Result<(), UpdateError> {
    match method {
        0 => {
            if (compressed.len() as u64) != expected_uncompressed {
                return Err(UpdateError::ZipRejected(
                    "STORED payload length mismatches declared uncompressed_size".to_string(),
                ));
            }
            let next_total = cumulative_unpacked
                .checked_add(expected_uncompressed)
                .ok_or_else(|| {
                    UpdateError::ZipRejected("unpacked size arithmetic overflow".to_string())
                })?;
            if next_total > MAX_UNPACKED {
                return Err(UpdateError::ZipRejected(format!(
                    "actual unpacked size {next_total} exceeds MAX_UNPACKED ({MAX_UNPACKED})"
                )));
            }
            let actual_crc = compute_crc32(compressed);
            if actual_crc != expected_crc32 {
                return Err(UpdateError::ZipRejected(format!(
                    "STORED entry CRC-32 mismatch (got {actual_crc:#010x}, expected {expected_crc32:#010x})"
                )));
            }
            *cumulative_unpacked = next_total;
            Ok(())
        }
        8 => {
            // Allocate `ZStream` on the heap BEFORE `inflateInit2_` because zlib's
            // internal `inflate_state` stores a back-pointer `state->strm == strm`
            // and returns `Z_STREAM_ERROR` if `ZStream` moves in memory!
            let mut strm = Box::new(unsafe { std::mem::zeroed::<ZStream>() });
            // SAFETY: `strm` is zeroed and pinned on the heap; `-15` selects raw RFC 1951 DEFLATE.
            let init_rc = unsafe {
                inflateInit2_(
                    &mut *strm,
                    -15,
                    ZLIB_ABI_VERSION.as_ptr() as *const libc::c_char,
                    std::mem::size_of::<ZStream>() as libc::c_int,
                )
            };
            if init_rc != Z_OK {
                return Err(UpdateError::ZipRejected(format!(
                    "libz inflateInit2_ failed with code {init_rc}"
                )));
            }
            let mut guard = InflateGuard(strm);
            let mut in_pos = 0usize;
            let mut out_buf = [0u8; 64 * 1024];
            let mut entry_out: u64 = 0;
            let mut running_crc: libc::c_ulong = 0;

            loop {
                if guard.0.avail_in == 0 && in_pos < compressed.len() {
                    let take = (compressed.len() - in_pos).min(u32::MAX as usize);
                    guard.0.next_in = compressed[in_pos..].as_ptr();
                    guard.0.avail_in = take as libc::c_uint;
                    in_pos += take;
                }
                guard.0.next_out = out_buf.as_mut_ptr();
                guard.0.avail_out = out_buf.len() as libc::c_uint;

                // SAFETY: `guard.0` is initialized, heap-pinned, and points into live slices.
                let rc = unsafe { inflate(&mut *guard.0, Z_NO_FLUSH) };
                let produced = out_buf.len() - (guard.0.avail_out as usize);
                if produced > 0 {
                    entry_out = entry_out.checked_add(produced as u64).ok_or_else(|| {
                        UpdateError::ZipRejected("deflate output size overflow".to_string())
                    })?;
                    *cumulative_unpacked = cumulative_unpacked
                        .checked_add(produced as u64)
                        .ok_or_else(|| {
                            UpdateError::ZipRejected("cumulative unpacked overflow".to_string())
                        })?;
                    if entry_out > expected_uncompressed {
                        return Err(UpdateError::ZipRejected(
                            "DEFLATE stream exceeded declared uncompressed_size (zip bomb rejected)"
                                .to_string(),
                        ));
                    }
                    if *cumulative_unpacked > MAX_UNPACKED {
                        return Err(UpdateError::ZipRejected(format!(
                            "actual decompressed size exceeds MAX_UNPACKED ({MAX_UNPACKED})"
                        )));
                    }
                    // SAFETY: `out_buf[..produced]` is initialized by `inflate`.
                    running_crc = unsafe {
                        crc32(running_crc, out_buf.as_ptr(), produced as libc::c_uint)
                    };
                }

                match rc {
                    Z_STREAM_END => break,
                    Z_OK => {
                        if produced == 0 && guard.0.avail_in == 0 && in_pos >= compressed.len() {
                            return Err(UpdateError::ZipRejected(
                                "truncated DEFLATE stream before end-of-block".to_string(),
                            ));
                        }
                    }
                    other => {
                        return Err(UpdateError::ZipRejected(format!(
                            "corrupt DEFLATE stream (zlib rc={other})"
                        )));
                    }
                }
            }

            if guard.0.avail_in != 0 || in_pos != compressed.len() {
                return Err(UpdateError::ZipRejected(
                    "trailing unconsumed bytes in DEFLATE entry".to_string(),
                ));
            }
            if entry_out != expected_uncompressed {
                return Err(UpdateError::ZipRejected(format!(
                    "DEFLATE output length {entry_out} != declared uncompressed_size {expected_uncompressed}"
                )));
            }
            let actual_crc = running_crc as u32;
            if actual_crc != expected_crc32 {
                return Err(UpdateError::ZipRejected(format!(
                    "DEFLATE entry CRC-32 mismatch (got {actual_crc:#010x}, expected {expected_crc32:#010x})"
                )));
            }
            Ok(())
        }
        other => Err(UpdateError::ZipRejected(format!(
            "unsupported ZIP compression method {other}"
        ))),
    }
}

/// Pure-Rust ZIP Central Directory + Local File Header parser with streaming
/// DEFLATE/STORED decompression & CRC-32 verification (zero external ZIP crate).
///
/// Enforces strict structural anti-smuggling invariants:
/// - Exact EOCD at `archive.len() - 22` with `comment_len == 0` (no dual-EOCD polyglots)
/// - `cd_end == eocd` (no hidden ZIP64 EOCD/Locator smuggling)
/// - Contiguous, disjoint LFH tiling over `[0, cd_start)` starting at offset 0
/// - Unix host OS (`version_made_by >> 8 == 3`), `disk_start == 0`, strict extra-field allowlist
///   with exact CD==LFH equality, strict CD==LFH filename/flags/method/crc/size equality
/// - Streaming raw DEFLATE / STORED payload verification enforcing exact `uncompressed_size`,
///   cumulative `<= MAX_UNPACKED` (160 MiB), and CRC-32 equality
pub fn parse_zip_central_directory(archive: &[u8]) -> Result<Vec<ZipEntryMeta>, UpdateError> {
    if archive.len() > MAX_ARCHIVE {
        return Err(UpdateError::ZipRejected(format!(
            "archive byte size {} exceeds MAX_ARCHIVE ({MAX_ARCHIVE})",
            archive.len()
        )));
    }
    if archive.len() < ZIP_EOCD_MIN_LEN {
        return Err(UpdateError::ZipRejected(
            "archive smaller than minimum ZIP EOCD record".to_string(),
        ));
    }

    // Require exact EOCD at EOF with `comment_len == 0` to defeat dual-EOCD polyglots.
    let eocd = archive.len() - ZIP_EOCD_MIN_LEN;
    if read_u32_le(archive, eocd) != ZIP_EOCD_SIG {
        return Err(UpdateError::ZipRejected(
            "ZIP end-of-central-directory missing at EOF or non-empty archive comment rejected"
                .to_string(),
        ));
    }
    let archive_comment_len = read_u16_le(archive, eocd + 20);
    if archive_comment_len != 0 {
        return Err(UpdateError::ZipRejected(
            "ZIP archive trailing comment is not permitted".to_string(),
        ));
    }

    let disk_num = read_u16_le(archive, eocd + 4);
    let cd_disk = read_u16_le(archive, eocd + 6);
    let disk_entries = read_u16_le(archive, eocd + 8);
    let total_entries = read_u16_le(archive, eocd + 10);
    let cd_size = read_u32_le(archive, eocd + 12);
    let cd_offset = read_u32_le(archive, eocd + 16);

    if disk_num != 0 || cd_disk != 0 || disk_entries != total_entries {
        return Err(UpdateError::ZipRejected(
            "multi-disk ZIP archives are not supported".to_string(),
        ));
    }
    if total_entries == u16::MAX || cd_size == u32::MAX || cd_offset == u32::MAX {
        return Err(UpdateError::ZipRejected(
            "ZIP64 archives are not permitted for <= 64 MiB release bundles".to_string(),
        ));
    }
    if total_entries == 0 {
        return Err(UpdateError::ZipRejected(
            "archive contains no entries".to_string(),
        ));
    }
    if total_entries as usize > MAX_ENTRIES {
        return Err(UpdateError::ZipRejected(format!(
            "entry count {total_entries} exceeds MAX_ENTRIES ({MAX_ENTRIES})"
        )));
    }

    let cd_start = cd_offset as usize;
    let cd_end = cd_start
        .checked_add(cd_size as usize)
        .ok_or_else(|| UpdateError::ZipRejected("central directory offset overflow".to_string()))?;
    if cd_end != eocd {
        return Err(UpdateError::ZipRejected(
            "central directory must end exactly at EOCD (no gap/ZIP64 locator permitted)"
                .to_string(),
        ));
    }

    let mut entries = Vec::with_capacity(total_entries as usize);
    let mut lfh_spans: Vec<(usize, usize)> = Vec::with_capacity(total_entries as usize);
    let mut cumulative_unpacked: u64 = 0;
    let mut cursor = cd_start;
    for _ in 0..total_entries {
        if cursor
            .checked_add(ZIP_CDFH_MIN_LEN)
            .map_or(true, |end| end > cd_end)
        {
            return Err(UpdateError::ZipRejected(
                "truncated central directory file header".to_string(),
            ));
        }
        if read_u32_le(archive, cursor) != ZIP_CDFH_SIG {
            return Err(UpdateError::ZipRejected(
                "invalid central directory header signature".to_string(),
            ));
        }

        let version_made_by = read_u16_le(archive, cursor + 4);
        let flag_bits = read_u16_le(archive, cursor + 8);
        let compression_method = read_u16_le(archive, cursor + 10);
        let cd_crc = read_u32_le(archive, cursor + 16);
        let compressed_size = read_u32_le(archive, cursor + 20);
        let uncompressed_size = read_u32_le(archive, cursor + 24);
        let name_len = read_u16_le(archive, cursor + 28) as usize;
        let extra_len = read_u16_le(archive, cursor + 30) as usize;
        let comment_len = read_u16_le(archive, cursor + 32) as usize;
        let disk_start = read_u16_le(archive, cursor + 34);
        let external_attr = read_u32_le(archive, cursor + 38);
        let lfh_offset = read_u32_le(archive, cursor + 42);

        if (version_made_by >> 8) != ZIP_HOST_OS_UNIX {
            return Err(UpdateError::ZipRejected(format!(
                "non-Unix ZIP version_made_by host OS ({}) rejected",
                version_made_by >> 8
            )));
        }
        if disk_start != 0 {
            return Err(UpdateError::ZipRejected(
                "non-zero ZIP disk_number_start rejected".to_string(),
            ));
        }
        if (flag_bits & !ZIP_ALLOWED_FLAG_BITS) != 0 {
            return Err(UpdateError::ZipRejected(format!(
                "disallowed ZIP flag bits ({flag_bits:#06x}) rejected"
            )));
        }
        if compression_method != 0 && compression_method != 8 {
            return Err(UpdateError::ZipRejected(format!(
                "unsupported ZIP compression method {compression_method}"
            )));
        }
        if compressed_size == u32::MAX
            || uncompressed_size == u32::MAX
            || lfh_offset == u32::MAX
        {
            return Err(UpdateError::ZipRejected(
                "ZIP64 entry sentinel rejected".to_string(),
            ));
        }

        let name_start = cursor + ZIP_CDFH_MIN_LEN;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| UpdateError::ZipRejected("CD name length overflow".to_string()))?;
        let extra_end = name_end
            .checked_add(extra_len)
            .ok_or_else(|| UpdateError::ZipRejected("CD extra length overflow".to_string()))?;
        let next_cursor = extra_end
            .checked_add(comment_len)
            .ok_or_else(|| UpdateError::ZipRejected("CD comment length overflow".to_string()))?;
        if next_cursor > cd_end {
            return Err(UpdateError::ZipRejected(
                "central directory entry extends past central directory".to_string(),
            ));
        }

        let name_bytes = &archive[name_start..name_end];
        let cd_extra = &archive[name_end..extra_end];
        if !name_bytes.is_ascii() && (flag_bits & 0x0800) == 0 {
            return Err(UpdateError::ZipRejected(
                "non-ASCII ZIP entry missing UTF-8 flag bit (0x0800)".to_string(),
            ));
        }
        let filename = std::str::from_utf8(name_bytes)
            .map_err(|_| UpdateError::ZipRejected("non-UTF-8 ZIP entry filename".to_string()))?
            .to_string();

        // Cross-check matching Local File Header to defeat filename-confusion,
        // extra-field override, and length/CRC-spoofing attacks.
        let lfh = lfh_offset as usize;
        if lfh
            .checked_add(ZIP_LFH_MIN_LEN)
            .map_or(true, |end| end > cd_start)
        {
            return Err(UpdateError::ZipRejected(
                "local file header out of bounds".to_string(),
            ));
        }
        if read_u32_le(archive, lfh) != ZIP_LFH_SIG {
            return Err(UpdateError::ZipRejected(
                "invalid local file header signature".to_string(),
            ));
        }
        let lfh_flags = read_u16_le(archive, lfh + 6);
        let lfh_method = read_u16_le(archive, lfh + 8);
        let lfh_crc = read_u32_le(archive, lfh + 14);
        let lfh_comp = read_u32_le(archive, lfh + 18);
        let lfh_uncomp = read_u32_le(archive, lfh + 22);
        let lfh_name_len = read_u16_le(archive, lfh + 26) as usize;
        let lfh_extra_len = read_u16_le(archive, lfh + 28) as usize;

        let lfh_name_start = lfh + ZIP_LFH_MIN_LEN;
        let lfh_name_end = lfh_name_start
            .checked_add(lfh_name_len)
            .ok_or_else(|| UpdateError::ZipRejected("LFH name length overflow".to_string()))?;
        let lfh_data_start = lfh_name_end
            .checked_add(lfh_extra_len)
            .ok_or_else(|| UpdateError::ZipRejected("LFH extra length overflow".to_string()))?;
        let lfh_data_end = lfh_data_start
            .checked_add(compressed_size as usize)
            .ok_or_else(|| UpdateError::ZipRejected("LFH data range overflow".to_string()))?;
        if lfh_data_end > cd_start {
            return Err(UpdateError::ZipRejected(
                "local file payload overlaps central directory".to_string(),
            ));
        }
        if &archive[lfh_name_start..lfh_name_end] != name_bytes {
            return Err(UpdateError::ZipRejected(
                "central directory and local file header filenames disagree".to_string(),
            ));
        }
        if lfh_flags != flag_bits
            || lfh_method != compression_method
            || lfh_crc != cd_crc
            || lfh_comp != compressed_size
            || lfh_uncomp != uncompressed_size
        {
            return Err(UpdateError::ZipRejected(
                "central directory and local file header metadata/CRC/sizes disagree".to_string(),
            ));
        }
        let lfh_extra = &archive[lfh_name_end..lfh_data_start];
        validate_zip_extra_fields(cd_extra, lfh_extra)?;

        // Stream-verify compressed payload bytes (STORED or raw DEFLATE) against
        // declared uncompressed_size, cumulative MAX_UNPACKED (160 MiB), and CRC-32.
        let payload = &archive[lfh_data_start..lfh_data_end];
        verify_zip_entry_payload(
            compression_method,
            payload,
            u64::from(uncompressed_size),
            cd_crc,
            &mut cumulative_unpacked,
        )?;

        lfh_spans.push((lfh, lfh_data_end));
        entries.push(ZipEntryMeta {
            filename,
            uncompressed_size: u64::from(uncompressed_size),
            compressed_size: u64::from(compressed_size),
            external_attr,
            flag_bits,
            compression_method,
        });
        cursor = next_cursor;
    }

    if cursor != cd_end {
        return Err(UpdateError::ZipRejected(
            "unexpected trailing bytes in ZIP central directory".to_string(),
        ));
    }

    // Enforce strict contiguous, disjoint LFH tiling over `[0, cd_start)` so
    // no unreferenced prepended/interleaved LFHs or overlapping payloads exist.
    lfh_spans.sort_unstable_by_key(|&(start, _)| start);
    let mut expected_pos = 0usize;
    for (start, end) in lfh_spans {
        if start != expected_pos {
            return Err(UpdateError::ZipRejected(
                "ZIP local file headers do not contiguously and disjointly tile [0, cd_start)"
                    .to_string(),
            ));
        }
        expected_pos = end;
    }
    if expected_pos != cd_start {
        return Err(UpdateError::ZipRejected(
            "unreferenced trailing bytes between last local file payload and central directory"
                .to_string(),
        ));
    }

    Ok(entries)
}

/// Parse and validate a complete release ZIP buffer against all size, structure,
/// path, permission, and 0.6.2/0.7.0 compatibility rules.
pub fn validate_release_zip(
    archive: &[u8],
    expected_version: &str,
) -> Result<ZipValidationSummary, UpdateError> {
    let entries = parse_zip_central_directory(archive)?;
    validate_zip_entries(&entries, expected_version)
}

// ---------------------------------------------------------------------------
// 7. Non-Blocking Release Check Schedule (`update_checks.py`, `CLOCK_MONOTONIC`)
// ---------------------------------------------------------------------------

/// Tracked release-check channels (`Sources/update_checks.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckChannel {
    Desktop,
    Monitor,
}

/// Deterministic release-check scheduler using exact integer nanoseconds from
/// `CLOCK_MONOTONIC` (never `std::time::Instant`).
#[derive(Debug)]
pub struct ReleaseCheckSchedule {
    interval_ns: MonotonicNs,
    last_checked: BTreeMap<CheckChannel, MonotonicNs>,
    failures: BTreeMap<CheckChannel, u32>,
    clock: std::sync::Arc<dyn Clock>,
}

impl Default for ReleaseCheckSchedule {
    fn default() -> Self {
        Self::new()
    }
}

impl ReleaseCheckSchedule {
    /// Construct a schedule backed by [`SystemMonotonicClock`] (`CLOCK_MONOTONIC`).
    pub fn new() -> Self {
        Self::with_clock(std::sync::Arc::new(SystemMonotonicClock::new()))
    }

    /// Construct a schedule backed by an injectable [`Clock`] for deterministic tests.
    pub fn with_clock(clock: std::sync::Arc<dyn Clock>) -> Self {
        Self {
            interval_ns: 0,
            last_checked: BTreeMap::new(),
            failures: BTreeMap::new(),
            clock,
        }
    }

    /// Configure check cadence in hours. Only `"0"`, `"6"`, `"24"`, `"168"` are accepted
    /// (`Sources/update_checks.py::Checks.configure`).
    pub fn configure_hours(&mut self, hours: &str) -> Result<(), UpdateError> {
        let h: u64 = match hours {
            "0" => 0,
            "6" => 6,
            "24" => 24,
            "168" => 168,
            _ => return Err(UpdateError::InvalidSchedule("不支持的检查频率")),
        };
        self.interval_ns = h * 3600 * NS_PER_SEC;
        Ok(())
    }

    /// Configured interval in exact integer nanoseconds (`0` means manual-only).
    pub fn interval_ns(&self) -> MonotonicNs {
        self.interval_ns
    }

    /// Monotonic timestamp when `channel` is next due, or `None` when automatic
    /// checks are disabled (`interval_ns == 0`).
    pub fn next_due_ns(&self, channel: CheckChannel) -> Option<MonotonicNs> {
        if self.interval_ns == 0 {
            return None;
        }
        let Some(&last) = self.last_checked.get(&channel) else {
            return Some(0);
        };
        let delay = match self.failures.get(&channel).copied().unwrap_or(0) {
            1 => FIRST_FAILURE_DELAY_NS,
            2 => SECOND_FAILURE_DELAY_NS,
            _ => self.interval_ns,
        };
        Some(last.saturating_add(delay))
    }

    /// Whether `channel` is currently due for a check at the current monotonic time.
    pub fn is_due(&self, channel: CheckChannel, manual: bool) -> bool {
        if manual {
            return true;
        }
        let Some(due) = self.next_due_ns(channel) else {
            return false;
        };
        self.clock.now_ns() >= due
    }

    /// Record completion of a check on `channel` (mirroring `update_checks.py::finished`).
    pub fn record_finished(&mut self, channel: CheckChannel, failed: bool, cancelled: bool) {
        let now = self.clock.now_ns();
        self.last_checked.insert(channel, now);
        if failed && !(channel == CheckChannel::Desktop && cancelled) {
            let count = self.failures.entry(channel).or_insert(0);
            *count = count.saturating_add(1);
        } else {
            self.failures.insert(channel, 0);
        }
    }

    /// Monotonic timestamp when `channel` last finished a check (`None` if never).
    pub fn last_checked_ns(&self, channel: CheckChannel) -> Option<MonotonicNs> {
        self.last_checked.get(&channel).copied()
    }

    /// Current consecutive failure count for `channel`.
    pub fn failure_count(&self, channel: CheckChannel) -> u32 {
        self.failures.get(&channel).copied().unwrap_or(0)
    }

    /// Milliseconds remaining until `channel` is next due (`None` if disabled).
    pub fn remaining_ms(&self, channel: CheckChannel) -> Option<u64> {
        let due = self.next_due_ns(channel)?;
        let now = self.clock.now_ns();
        Some(due.saturating_sub(now) / NS_PER_MS)
    }
}

// ---------------------------------------------------------------------------
// 7. Listener 1B (`InternalScope::Updater`) Hardened HTTP Updater Client (§2.1)
// ---------------------------------------------------------------------------

/// Verified Clash Monitor release archive downloaded exclusively through
/// Listener 1B (`InternalScope::Updater`), signature-checked via
/// `ssh-keygen -Y verify`, SHA-256 matched, and structurally validated.
#[derive(Debug, Clone)]
pub struct VerifiedMonitorRelease {
    pub version: String,
    pub sha256_hex: String,
    pub archive_bytes: Vec<u8>,
    pub summary: ZipValidationSummary,
}

/// Validate that `(host, path)` strictly targets one of the 5 exact updater
/// hosts (`UPDATER_EXACT_HOSTS`) with a clean ASCII origin-form path.
pub fn validate_updater_url(host: &str, path: &str) -> Result<String, UpdateError> {
    if !UPDATER_EXACT_HOSTS.contains(&host) {
        return Err(UpdateError::InvalidReleaseMetadata("发布源或网关异常"));
    }
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 8192
        || !path.is_ascii()
        || path.bytes().any(|b| b < 33)
    {
        return Err(UpdateError::InvalidReleaseMetadata("发布源或网关异常"));
    }
    Ok(format!("https://{host}{path}"))
}

fn is_valid_etag_token(etag: &str) -> bool {
    let bytes = etag.as_bytes();
    if bytes.len() < 3 || bytes.len() > 130 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return false;
    }
    bytes[1..bytes.len() - 1]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Fail-closed HTTP updater client routing EVERY metadata check and package
/// download strictly through Listener 1B (`127.0.0.1:<internal_port>`) using
/// `InternalScope::Updater` Basic Auth and sharing `Arc<Gate>` admission/revocation.
///
/// Direct internet access, ambient proxy env vars, automatic redirects, and
/// upstream ports `7893`/`17893` are unconditionally forbidden.
pub struct UpdaterHttpClient {
    internal_port: u16,
    gate: Arc<Gate>,
    client: Client,
}

impl fmt::Debug for UpdaterHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdaterHttpClient")
            .field("internal_port", &self.internal_port)
            .field("auth", &"[REDACTED]")
            .finish()
    }
}

impl UpdaterHttpClient {
    /// Construct a new updater client pinned strictly to Listener 1B's ephemeral
    /// loopback `internal_port` with the `InternalScope::Updater` session token.
    pub fn new(
        internal_port: u16,
        updater_token: &SessionSecret,
        gate: Arc<Gate>,
    ) -> Result<Self, UpdateError> {
        if internal_port == 0
            || internal_port == EXTERNAL_UPSTREAM_PORT
            || internal_port == MANAGED_UPSTREAM_PORT
        {
            return Err(UpdateError::InvalidReleaseMetadata("发布源或网关异常"));
        }
        let token_str = std::str::from_utf8(updater_token.expose_bytes())
            .map_err(|_| UpdateError::InvalidReleaseMetadata("发布源或网关异常"))?;
        if token_str.is_empty()
            || token_str.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(UpdateError::InvalidReleaseMetadata("发布源或网关异常"));
        }
        let proxy = Proxy::all(format!("http://127.0.0.1:{internal_port}"))
            .map_err(|_| UpdateError::InvalidReleaseMetadata("发布源或网关异常"))?
            .basic_auth("updater", token_str)
            .no_proxy(None);
        let client = Client::builder()
            .no_proxy()
            .proxy(proxy)
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(UPDATER_CONNECT_TIMEOUT_SECS))
            .build()
            .map_err(|e| UpdateError::Http(format!("client init failed: {e}")))?;
        Ok(Self {
            internal_port,
            gate,
            client,
        })
    }

    /// Ephemeral Listener 1B port this client is pinned to.
    pub const fn internal_port(&self) -> u16 {
        self.internal_port
    }

    fn ensure_active(&self, cancel: Option<&AtomicBool>) -> Result<(), UpdateError> {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(UpdateError::Cancelled);
        }
        if !self.gate.is_permitted_now() {
            return Err(UpdateError::GateBlocked);
        }
        Ok(())
    }

    async fn get_bounded(
        &self,
        host: &str,
        path: &str,
        max_bytes: usize,
        accept: Option<&str>,
        allow_github_redirect: bool,
        cancel: Option<&AtomicBool>,
    ) -> Result<(u16, Vec<u8>, Option<String>), UpdateError> {
        let mut cur_host = host.to_string();
        let mut cur_path = path.to_string();
        let mut redirected = false;
        let deadline_ns = monotonic_now_ns().saturating_add(UPDATER_DOWNLOAD_DEADLINE_NS);

        loop {
            self.ensure_active(cancel)?;
            let url = validate_updater_url(&cur_host, &cur_path)?;
            let mut req = self
                .client
                .get(&url)
                .header("Accept-Encoding", "identity")
                .header("User-Agent", "Clash-Monitor")
                .timeout(Duration::from_secs(UPDATER_REQUEST_TIMEOUT_SECS));
            if let Some(acc) = accept {
                req = req.header("Accept", acc);
            }
            let mut resp = req
                .send()
                .await
                .map_err(|e| UpdateError::Http(format!("request failed: {e}")))?;
            self.ensure_active(cancel)?;

            let status = resp.status().as_u16();
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            if allow_github_redirect
                && !redirected
                && cur_host == "github.com"
                && (status == 302 || status == 307)
            {
                let loc = location
                    .as_deref()
                    .ok_or(UpdateError::InvalidReleaseMetadata("发布包重定向地址异常"))?;
                let next_path = validate_github_asset_redirect(loc)?;
                cur_host = "release-assets.githubusercontent.com".to_string();
                cur_path = next_path;
                redirected = true;
                continue;
            }

            if status != 200 {
                return Ok((status, Vec::new(), location));
            }

            let expected_len = resp
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            if let Some(len) = expected_len {
                if len > max_bytes as u64 {
                    return Err(UpdateError::InvalidReleaseMetadata("发布文件过大"));
                }
            }

            let mut body = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| UpdateError::Http(format!("body read failed: {e}")))?
            {
                self.ensure_active(cancel)?;
                if monotonic_now_ns() > deadline_ns {
                    return Err(UpdateError::SubprocessTimeout("updater-download"));
                }
                if body.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(UpdateError::InvalidReleaseMetadata("发布文件超出大小限制"));
                }
                body.extend_from_slice(&chunk);
            }
            if body.is_empty() {
                return Err(UpdateError::InvalidReleaseMetadata("下载不完整"));
            }
            if let Some(len) = expected_len {
                if len > 0 && body.len() as u64 != len {
                    return Err(UpdateError::InvalidReleaseMetadata("下载不完整"));
                }
            }
            return Ok((status, body, location));
        }
    }

    /// Query GitHub for the latest stable Clash Monitor release through Listener 1B
    /// (`desktop_update.py::monitor_release` parity).
    pub async fn check_monitor_latest(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<String>, UpdateError> {
        let stable_path = format!("/repos/{REPO}/releases/latest");
        let (status, body, _) = self
            .get_bounded(
                "api.github.com",
                &stable_path,
                MAX_RELEASE_JSON_BYTES,
                Some("application/vnd.github+json"),
                false,
                cancel,
            )
            .await?;
        if status == 200 {
            return validate_monitor_release_json(&body).map(Some);
        }
        if status != 404 {
            return Err(UpdateError::Http(format!("GitHub HTTP {status}")));
        }

        // Mirror `desktop_update.py::monitor_release`: 404 on `/releases/latest` is
        // valid only when the repo has 0 releases or only a single prerelease.
        let releases_path = format!("/repos/{REPO}/releases?per_page=1");
        let (rel_status, rel_body, _) = self
            .get_bounded(
                "api.github.com",
                &releases_path,
                MAX_RELEASE_JSON_BYTES,
                Some("application/vnd.github+json"),
                false,
                cancel,
            )
            .await?;
        if rel_status != 200 {
            return Err(UpdateError::Http(format!("GitHub HTTP {rel_status}")));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&rel_body)
            .map_err(|_| UpdateError::InvalidReleaseMetadata("GitHub 发布信息无法核实"))?;
        let Some(arr) = parsed.as_array() else {
            return Err(UpdateError::InvalidReleaseMetadata("GitHub 发布信息无法核实"));
        };
        if arr.is_empty()
            || (arr.len() == 1
                && arr[0]
                    .as_object()
                    .and_then(|o| o.get("prerelease"))
                    .and_then(|v| v.as_bool())
                    == Some(true))
        {
            return Ok(None);
        }
        Err(UpdateError::InvalidReleaseMetadata("GitHub 发布信息无法核实"))
    }

    async fn download_monitor_with_signers(
        &self,
        version: &str,
        signers: &[u8],
        cancel: Option<&AtomicBool>,
    ) -> Result<(String, Vec<u8>), UpdateError> {
        parse_semver(version)?;
        let prefix = format!("/{REPO}/releases/download/v{version}/");
        let archive_name = format!("Clash-Monitor-{version}-macOS-arm64.zip");

        let (m_status, manifest_bytes, _) = self
            .get_bounded(
                "github.com",
                &format!("{prefix}SHA256SUMS.txt"),
                MAX_MANIFEST_BYTES,
                None,
                true,
                cancel,
            )
            .await?;
        if m_status != 200 {
            return Err(UpdateError::Http(format!("manifest HTTP {m_status}")));
        }

        let (s_status, sig_bytes, _) = self
            .get_bounded(
                "github.com",
                &format!("{prefix}SHA256SUMS.txt.sig"),
                MAX_SIGNATURE_BYTES,
                None,
                true,
                cancel,
            )
            .await?;
        if s_status != 200 {
            return Err(UpdateError::Http(format!("signature HTTP {s_status}")));
        }

        let expected_digest =
            verify_manifest_sig(&manifest_bytes, &sig_bytes, &archive_name, signers)?;

        let (a_status, archive_bytes, _) = self
            .get_bounded(
                "github.com",
                &format!("{prefix}{archive_name}"),
                MAX_ARCHIVE,
                None,
                true,
                cancel,
            )
            .await?;
        if a_status != 200 {
            return Err(UpdateError::Http(format!("archive HTTP {a_status}")));
        }

        let actual_digest = encode_hex_lower(&Sha256::digest(&archive_bytes));
        if actual_digest != expected_digest {
            return Err(UpdateError::ManifestFormat("下载包与签名清单不一致"));
        }
        self.ensure_active(cancel)?;
        Ok((actual_digest, archive_bytes))
    }

    /// Download, verify detached SSH signature (`SHA256SUMS.txt` + `.sig`), and
    /// match archive SHA-256 against caller-provided `signers` (`delivery.py::monitor`).
    pub async fn download_monitor_release(
        &self,
        version: &str,
        signers: &[u8],
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, UpdateError> {
        let (_, archive_bytes) = self
            .download_monitor_with_signers(version, signers, cancel)
            .await?;
        Ok(archive_bytes)
    }

    /// Download, verify detached SSH signature (`SHA256SUMS.txt` + `.sig`), match
    /// archive SHA-256, and structurally validate the release ZIP through Listener 1B
    /// (`delivery.py::monitor` parity).
    pub async fn download_and_verify_monitor(
        &self,
        version: &str,
        cancel: Option<&AtomicBool>,
    ) -> Result<VerifiedMonitorRelease, UpdateError> {
        let (actual_digest, archive_bytes) = self
            .download_monitor_with_signers(version, BUNDLED_RELEASE_SIGNERS, cancel)
            .await?;
        let summary = validate_release_zip(&archive_bytes, version)?;
        Ok(VerifiedMonitorRelease {
            version: version.to_string(),
            sha256_hex: actual_digest,
            archive_bytes,
            summary,
        })
    }

    /// Query Anthropic's official Claude Desktop redirect endpoint through Listener 1B
    /// (`desktop_update.py::latest` parity).
    pub async fn check_claude_desktop_latest(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<(String, String), UpdateError> {
        self.ensure_active(cancel)?;
        let url = validate_updater_url("api.anthropic.com", DESKTOP_FEED_PATH)?;
        let resp = self
            .client
            .get(&url)
            .header("Accept-Encoding", "identity")
            .header("User-Agent", "Clash-Monitor")
            .timeout(Duration::from_secs(UPDATER_REQUEST_TIMEOUT_SECS))
            .send()
            .await
            .map_err(|e| UpdateError::Http(format!("desktop feed failed: {e}")))?;
        self.ensure_active(cancel)?;
        let status = resp.status().as_u16();
        if status != 302 && status != 307 {
            return Err(UpdateError::Http(format!("desktop feed HTTP {status}")));
        }
        let loc = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or(UpdateError::InvalidReleaseMetadata(
                "官方返回的下载地址未通过校验",
            ))?;
        validate_claude_desktop_redirect(loc)
    }

    /// Stream a validated Claude Desktop archive from `downloads.claude.ai` through
    /// Listener 1B into a newly-created `0o600` (`O_CREAT|O_EXCL|O_NOFOLLOW`) file
    /// with bounded size, `identity` encoding enforcement, and single ETag resume
    /// retry (`desktop_update.py::fetch` parity).
    pub async fn download_claude_desktop_archive(
        &self,
        cdn_path: &str,
        dest_archive: &Path,
        cancel: Option<&AtomicBool>,
    ) -> Result<u64, UpdateError> {
        let full_url = format!("https://downloads.claude.ai{cdn_path}");
        validate_claude_desktop_redirect(&full_url)?;
        let url = validate_updater_url("downloads.claude.ai", cdn_path)?;

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(dest_archive)
            .map_err(|source| UpdateError::Io {
                context: "create staged desktop archive",
                source,
            })?;
        fs::set_permissions(dest_archive, fs::Permissions::from_mode(0o600)).map_err(|source| {
            UpdateError::Io {
                context: "chmod staged desktop archive",
                source,
            }
        })?;

        let deadline_ns = monotonic_now_ns().saturating_add(DESKTOP_DOWNLOAD_DEADLINE_NS);
        let mut copied: u64 = 0;
        let mut total: Option<u64> = None;
        let mut etag: Option<String> = None;

        for attempt in 0..2 {
            self.ensure_active(cancel)?;
            let mut req = self
                .client
                .get(&url)
                .header("Accept-Encoding", "identity")
                .header("User-Agent", "Clash-Monitor");
            if copied > 0 {
                if let Some(ref tag) = etag {
                    req = req
                        .header("Range", format!("bytes={copied}-"))
                        .header("If-Range", tag.as_str());
                }
            }
            let send_res = req.send().await;
            let mut resp = match send_res {
                Ok(r) => r,
                Err(e) => {
                    if attempt == 0 {
                        if !etag.as_deref().is_some_and(is_valid_etag_token) {
                            copied = 0;
                            let _ = file.seek(SeekFrom::Start(0));
                            let _ = file.set_len(0);
                        }
                        continue;
                    }
                    return Err(UpdateError::Http(format!("desktop download failed: {e}")));
                }
            };
            self.ensure_active(cancel)?;

            let encoding = resp
                .headers()
                .get(reqwest::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("identity");
            let content_len = resp
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|&n| n > 0 && n <= DESKTOP_ARCHIVE_LIMIT);
            let Some(resp_len) = content_len else {
                return Err(UpdateError::InvalidReleaseMetadata("安装包大小或编码异常"));
            };
            if encoding != "identity" {
                return Err(UpdateError::InvalidReleaseMetadata("安装包大小或编码异常"));
            }

            let status = resp.status().as_u16();
            if copied > 0 {
                let expected_total = total.unwrap_or(0);
                let resp_etag = resp
                    .headers()
                    .get(reqwest::header::ETAG)
                    .and_then(|v| v.to_str().ok());
                let resp_range = resp
                    .headers()
                    .get(reqwest::header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok());
                let expected_range = format!(
                    "bytes {copied}-{}/{expected_total}",
                    expected_total.saturating_sub(1)
                );
                if status != 206
                    || resp_len != expected_total.saturating_sub(copied)
                    || resp_etag != etag.as_deref()
                    || resp_range != Some(expected_range.as_str())
                {
                    return Err(UpdateError::InvalidReleaseMetadata(
                        "续传数据与原安装包不一致，已停止",
                    ));
                }
            } else if status == 200 {
                total = Some(resp_len);
                etag = resp
                    .headers()
                    .get(reqwest::header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
            } else {
                return Err(UpdateError::Http(format!("desktop CDN HTTP {status}")));
            }

            let target_total = total.unwrap_or(resp_len);
            let mut stream_interrupted = false;
            while copied < target_total {
                self.ensure_active(cancel)?;
                if monotonic_now_ns() > deadline_ns {
                    return Err(UpdateError::SubprocessTimeout("desktop-download"));
                }
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if copied.saturating_add(chunk.len() as u64) > target_total {
                            return Err(UpdateError::InvalidReleaseMetadata("安装包大小或编码异常"));
                        }
                        file.write_all(&chunk).map_err(|source| UpdateError::Io {
                            context: "write desktop archive chunk",
                            source,
                        })?;
                        copied += chunk.len() as u64;
                    }
                    Ok(None) => {
                        stream_interrupted = true;
                        break;
                    }
                    Err(_) => {
                        stream_interrupted = true;
                        break;
                    }
                }
            }
            if !stream_interrupted && copied == target_total {
                file.flush().map_err(|source| UpdateError::Io {
                    context: "flush desktop archive",
                    source,
                })?;
                file.sync_all().map_err(|source| UpdateError::Io {
                    context: "fsync desktop archive",
                    source,
                })?;
                return Ok(copied);
            }
            if attempt == 1 {
                return Err(UpdateError::Http("下载中断，重试后仍无法完成".to_string()));
            }
            if !etag.as_deref().is_some_and(is_valid_etag_token) {
                copied = 0;
                file.seek(SeekFrom::Start(0)).map_err(|source| UpdateError::Io {
                    context: "rewind desktop archive",
                    source,
                })?;
                file.set_len(0).map_err(|source| UpdateError::Io {
                    context: "truncate desktop archive",
                    source,
                })?;
            }
        }
        Err(UpdateError::Http("下载中断，重试后仍无法完成".to_string()))
    }

    /// Query GitHub for the latest Santa release through Listener 1B
    /// (`delivery.py::santa_latest` parity).
    pub async fn check_santa_latest(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, UpdateError> {
        let path = format!("/repos/{SANTA_REPO}/releases/latest");
        let (status, body, _) = self
            .get_bounded(
                "api.github.com",
                &path,
                MAX_RELEASE_JSON_BYTES,
                Some("application/vnd.github+json"),
                false,
                cancel,
            )
            .await?;
        if status != 200 {
            return Err(UpdateError::Http(format!("Santa GitHub HTTP {status}")));
        }
        validate_santa_release_json(&body)
    }

    /// Download and strictly verify the pinned Santa package (`SANTA_PIN` /
    /// `SANTA_SIZE` / `SANTA_HASH` + `pkgutil` + `spctl`) through Listener 1B
    /// (`delivery.py::santa_package` parity).
    pub async fn download_and_verify_santa(
        &self,
        support_dir: &Path,
        cancel: Option<&AtomicBool>,
    ) -> Result<PathBuf, UpdateError> {
        let path = format!("/{SANTA_REPO}/releases/download/{SANTA_PIN}/{SANTA_FILE}");
        let (status, bytes, _) = self
            .get_bounded(
                "github.com",
                &path,
                SANTA_SIZE as usize,
                None,
                true,
                cancel,
            )
            .await?;
        if status != 200 {
            return Err(UpdateError::Http(format!("Santa package HTTP {status}")));
        }
        if bytes.len() as u64 != SANTA_SIZE {
            return Err(UpdateError::SantaIntegrity("Santa 安装包与受信版本不一致"));
        }
        if encode_hex_lower(&Sha256::digest(&bytes)) != SANTA_HASH {
            return Err(UpdateError::SantaIntegrity("Santa 安装包与受信版本不一致"));
        }
        self.ensure_active(cancel)?;

        let tmp_dir = support_dir.join(format!(".santa-stage-{}", random_hex_16()?));
        DirBuilder::new()
            .mode(0o700)
            .create(&tmp_dir)
            .map_err(|source| UpdateError::Io {
                context: "create santa stage dir",
                source,
            })?;
        let staged = tmp_dir.join(SANTA_FILE);
        let write_res = (|| -> Result<(), UpdateError> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(&staged)
                .map_err(|source| UpdateError::Io {
                    context: "create staged santa pkg",
                    source,
                })?;
            f.write_all(&bytes).map_err(|source| UpdateError::Io {
                context: "write staged santa pkg",
                source,
            })?;
            f.sync_all().map_err(|source| UpdateError::Io {
                context: "fsync staged santa pkg",
                source,
            })?;
            verify_santa_pkg(&staged)?;
            self.ensure_active(cancel)?;

            let dest = support_dir.join(SANTA_FILE);
            if let Ok(meta) = fs::symlink_metadata(&dest) {
                if !meta.file_type().is_file() || meta.len() != SANTA_SIZE {
                    return Err(UpdateError::SantaIntegrity("现有同名文件已保留，无法替换"));
                }
                let existing = fs::read(&dest).map_err(|source| UpdateError::Io {
                    context: "read existing santa pkg",
                    source,
                })?;
                if encode_hex_lower(&Sha256::digest(&existing)) != SANTA_HASH {
                    return Err(UpdateError::SantaIntegrity("现有同名文件已保留，无法替换"));
                }
            }
            fs::rename(&staged, &dest).map_err(|source| UpdateError::Io {
                context: "install verified santa pkg",
                source,
            })?;
            Ok(())
        })();
        let _ = fs::remove_dir_all(&tmp_dir);
        write_res?;
        Ok(support_dir.join(SANTA_FILE))
    }

    /// Download, verify (`verify_santa_pkg`), and atomically stage the pinned Santa
    /// installer package (`santa-2026.11.pkg`) inside `support_dir`.
    pub async fn download_and_stage_santa(
        &self,
        support_dir: &Path,
        cancel: Option<&AtomicBool>,
    ) -> Result<PathBuf, UpdateError> {
        self.download_and_verify_santa(support_dir, cancel).await
    }
}

// ---------------------------------------------------------------------------
// 8. Claude Desktop Update Lifecycle (`Sources/desktop_update.py`)
// ---------------------------------------------------------------------------

/// Persisted `release.json` receipt stored alongside `Claude.zip` in each
/// `DesktopUpdates/{current,pending,previous}` slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopReceipt {
    pub version: String,
    pub sha256: String,
    #[serde(rename = "rollbackFrom", default, skip_serializing_if = "Option::is_none")]
    pub rollback_from: Option<String>,
}

/// Summary of the `DesktopUpdates` slot state (`desktop_update.py::Updater.run`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DesktopSlotSummary {
    pub original: Option<String>,
    pub cached: Option<String>,
    pub previous: Option<String>,
    pub rollback_pending: bool,
}

/// Pluggable verifier for an unpacked `Claude.app` bundle inside a staging folder.
pub trait DesktopBundleVerifier: Send + Sync {
    fn verify_release(&self, folder: &Path, expected_version: &str) -> Result<(), UpdateError>;
}

/// Production macOS Claude Desktop verifier (`Info.plist`, Anthropic Developer ID
/// `Q6L2SF6YDW` deep `codesign`, `lipo -verify_arch arm64`, `spctl --assess`).
#[derive(Debug, Default, Clone, Copy)]
pub struct MacosDesktopVerifier;

fn is_hex_64_lower(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sha256_file_nofollow(path: &Path, max_bytes: u64) -> Result<String, UpdateError> {
    let digest = sha256_regular_nofollow(path, max_bytes)?;
    Ok(encode_hex_lower(&digest))
}

fn desktop_app_version(app: &Path) -> Result<String, UpdateError> {
    let (app_dir, _) = open_dir_nofollow(app).map_err(|_| {
        UpdateError::DesktopUpdate("应用版本信息路径异常".to_string())
    })?;
    drop(app_dir);
    let contents = app.join("Contents");
    let (contents_dir, _) = open_dir_nofollow(&contents).map_err(|_| {
        UpdateError::DesktopUpdate("应用版本信息路径异常".to_string())
    })?;
    drop(contents_dir);
    let info_path = contents.join("Info.plist");
    let values = crate::setup::read_info_plist_strings(&info_path).map_err(|_| {
        UpdateError::DesktopUpdate("应用版本信息路径异常".to_string())
    })?;
    if values.get("CFBundleIdentifier").map(String::as_str) != Some(CLAUDE_DESKTOP_BUNDLE_ID)
        || values.get("CFBundleExecutable").map(String::as_str) != Some("Claude")
    {
        return Err(UpdateError::DesktopUpdate(
            "下载的应用不是 Claude Desktop".to_string(),
        ));
    }
    let ver = values
        .get("CFBundleShortVersionString")
        .ok_or_else(|| UpdateError::InvalidVersion(String::new()))?;
    parse_semver(ver)?;
    Ok(ver.clone())
}

impl DesktopBundleVerifier for MacosDesktopVerifier {
    fn verify_release(&self, folder: &Path, expected_version: &str) -> Result<(), UpdateError> {
        let app = folder.join("Claude.app");
        let actual_ver = desktop_app_version(&app)?;
        if actual_ver != expected_version {
            return Err(UpdateError::DesktopUpdate(
                "安装包版本与官方发布版本不一致".to_string(),
            ));
        }
        let main_bin = app.join("Contents/MacOS/Claude");
        let (_, pre_meta) = open_regular_nofollow(&main_bin).map_err(|_| {
            UpdateError::DesktopUpdate("Claude Desktop 主程序路径异常".to_string())
        })?;
        let pre_stamp = FileStamp::from_meta(&pre_meta);

        let app_arg = safe_tool_path(&app)?;
        let req = format!(
            "anchor apple generic and certificate leaf[subject.OU] = \"{CLAUDE_DESKTOP_TEAM_ID}\" and identifier \"{CLAUDE_DESKTOP_BUNDLE_ID}\""
        );
        let req_arg = format!("-R={req}");
        let cs = run_cmd_monotonic(
            "/usr/bin/codesign",
            &[
                "--verify".as_ref(),
                "--strict".as_ref(),
                "--deep".as_ref(),
                req_arg.as_ref(),
                app_arg.as_os_str(),
            ],
            "/usr/bin:/bin",
            None,
            20 * NS_PER_SEC,
        )?;
        if !cs.success {
            return Err(UpdateError::DesktopUpdate(
                "Anthropic 开发团队、应用标识或完整签名验证失败".to_string(),
            ));
        }
        let (_, post_meta) = open_regular_nofollow(&main_bin).map_err(|_| {
            UpdateError::DesktopUpdate("Claude Desktop 验证期间发生更新，已拒绝启动".to_string())
        })?;
        if FileStamp::from_meta(&post_meta) != pre_stamp {
            return Err(UpdateError::DesktopUpdate(
                "Claude Desktop 验证期间发生更新，已拒绝启动".to_string(),
            ));
        }

        let bin_arg = safe_tool_path(&main_bin)?;
        let lipo = run_cmd_monotonic(
            "/usr/bin/lipo",
            &[bin_arg.as_os_str(), "-verify_arch".as_ref(), "arm64".as_ref()],
            "/usr/bin:/bin",
            None,
            10 * NS_PER_SEC,
        )?;
        if !lipo.success {
            return Err(UpdateError::DesktopUpdate(
                "此版本不支持 Apple 芯片".to_string(),
            ));
        }

        let spctl = run_cmd_monotonic(
            "/usr/sbin/spctl",
            &[
                "--assess".as_ref(),
                "--type".as_ref(),
                "execute".as_ref(),
                app_arg.as_os_str(),
            ],
            "/usr/bin:/bin:/usr/sbin",
            None,
            15 * NS_PER_SEC,
        )?;
        if !spctl.success {
            return Err(UpdateError::DesktopUpdate(
                "macOS 未通过此版本的安全评估，已保留原版".to_string(),
            ));
        }

        Ok(())
    }
}

/// Exclusive non-blocking `flock` guard on `DesktopUpdates` (`O_DIRECTORY | O_NOFOLLOW`).
#[derive(Debug)]
pub struct DesktopStorageLock {
    _file: File,
}

/// Ensure `<support>/DesktopUpdates` exists as a private `0o700` non-symlink
/// directory owned by the current non-root user (`desktop_update.py::storage`).
pub fn desktop_storage(support: &Path) -> Result<PathBuf, UpdateError> {
    let my_uid = unsafe { libc::getuid() };
    let my_euid = unsafe { libc::geteuid() };
    if my_uid == 0 || my_euid != my_uid {
        return Err(UpdateError::DesktopUpdate(
            "更新目录权限或路径异常".to_string(),
        ));
    }
    let (_, support_meta) = open_dir_nofollow(support).map_err(|_| {
        UpdateError::DesktopUpdate("更新目录权限或路径异常".to_string())
    })?;
    if support_meta.uid() != my_uid {
        return Err(UpdateError::DesktopUpdate(
            "更新目录权限或路径异常".to_string(),
        ));
    }

    let root = support.join("DesktopUpdates");
    match DirBuilder::new().mode(0o700).create(&root) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(source) => {
            return Err(UpdateError::Io {
                context: "create DesktopUpdates directory",
                source,
            })
        }
    }

    let (_, meta) = open_dir_nofollow(&root).map_err(|_| {
        UpdateError::DesktopUpdate("更新目录权限或路径异常".to_string())
    })?;
    if meta.uid() != my_uid || (meta.mode() & 0o077) != 0 {
        return Err(UpdateError::DesktopUpdate(
            "更新目录权限或路径异常".to_string(),
        ));
    }
    Ok(root)
}

/// Acquire an exclusive non-blocking `flock(LOCK_EX | LOCK_NB)` on `DesktopUpdates`.
pub fn lock_desktop_storage(root: &Path) -> Result<DesktopStorageLock, UpdateError> {
    let (file, meta) = open_dir_nofollow(root).map_err(|_| {
        UpdateError::DesktopUpdate("更新目录权限或路径异常".to_string())
    })?;
    let my_uid = unsafe { libc::getuid() };
    if my_uid == 0 || meta.uid() != my_uid || (meta.mode() & 0o077) != 0 {
        return Err(UpdateError::DesktopUpdate(
            "更新目录权限或路径异常".to_string(),
        ));
    }
    // SAFETY: `file` is a valid open directory FD for `root`.
    // Retry briefly on transient `EINTR`/`EWOULDBLOCK` (which can occur across a
    // ~1–5ms window when another thread in the same multi-threaded daemon calls
    // `fork()`+`execve()` with `O_CLOEXEC` while a previous `DesktopStorageLock`
    // is being released).
    for attempt in 0..20 {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(DesktopStorageLock { _file: file });
        }
        let err = io::Error::last_os_error();
        let transient = matches!(err.raw_os_error(), Some(libc::EINTR | libc::EWOULDBLOCK));
        if !transient || attempt == 19 {
            return Err(UpdateError::Io {
                context: "flock DesktopUpdates",
                source: err,
            });
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    unreachable!()
}

/// Read and strictly validate a `DesktopUpdates/{current,pending,previous}` slot
/// (`desktop_update.py::receipt`).
pub fn read_desktop_receipt(
    root: &Path,
    slot: &str,
    for_download: bool,
) -> Result<Option<DesktopReceipt>, UpdateError> {
    if !matches!(slot, "current" | "pending" | "previous") {
        return Err(UpdateError::DesktopUpdate("未知的更新位置".to_string()));
    }
    let slot_dir = root.join(slot);
    match fs::symlink_metadata(&slot_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(UpdateError::DesktopUpdate(
                    "更新目录含异常路径，未覆盖".to_string(),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(UpdateError::Io {
                context: "lstat desktop slot",
                source,
            })
        }
    }

    let my_uid = unsafe { libc::getuid() };
    let (_, dir_meta) = open_dir_nofollow(&slot_dir).map_err(|_| {
        UpdateError::DesktopUpdate("更新目录含异常路径，未覆盖".to_string())
    })?;
    if dir_meta.uid() != my_uid || (dir_meta.mode() & 0o077) != 0 {
        return Err(UpdateError::DesktopUpdate(
            "更新目录含异常路径，未覆盖".to_string(),
        ));
    }

    for entry in fs::read_dir(&slot_dir).map_err(|source| UpdateError::Io {
        context: "read desktop slot entries",
        source,
    })? {
        let entry = entry.map_err(|source| UpdateError::Io {
            context: "iterate desktop slot entries",
            source,
        })?;
        let name = entry.file_name();
        let name_str = name.to_str();
        if !matches!(name_str, Some("release.json" | "Claude.zip")) {
            return Err(UpdateError::DesktopUpdate(
                "更新目录含异常路径，未覆盖".to_string(),
            ));
        }
        let item_meta = fs::symlink_metadata(entry.path()).map_err(|source| UpdateError::Io {
            context: "lstat desktop slot item",
            source,
        })?;
        if item_meta.file_type().is_symlink() || !item_meta.file_type().is_file() {
            return Err(UpdateError::DesktopUpdate(
                "更新目录含异常路径，未覆盖".to_string(),
            ));
        }
    }

    let parse_slot = || -> Result<DesktopReceipt, UpdateError> {
        let release_path = slot_dir.join("release.json");
        let archive_path = slot_dir.join("Claude.zip");
        let (mut rel_file, rel_meta) = open_regular_nofollow(&release_path)?;
        if rel_meta.len() == 0 || rel_meta.len() > DESKTOP_RECEIPT_MAX_BYTES {
            return Err(UpdateError::DesktopUpdate(
                "更新记录无效，请重新下载".to_string(),
            ));
        }
        let (_, arch_meta) = open_regular_nofollow(&archive_path)?;
        if arch_meta.len() == 0 || arch_meta.len() > DESKTOP_ARCHIVE_LIMIT {
            return Err(UpdateError::DesktopUpdate(
                "更新记录无效，请重新下载".to_string(),
            ));
        }
        let raw = read_bounded(&mut rel_file, DESKTOP_RECEIPT_MAX_BYTES as usize).map_err(
            |source| UpdateError::Io {
                context: "read release.json",
                source,
            },
        )?;
        let saved: DesktopReceipt = serde_json::from_slice(&raw).map_err(|_| {
            UpdateError::DesktopUpdate("更新记录无效，请重新下载".to_string())
        })?;
        parse_semver(&saved.version)?;
        if !is_hex_64_lower(&saved.sha256) {
            return Err(UpdateError::DesktopUpdate(
                "更新记录无效，请重新下载".to_string(),
            ));
        }
        if let Some(ref rf) = saved.rollback_from {
            if !is_hex_64_lower(rf) {
                return Err(UpdateError::DesktopUpdate(
                    "更新记录无效，请重新下载".to_string(),
                ));
            }
        }
        Ok(saved)
    };

    match parse_slot() {
        Ok(saved) => Ok(Some(saved)),
        Err(_) if for_download => Ok(None),
        Err(_) => Err(UpdateError::DesktopUpdate(
            "更新记录无效，请重新下载".to_string(),
        )),
    }
}

/// Return `true` iff `pending` is a rollback request matching `current.sha256`
/// and identical `(version, sha256)` to the `previous` slot (`desktop_update.py::requested_rollback`).
pub fn requested_desktop_rollback(
    root: &Path,
    current: Option<&DesktopReceipt>,
    pending: Option<&DesktopReceipt>,
) -> bool {
    let (Some(cur), Some(pend)) = (current, pending) else {
        return false;
    };
    let Some(ref rf) = pend.rollback_from else {
        return false;
    };
    if rf != &cur.sha256 {
        return false;
    }
    matches!(
        read_desktop_receipt(root, "previous", false),
        Ok(Some(prev))
            if prev.rollback_from.is_none()
                && prev.version == pend.version
                && prev.sha256 == pend.sha256
    )
}

/// Inspect `DesktopUpdates` slots and optional installed `Claude.app` bundle
/// (`desktop_update.py::Updater.run` summary).
pub fn inspect_desktop_slots(
    support: &Path,
    installed_app: Option<&Path>,
) -> Result<DesktopSlotSummary, UpdateError> {
    let root = desktop_storage(support)?;
    let current = read_desktop_receipt(&root, "current", true)?;
    let pending = read_desktop_receipt(&root, "pending", true)?;
    let previous = read_desktop_receipt(&root, "previous", false)?;

    let mut original = match installed_app {
        Some(app) => Some(desktop_app_version(app)?),
        None => None,
    };
    if original.is_none() {
        if let Some(ref cur) = current {
            if let Ok(actual) =
                sha256_file_nofollow(&root.join("current/Claude.zip"), DESKTOP_ARCHIVE_LIMIT)
            {
                if actual == cur.sha256 {
                    original = Some(cur.version.clone());
                }
            }
        }
    }

    let rollback_pending =
        requested_desktop_rollback(&root, current.as_ref(), pending.as_ref());
    Ok(DesktopSlotSummary {
        original,
        cached: pending.map(|r| r.version),
        previous: previous.map(|r| r.version),
        rollback_pending,
    })
}

fn inflate_stream_to_writer<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    method: u16,
    compressed_len: u64,
    expected_uncompressed: u64,
    expected_crc32: u32,
    cumulative_unpacked: &mut u64,
    max_unpacked: u64,
) -> Result<(), UpdateError> {
    match method {
        0 => {
            if compressed_len != expected_uncompressed {
                return Err(UpdateError::ZipRejected(
                    "STORED payload length mismatches declared uncompressed_size".to_string(),
                ));
            }
            let next_total = cumulative_unpacked
                .checked_add(expected_uncompressed)
                .ok_or_else(|| {
                    UpdateError::ZipRejected("unpacked size arithmetic overflow".to_string())
                })?;
            if next_total > max_unpacked {
                return Err(UpdateError::ZipRejected(format!(
                    "actual unpacked size {next_total} exceeds limit ({max_unpacked})"
                )));
            }
            let mut remaining = compressed_len;
            let mut buf = [0u8; 64 * 1024];
            let mut running_crc: libc::c_ulong = 0;
            while remaining > 0 {
                let want = (remaining as usize).min(buf.len());
                reader.read_exact(&mut buf[..want]).map_err(|source| {
                    UpdateError::Io {
                        context: "read STORED zip entry",
                        source,
                    }
                })?;
                writer.write_all(&buf[..want]).map_err(|source| {
                    UpdateError::Io {
                        context: "write STORED zip entry",
                        source,
                    }
                })?;
                // SAFETY: `buf[..want]` was just initialized by `read_exact`.
                running_crc = unsafe { crc32(running_crc, buf.as_ptr(), want as libc::c_uint) };
                remaining -= want as u64;
            }
            let actual_crc = running_crc as u32;
            if actual_crc != expected_crc32 {
                return Err(UpdateError::ZipRejected(format!(
                    "STORED entry CRC-32 mismatch (got {actual_crc:#010x}, expected {expected_crc32:#010x})"
                )));
            }
            *cumulative_unpacked = next_total;
            Ok(())
        }
        8 => {
            let mut strm = Box::new(unsafe { std::mem::zeroed::<ZStream>() });
            let init_rc = unsafe {
                inflateInit2_(
                    &mut *strm,
                    -15,
                    ZLIB_ABI_VERSION.as_ptr() as *const libc::c_char,
                    std::mem::size_of::<ZStream>() as libc::c_int,
                )
            };
            if init_rc != Z_OK {
                return Err(UpdateError::ZipRejected(format!(
                    "libz inflateInit2_ failed with code {init_rc}"
                )));
            }
            let mut guard = InflateGuard(strm);
            let mut in_buf = [0u8; 64 * 1024];
            let mut in_pos = 0usize;
            let mut in_len = 0usize;
            let mut remaining = compressed_len;
            let mut out_buf = [0u8; 64 * 1024];
            let mut entry_out: u64 = 0;
            let mut running_crc: libc::c_ulong = 0;

            loop {
                if guard.0.avail_in == 0 {
                    if in_pos < in_len {
                        guard.0.next_in = in_buf[in_pos..in_len].as_ptr();
                        guard.0.avail_in = (in_len - in_pos) as libc::c_uint;
                        in_pos = in_len;
                    } else if remaining > 0 {
                        let want = (remaining as usize).min(in_buf.len());
                        reader.read_exact(&mut in_buf[..want]).map_err(|source| {
                            UpdateError::Io {
                                context: "read DEFLATE zip entry",
                                source,
                            }
                        })?;
                        remaining -= want as u64;
                        in_pos = want;
                        in_len = want;
                        guard.0.next_in = in_buf.as_ptr();
                        guard.0.avail_in = want as libc::c_uint;
                    }
                }

                guard.0.next_out = out_buf.as_mut_ptr();
                guard.0.avail_out = out_buf.len() as libc::c_uint;
                let rc = unsafe { inflate(&mut *guard.0, Z_NO_FLUSH) };
                let produced = out_buf.len() - (guard.0.avail_out as usize);
                if produced > 0 {
                    entry_out = entry_out.checked_add(produced as u64).ok_or_else(|| {
                        UpdateError::ZipRejected("deflate output size overflow".to_string())
                    })?;
                    *cumulative_unpacked = cumulative_unpacked
                        .checked_add(produced as u64)
                        .ok_or_else(|| {
                            UpdateError::ZipRejected("cumulative unpacked overflow".to_string())
                        })?;
                    if entry_out > expected_uncompressed {
                        return Err(UpdateError::ZipRejected(
                            "DEFLATE stream exceeded declared uncompressed_size".to_string(),
                        ));
                    }
                    if *cumulative_unpacked > max_unpacked {
                        return Err(UpdateError::ZipRejected(format!(
                            "actual decompressed size exceeds limit ({max_unpacked})"
                        )));
                    }
                    writer.write_all(&out_buf[..produced]).map_err(|source| {
                        UpdateError::Io {
                            context: "write DEFLATE zip entry",
                            source,
                        }
                    })?;
                    running_crc = unsafe {
                        crc32(running_crc, out_buf.as_ptr(), produced as libc::c_uint)
                    };
                }

                match rc {
                    Z_STREAM_END => break,
                    Z_OK => {
                        if produced == 0 && guard.0.avail_in == 0 && remaining == 0 {
                            return Err(UpdateError::ZipRejected(
                                "truncated DEFLATE stream before end-of-block".to_string(),
                            ));
                        }
                    }
                    other => {
                        return Err(UpdateError::ZipRejected(format!(
                            "corrupt DEFLATE stream (zlib rc={other})"
                        )));
                    }
                }
            }

            if guard.0.avail_in != 0 || remaining != 0 {
                return Err(UpdateError::ZipRejected(
                    "trailing unconsumed bytes in DEFLATE entry".to_string(),
                ));
            }
            if entry_out != expected_uncompressed {
                return Err(UpdateError::ZipRejected(format!(
                    "DEFLATE output length {entry_out} != declared uncompressed_size {expected_uncompressed}"
                )));
            }
            let actual_crc = running_crc as u32;
            if actual_crc != expected_crc32 {
                return Err(UpdateError::ZipRejected(format!(
                    "DEFLATE entry CRC-32 mismatch (got {actual_crc:#010x}, expected {expected_crc32:#010x})"
                )));
            }
            Ok(())
        }
        other => Err(UpdateError::ZipRejected(format!(
            "unsupported ZIP compression method {other}"
        ))),
    }
}

struct DesktopZipCdEntry {
    parts: Vec<String>,
    raw_name: Vec<u8>,
    is_dir: bool,
    method: u16,
    flag_bits: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    external_attr: u32,
    lfh_offset: u64,
}

/// Safely unpack a verified Claude Desktop ZIP archive into `dest_dir`
/// (`desktop_update.py::unpack` parity).
///
/// Enforces:
/// - `0 < archive_size <= 768 MiB` (`O_NOFOLLOW`)
/// - `<= 50_000` entries and `<= 2304 MiB` total unpacked size
/// - Strict `Claude.app/` prefix, no traversal (`..`, `.`, `\`, `:`, leading `/`)
/// - Case-insensitive duplicate & file-vs-directory collision rejection
/// - Regular files extracted first with `O_CREAT | O_EXCL | O_NOFOLLOW`
/// - Relative symlinks only, verified via `fs::canonicalize` inside `Claude.app`
pub fn unpack_claude_desktop_zip(archive: &Path, dest_dir: &Path) -> Result<(), UpdateError> {
    let (_, dest_meta) = open_dir_nofollow(dest_dir).map_err(|_| {
        UpdateError::DesktopUpdate("解压目标目录异常".to_string())
    })?;
    let my_uid = unsafe { libc::getuid() };
    if dest_meta.uid() != my_uid {
        return Err(UpdateError::DesktopUpdate("解压目标目录所有者异常".to_string()));
    }

    let (mut file, arch_meta) = open_regular_nofollow(archive)?;
    let file_len = arch_meta.len();
    if file_len == 0 || file_len > DESKTOP_ARCHIVE_LIMIT {
        return Err(UpdateError::ZipRejected(
            "desktop archive empty or exceeds 768 MiB limit".to_string(),
        ));
    }
    if file_len < ZIP_EOCD_MIN_LEN as u64 {
        return Err(UpdateError::ZipRejected(
            "desktop archive smaller than minimum ZIP EOCD".to_string(),
        ));
    }

    let tail_len = (file_len.min(65_535 + ZIP_EOCD_MIN_LEN as u64)) as usize;
    let tail_start = file_len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|source| UpdateError::Io {
            context: "seek desktop zip EOCD",
            source,
        })?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail).map_err(|source| UpdateError::Io {
        context: "read desktop zip EOCD",
        source,
    })?;

    let mut found_eocd: Option<usize> = None;
    for pos in (0..=tail_len - ZIP_EOCD_MIN_LEN).rev() {
        if read_u32_le(&tail, pos) == ZIP_EOCD_SIG {
            let comment_len = read_u16_le(&tail, pos + 20) as usize;
            if pos + ZIP_EOCD_MIN_LEN + comment_len == tail_len {
                found_eocd = Some(pos);
                break;
            }
        }
    }
    let eocd_pos = found_eocd.ok_or_else(|| {
        UpdateError::ZipRejected("desktop archive missing valid ZIP EOCD".to_string())
    })?;
    let eocd_file_offset = tail_start + eocd_pos as u64;

    let disk_num = read_u16_le(&tail, eocd_pos + 4);
    let cd_disk = read_u16_le(&tail, eocd_pos + 6);
    let disk_entries = read_u16_le(&tail, eocd_pos + 8);
    let total_entries = read_u16_le(&tail, eocd_pos + 10);
    let cd_size = read_u32_le(&tail, eocd_pos + 12) as u64;
    let cd_offset = read_u32_le(&tail, eocd_pos + 16) as u64;

    if disk_num != 0 || cd_disk != 0 || disk_entries != total_entries {
        return Err(UpdateError::ZipRejected(
            "multi-disk ZIP archives are not supported".to_string(),
        ));
    }
    if total_entries == u16::MAX || cd_size == u32::MAX as u64 || cd_offset == u32::MAX as u64 {
        return Err(UpdateError::ZipRejected(
            "ZIP64 sentinel rejected in desktop archive".to_string(),
        ));
    }
    if total_entries == 0 || total_entries as usize > DESKTOP_MAX_ENTRIES {
        return Err(UpdateError::ZipRejected(
            "安装包展开后过大".to_string(),
        ));
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| UpdateError::ZipRejected("CD offset overflow".to_string()))?;
    if cd_end > eocd_file_offset || cd_size > 64 * 1024 * 1024 {
        return Err(UpdateError::ZipRejected(
            "invalid central directory bounds in desktop archive".to_string(),
        ));
    }

    file.seek(SeekFrom::Start(cd_offset))
        .map_err(|source| UpdateError::Io {
            context: "seek desktop zip central directory",
            source,
        })?;
    let mut cd = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd).map_err(|source| UpdateError::Io {
        context: "read desktop zip central directory",
        source,
    })?;

    let mut entries = Vec::with_capacity(total_entries as usize);
    let mut declared_unpacked: u64 = 0;
    let mut seen_lower: HashSet<String> = HashSet::with_capacity(total_entries as usize);
    let mut explicit_files_lower: HashSet<String> = HashSet::with_capacity(total_entries as usize);
    let mut parent_dirs_lower: HashSet<String> = HashSet::with_capacity(total_entries as usize);
    let mut cursor = 0usize;

    for _ in 0..total_entries {
        if cursor
            .checked_add(ZIP_CDFH_MIN_LEN)
            .map_or(true, |end| end > cd.len())
        {
            return Err(UpdateError::ZipRejected(
                "truncated central directory entry".to_string(),
            ));
        }
        if read_u32_le(&cd, cursor) != ZIP_CDFH_SIG {
            return Err(UpdateError::ZipRejected(
                "invalid central directory header signature".to_string(),
            ));
        }
        let flag_bits = read_u16_le(&cd, cursor + 8);
        let method = read_u16_le(&cd, cursor + 10);
        let crc = read_u32_le(&cd, cursor + 16);
        let comp = read_u32_le(&cd, cursor + 20) as u64;
        let uncomp = read_u32_le(&cd, cursor + 24) as u64;
        let name_len = read_u16_le(&cd, cursor + 28) as usize;
        let extra_len = read_u16_le(&cd, cursor + 30) as usize;
        let comment_len = read_u16_le(&cd, cursor + 32) as usize;
        let disk_start = read_u16_le(&cd, cursor + 34);
        let external_attr = read_u32_le(&cd, cursor + 38);
        let lfh_offset = read_u32_le(&cd, cursor + 42) as u64;

        if disk_start != 0 || (flag_bits & 1) != 0 || (method != 0 && method != 8) {
            return Err(UpdateError::ZipRejected(
                "安装包包含受加密或不支持的条目".to_string(),
            ));
        }
        let name_start = cursor + ZIP_CDFH_MIN_LEN;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| UpdateError::ZipRejected("CD name overflow".to_string()))?;
        let next_cursor = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| UpdateError::ZipRejected("CD entry overflow".to_string()))?;
        if next_cursor > cd.len() {
            return Err(UpdateError::ZipRejected(
                "CD entry extends past central directory".to_string(),
            ));
        }

        declared_unpacked = declared_unpacked
            .checked_add(uncomp)
            .ok_or_else(|| UpdateError::ZipRejected("unpacked size overflow".to_string()))?;
        if declared_unpacked > DESKTOP_ARCHIVE_EXPANDED_LIMIT {
            return Err(UpdateError::ZipRejected("安装包展开后过大".to_string()));
        }

        let raw_name = cd[name_start..name_end].to_vec();
        let name = std::str::from_utf8(&raw_name)
            .map_err(|_| UpdateError::ZipRejected("安装包包含非 UTF-8 路径".to_string()))?;
        if name.is_empty()
            || name.starts_with('/')
            || name
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b':')
        {
            return Err(UpdateError::ZipRejected("安装包包含异常路径".to_string()));
        }

        let is_dir = name.ends_with('/');
        let stripped = name.strip_suffix('/').unwrap_or(name);
        let stripped_lower = stripped.to_lowercase();
        if !seen_lower.insert(stripped_lower.clone()) {
            return Err(UpdateError::ZipRejected(format!(
                "duplicate or case-colliding path in desktop archive: {stripped}"
            )));
        }

        let parts: Vec<String> = stripped.split('/').map(str::to_string).collect();
        if parts.is_empty()
            || parts[0] != "Claude.app"
            || parts.iter().any(|p| p.is_empty() || p == "." || p == "..")
        {
            return Err(UpdateError::ZipRejected("安装包包含异常路径".to_string()));
        }

        let mut anc = String::new();
        for (idx, part) in parts.iter().enumerate() {
            if idx > 0 {
                anc.push('/');
            }
            anc.push_str(&part.to_lowercase());
            if idx + 1 < parts.len() {
                if explicit_files_lower.contains(&anc) {
                    return Err(UpdateError::ZipRejected(
                        "ZIP file-vs-directory collision".to_string(),
                    ));
                }
                parent_dirs_lower.insert(anc.clone());
            }
        }
        if is_dir {
            if explicit_files_lower.contains(&stripped_lower) {
                return Err(UpdateError::ZipRejected(
                    "ZIP directory collides with existing file".to_string(),
                ));
            }
            parent_dirs_lower.insert(stripped_lower);
        } else {
            if parent_dirs_lower.contains(&stripped_lower) {
                return Err(UpdateError::ZipRejected(
                    "ZIP file collides with existing directory".to_string(),
                ));
            }
            explicit_files_lower.insert(stripped_lower);
        }

        let mode = external_attr >> 16;
        let file_type = mode & 0o170_000;
        if is_dir {
            if uncomp != 0 || comp != 0 {
                return Err(UpdateError::ZipRejected(
                    "directory entry must be empty".to_string(),
                ));
            }
        } else if file_type == 0o120_000 {
            if uncomp > 1024 {
                return Err(UpdateError::ZipRejected("安装包链接异常".to_string()));
            }
        } else if !((file_type == 0 || file_type == 0o100_000) && (mode & 0o6000) == 0) {
            return Err(UpdateError::ZipRejected("安装包含有特殊文件".to_string()));
        }

        entries.push(DesktopZipCdEntry {
            parts,
            raw_name,
            is_dir,
            method,
            flag_bits,
            crc32: crc,
            compressed_size: comp,
            uncompressed_size: uncomp,
            external_attr,
            lfh_offset,
        });
        cursor = next_cursor;
    }

    if cursor != cd.len() {
        return Err(UpdateError::ZipRejected(
            "trailing bytes in desktop zip central directory".to_string(),
        ));
    }

    let mut cumulative_unpacked: u64 = 0;
    let mut links: Vec<(PathBuf, String)> = Vec::new();

    for entry in &entries {
        if entry.lfh_offset + ZIP_LFH_MIN_LEN as u64 > cd_offset {
            return Err(UpdateError::ZipRejected(
                "local file header out of bounds".to_string(),
            ));
        }
        file.seek(SeekFrom::Start(entry.lfh_offset))
            .map_err(|source| UpdateError::Io {
                context: "seek desktop zip LFH",
                source,
            })?;
        let mut lfh = [0u8; ZIP_LFH_MIN_LEN];
        file.read_exact(&mut lfh).map_err(|source| UpdateError::Io {
            context: "read desktop zip LFH",
            source,
        })?;
        if read_u32_le(&lfh, 0) != ZIP_LFH_SIG {
            return Err(UpdateError::ZipRejected(
                "invalid local file header signature".to_string(),
            ));
        }
        let lfh_method = read_u16_le(&lfh, 8);
        let lfh_crc = read_u32_le(&lfh, 14);
        let lfh_comp = read_u32_le(&lfh, 18) as u64;
        let lfh_uncomp = read_u32_le(&lfh, 22) as u64;
        let lfh_name_len = read_u16_le(&lfh, 26) as usize;
        let lfh_extra_len = read_u16_le(&lfh, 28) as usize;

        if lfh_method != entry.method
            || ((entry.flag_bits & 8) == 0
                && (lfh_crc != entry.crc32
                    || lfh_comp != entry.compressed_size
                    || lfh_uncomp != entry.uncompressed_size))
        {
            return Err(UpdateError::ZipRejected(
                "CD and LFH metadata disagree in desktop archive".to_string(),
            ));
        }
        let mut lfh_name = vec![0u8; lfh_name_len];
        file.read_exact(&mut lfh_name)
            .map_err(|source| UpdateError::Io {
                context: "read desktop zip LFH filename",
                source,
            })?;
        if lfh_name != entry.raw_name {
            return Err(UpdateError::ZipRejected(
                "CD and LFH filenames disagree in desktop archive".to_string(),
            ));
        }
        if lfh_extra_len > 0 {
            file.seek(SeekFrom::Current(lfh_extra_len as i64))
                .map_err(|source| UpdateError::Io {
                    context: "skip desktop zip LFH extra",
                    source,
                })?;
        }
        let pos_after_lfh = entry.lfh_offset
            + ZIP_LFH_MIN_LEN as u64
            + lfh_name_len as u64
            + lfh_extra_len as u64;
        if pos_after_lfh
            .checked_add(entry.compressed_size)
            .map_or(true, |end| end > cd_offset)
        {
            return Err(UpdateError::ZipRejected(
                "desktop zip entry payload overlaps central directory".to_string(),
            ));
        }

        let mut target = dest_dir.to_path_buf();
        for part in &entry.parts {
            target.push(part);
        }

        if entry.is_dir {
            fs::create_dir_all(&target).map_err(|source| UpdateError::Io {
                context: "create extracted directory",
                source,
            })?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|source| UpdateError::Io {
                context: "create extracted parent directory",
                source,
            })?;
        }

        let mode = entry.external_attr >> 16;
        let file_type = mode & 0o170_000;
        if file_type == 0o120_000 {
            let mut raw_target = Vec::with_capacity(entry.uncompressed_size as usize);
            inflate_stream_to_writer(
                &mut file,
                &mut raw_target,
                entry.method,
                entry.compressed_size,
                entry.uncompressed_size,
                entry.crc32,
                &mut cumulative_unpacked,
                DESKTOP_ARCHIVE_EXPANDED_LIMIT,
            )?;
            let value = String::from_utf8(raw_target)
                .map_err(|_| UpdateError::ZipRejected("安装包链接异常".to_string()))?;
            if value.is_empty() || value.starts_with('/') || value.contains('\0') {
                return Err(UpdateError::ZipRejected("安装包包含外部链接".to_string()));
            }
            links.push((target, value));
        } else {
            let mut dst = OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o644)
                .open(&target)
                .map_err(|source| UpdateError::Io {
                    context: "create extracted file",
                    source,
                })?;
            inflate_stream_to_writer(
                &mut file,
                &mut dst,
                entry.method,
                entry.compressed_size,
                entry.uncompressed_size,
                entry.crc32,
                &mut cumulative_unpacked,
                DESKTOP_ARCHIVE_EXPANDED_LIMIT,
            )?;
            let actual_len = dst
                .metadata()
                .map_err(|source| UpdateError::Io {
                    context: "fstat extracted file",
                    source,
                })?
                .len();
            if actual_len != entry.uncompressed_size {
                return Err(UpdateError::ZipRejected("安装包解压不完整".to_string()));
            }
            let perm = if (mode & 0o111) != 0 { 0o755 } else { 0o644 };
            dst.set_permissions(fs::Permissions::from_mode(perm))
                .map_err(|source| UpdateError::Io {
                    context: "chmod extracted file",
                    source,
                })?;
        }
    }

    let claude_app = dest_dir.join("Claude.app");
    open_dir_nofollow(&claude_app).map_err(|_| {
        UpdateError::ZipRejected("desktop archive missing Claude.app directory".to_string())
    })?;
    let canon_app = fs::canonicalize(&claude_app).map_err(|source| UpdateError::Io {
        context: "canonicalize Claude.app",
        source,
    })?;

    for (link_path, value) in &links {
        if let Some(parent) = link_path.parent() {
            fs::create_dir_all(parent).map_err(|source| UpdateError::Io {
                context: "create symlink parent directory",
                source,
            })?;
        }
        std::os::unix::fs::symlink(value, link_path).map_err(|source| UpdateError::Io {
            context: "create internal symlink",
            source,
        })?;
    }
    for (link_path, _) in &links {
        let resolved = fs::canonicalize(link_path).map_err(|_| {
            UpdateError::ZipRejected("安装包链接超出应用目录".to_string())
        })?;
        if !resolved.starts_with(&canon_app) {
            return Err(UpdateError::ZipRejected(
                "安装包链接超出应用目录".to_string(),
            ));
        }
    }

    Ok(())
}

fn replace_desktop_slot(stage: &Path, target: &Path) -> Result<(), UpdateError> {
    match fs::symlink_metadata(target) {
        Ok(_) => renamex_swap(stage, target),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::rename(stage, target).map_err(|source| UpdateError::Io {
                context: "promote desktop slot",
                source,
            })
        }
        Err(source) => Err(UpdateError::Io {
            context: "lstat desktop slot target",
            source,
        }),
    }
}

fn write_desktop_receipt(path: &Path, receipt: &DesktopReceipt) -> Result<(), UpdateError> {
    let encoded = serde_json::to_vec(receipt).map_err(|_| {
        UpdateError::DesktopUpdate("序列化更新记录失败".to_string())
    })?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
        .map_err(|source| UpdateError::Io {
            context: "write desktop release.json",
            source,
        })?;
    file.write_all(&encoded).map_err(|source| UpdateError::Io {
        context: "write desktop release.json",
        source,
    })?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|source| UpdateError::Io {
            context: "chmod desktop release.json",
            source,
        })?;
    file.sync_all().map_err(|source| UpdateError::Io {
        context: "fsync desktop release.json",
        source,
    })?;
    Ok(())
}

fn intact_desktop_archive(
    root: &Path,
    slot: &str,
    record: &DesktopReceipt,
) -> Result<PathBuf, UpdateError> {
    let path = root.join(slot).join("Claude.zip");
    let (_, pre_meta) = open_regular_nofollow(&path).map_err(|_| {
        UpdateError::DesktopUpdate("安装包已变动，请重新安全更新".to_string())
    })?;
    let pre_stamp = FileStamp::from_meta(&pre_meta);
    let actual_digest = sha256_file_nofollow(&path, DESKTOP_ARCHIVE_LIMIT).map_err(|_| {
        UpdateError::DesktopUpdate("安装包已变动，请重新安全更新".to_string())
    })?;
    let (_, post_meta) = open_regular_nofollow(&path).map_err(|_| {
        UpdateError::DesktopUpdate("安装包已变动，请重新安全更新".to_string())
    })?;
    if actual_digest != record.sha256
        || FileStamp::from_meta(&post_meta) != pre_stamp
        || read_desktop_receipt(root, slot, false)?.as_ref() != Some(record)
    {
        return Err(UpdateError::DesktopUpdate(
            "安装包已变动，请重新安全更新".to_string(),
        ));
    }
    Ok(path)
}

/// Unpack, verify, digest, write `release.json`, and atomically swap a staged
/// Claude Desktop update into `current` or `pending` (`desktop_update.py::publish`).
pub fn publish_claude_desktop(
    root: &Path,
    stage_dir: &Path,
    expected_ver: &str,
    verifier: &dyn DesktopBundleVerifier,
) -> Result<(), UpdateError> {
    let expected_tuple = parse_semver(expected_ver)?;
    let my_uid = unsafe { libc::getuid() };
    let (_, root_meta) = open_dir_nofollow(root).map_err(|_| {
        UpdateError::DesktopUpdate("更新目录权限或路径异常".to_string())
    })?;
    let (_, stage_meta) = open_dir_nofollow(stage_dir).map_err(|_| {
        UpdateError::DesktopUpdate("暂存目录权限或路径异常".to_string())
    })?;
    if my_uid == 0
        || root_meta.uid() != my_uid
        || (root_meta.mode() & 0o077) != 0
        || stage_meta.uid() != my_uid
        || stage_meta.dev() != root_meta.dev()
        || stage_meta.ino() == root_meta.ino()
    {
        return Err(UpdateError::DesktopUpdate(
            "更新或暂存目录权限异常".to_string(),
        ));
    }
    fs::set_permissions(stage_dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
        UpdateError::Io {
            context: "chmod desktop stage_dir",
            source,
        }
    })?;

    let archive = stage_dir.join("Claude.zip");
    let (_, pre_meta) = open_regular_nofollow(&archive)?;
    if pre_meta.len() == 0 || pre_meta.len() > DESKTOP_ARCHIVE_LIMIT {
        return Err(UpdateError::DesktopUpdate(
            "安装包大小超出限制".to_string(),
        ));
    }
    let pre_stamp = FileStamp::from_meta(&pre_meta);

    let unpack_tmp = PrivateTempDir::new_in(root, ".unpack-")?;
    unpack_claude_desktop_zip(&archive, unpack_tmp.path())?;
    verifier.verify_release(unpack_tmp.path(), expected_ver)?;
    drop(unpack_tmp);

    let sha256 = sha256_file_nofollow(&archive, DESKTOP_ARCHIVE_LIMIT)?;
    let (_, post_meta) = open_regular_nofollow(&archive)?;
    if FileStamp::from_meta(&post_meta) != pre_stamp {
        return Err(UpdateError::DesktopUpdate(
            "核验期间安装包发生变化".to_string(),
        ));
    }

    let receipt_val = DesktopReceipt {
        version: expected_ver.to_string(),
        sha256,
        rollback_from: None,
    };
    write_desktop_receipt(&stage_dir.join("release.json"), &receipt_val)?;

    let _lock = lock_desktop_storage(root)?;
    let old = read_desktop_receipt(root, "current", true)?;
    let pending = read_desktop_receipt(root, "pending", true)?;
    if let Some(ref r) = old {
        if parse_semver(&r.version)? > expected_tuple {
            return Err(UpdateError::DesktopUpdate(
                "拒绝覆盖较新的已验证版本".to_string(),
            ));
        }
    }
    if let Some(ref r) = pending {
        if parse_semver(&r.version)? > expected_tuple {
            return Err(UpdateError::DesktopUpdate(
                "拒绝覆盖较新的已验证版本".to_string(),
            ));
        }
    }

    let target_slot = if old.as_ref().is_some_and(|r| r.version != expected_ver) {
        "pending"
    } else {
        "current"
    };
    replace_desktop_slot(stage_dir, &root.join(target_slot))
}

/// Queue a verified rollback from `previous` into `pending` with
/// `"rollbackFrom": current.sha256` (`desktop_update.py::queue_rollback`).
pub fn queue_claude_desktop_rollback(
    root: &Path,
    expected_ver: &str,
    verifier: &dyn DesktopBundleVerifier,
) -> Result<(), UpdateError> {
    parse_semver(expected_ver)?;
    let _lock = lock_desktop_storage(root)?;
    let current = read_desktop_receipt(root, "current", false)?;
    let previous = read_desktop_receipt(root, "previous", false)?;
    let _ = read_desktop_receipt(root, "pending", false)?;

    let (Some(current), Some(previous)) = (current, previous) else {
        return Err(UpdateError::DesktopUpdate(
            "回滚版本已变化，请重新检查".to_string(),
        ));
    };
    if previous.version != expected_ver {
        return Err(UpdateError::DesktopUpdate(
            "回滚版本已变化，请重新检查".to_string(),
        ));
    }

    let archive = intact_desktop_archive(root, "previous", &previous)?;
    let stage = PrivateTempDir::new_in(root, ".rollback-stage-")?;
    let staged_archive = stage.path().join("Claude.zip");

    {
        let (mut src, _) = open_regular_nofollow(&archive)?;
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&staged_archive)
            .map_err(|source| UpdateError::Io {
                context: "create rollback stage Claude.zip",
                source,
            })?;
        io::copy(&mut src, &mut dst).map_err(|source| UpdateError::Io {
            context: "copy rollback Claude.zip",
            source,
        })?;
        dst.sync_all().map_err(|source| UpdateError::Io {
            context: "fsync rollback Claude.zip",
            source,
        })?;
    }

    if sha256_file_nofollow(&staged_archive, DESKTOP_ARCHIVE_LIMIT)? != previous.sha256 {
        return Err(UpdateError::DesktopUpdate("回滚包校验失败".to_string()));
    }

    let tmp_app = PrivateTempDir::new_in(root, ".rollback-app-")?;
    unpack_claude_desktop_zip(&staged_archive, tmp_app.path())?;
    verifier.verify_release(tmp_app.path(), expected_ver)?;
    drop(tmp_app);

    let data = DesktopReceipt {
        version: expected_ver.to_string(),
        sha256: previous.sha256,
        rollback_from: Some(current.sha256),
    };
    write_desktop_receipt(&stage.path().join("release.json"), &data)?;
    replace_desktop_slot(stage.path(), &root.join("pending"))
}

/// Atomically promote a verified `pending` Claude Desktop release (upgrade or
/// queued rollback) to `current` once `running_ver` is observed live, backing
/// up `current` to `previous` via hard link and verifying `(st_dev, st_ino)`
/// parity before removing the displaced `pending` directory (`desktop_update.py::confirm`).
pub fn confirm_claude_desktop(support: &Path, running_ver: &str) -> Result<bool, UpdateError> {
    let running_tuple = parse_semver(running_ver)?;
    let root = desktop_storage(support)?;
    let _lock = lock_desktop_storage(&root)?;

    let Some(pending) = read_desktop_receipt(&root, "pending", false)? else {
        return Ok(false);
    };
    let Some(current) = read_desktop_receipt(&root, "current", false)? else {
        return Ok(false);
    };
    if pending.version != running_ver {
        return Ok(false);
    }

    let current_tuple = parse_semver(&current.version)?;
    if running_tuple <= current_tuple
        && !requested_desktop_rollback(&root, Some(&current), Some(&pending))
    {
        return Err(UpdateError::DesktopUpdate(
            "没有对应的回滚确认，未切换版本".to_string(),
        ));
    }

    let _ = read_desktop_receipt(&root, "previous", false)?;
    intact_desktop_archive(&root, "current", &current)?;
    intact_desktop_archive(&root, "pending", &pending)?;

    let backup = PrivateTempDir::new_in(&root, ".confirm-backup-")?;
    fs::hard_link(
        root.join("current/Claude.zip"),
        backup.path().join("Claude.zip"),
    )
    .map_err(|source| UpdateError::Io {
        context: "hard link current Claude.zip for backup",
        source,
    })?;
    let displaced_receipt = DesktopReceipt {
        version: current.version.clone(),
        sha256: current.sha256.clone(),
        rollback_from: None,
    };
    write_desktop_receipt(&backup.path().join("release.json"), &displaced_receipt)?;

    let current_dir = root.join("current");
    let pending_dir = root.join("pending");
    let previous_dir = root.join("previous");
    renamex_swap(&current_dir, &pending_dir)?;
    if let Err(err) = replace_desktop_slot(backup.path(), &previous_dir) {
        let _ = renamex_swap(&current_dir, &pending_dir);
        return Err(err);
    }

    if read_desktop_receipt(&root, "pending", false)?.as_ref() == Some(&displaced_receipt) {
        let (_, pend_meta) = open_regular_nofollow(&pending_dir.join("Claude.zip"))?;
        let (_, prev_meta) = open_regular_nofollow(&previous_dir.join("Claude.zip"))?;
        if (pend_meta.dev(), pend_meta.ino()) == (prev_meta.dev(), prev_meta.ino()) {
            fs::remove_dir_all(&pending_dir).map_err(|source| UpdateError::Io {
                context: "remove displaced pending desktop slot",
                source,
            })?;
        }
    }

    Ok(true)
}

// ---------------------------------------------------------------------------
// 9. Prepared Monitor Handoff & Backup Pruning (`handoff.py`, `monitor_retention.py`)
// ---------------------------------------------------------------------------

const MONITOR_APP_IDENTITIES: [(&str, &str, &str); 3] = [
    (MAIN_APP, "local.clashforclaude.app", "ClashForClaude"),
    (
        CHECKS_APP,
        "local.clashforclaude.checks",
        "ClashForClaudeChecks",
    ),
    (
        GATEWAY_APP,
        "local.clashforclaude.claude-entry",
        "ClaudeGateway",
    ),
];

fn read_monitor_apps_version(folder: &Path, require_exact_apps_set: bool) -> Result<String, UpdateError> {
    let my_uid = unsafe { libc::getuid() };
    let (_, dir_meta) = open_dir_nofollow(folder).map_err(|_| {
        UpdateError::SwapPrecondition("应用目录路径或所有者异常".to_string())
    })?;
    if dir_meta.uid() != my_uid {
        return Err(UpdateError::SwapPrecondition(
            "应用目录路径或所有者异常".to_string(),
        ));
    }

    if require_exact_apps_set {
        let mut seen: HashSet<String> = HashSet::with_capacity(APPS.len());
        for entry in fs::read_dir(folder).map_err(|source| UpdateError::Io {
            context: "read monitor backup folder",
            source,
        })? {
            let entry = entry.map_err(|source| UpdateError::Io {
                context: "iterate monitor backup folder",
                source,
            })?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| UpdateError::SwapPrecondition("非标准备份目录".to_string()))?;
            if !APPS.contains(&name.as_str()) {
                return Err(UpdateError::SwapPrecondition("非标准备份目录".to_string()));
            }
            seen.insert(name);
        }
        if seen.len() != APPS.len() {
            return Err(UpdateError::SwapPrecondition("非标准备份目录".to_string()));
        }
    }

    let mut version_found: Option<String> = None;
    for (app_name, expected_id, expected_exe) in MONITOR_APP_IDENTITIES {
        let app_dir = folder.join(app_name);
        let (_, app_meta) = open_dir_nofollow(&app_dir).map_err(|_| {
            UpdateError::SwapPrecondition(format!("{app_name} 路径异常"))
        })?;
        if app_meta.uid() != my_uid {
            return Err(UpdateError::SwapPrecondition(format!(
                "{app_name} 所有者异常"
            )));
        }
        let plist_path = app_dir.join("Contents/Info.plist");
        let info = crate::setup::read_info_plist_strings(&plist_path).map_err(|_| {
            UpdateError::SwapPrecondition(format!("{app_name} Info.plist 读取失败"))
        })?;
        if info.get("CFBundleIdentifier").map(String::as_str) != Some(expected_id)
            || info.get("CFBundleExecutable").map(String::as_str) != Some(expected_exe)
        {
            return Err(UpdateError::SwapPrecondition(format!(
                "{app_name} 应用标识不匹配"
            )));
        }
        let ver = info
            .get("CFBundleShortVersionString")
            .ok_or_else(|| UpdateError::InvalidVersion(String::new()))?;
        parse_semver(ver)?;
        if let Some(ref prev) = version_found {
            if prev != ver {
                return Err(UpdateError::SwapPrecondition("组件版本不一致".to_string()));
            }
        } else {
            version_found = Some(ver.clone());
        }
    }

    version_found.ok_or_else(|| UpdateError::SwapPrecondition("未找到应用版本".to_string()))
}

fn extract_monitor_zip_to_stage(
    archive: &[u8],
    version: &str,
    stage: &Path,
) -> Result<(), UpdateError> {
    validate_release_zip(archive, version)?;
    let prefix = format!("Clash-Monitor-{version}-macOS-arm64");
    let eocd = archive.len() - ZIP_EOCD_MIN_LEN;
    let total_entries = read_u16_le(archive, eocd + 10);
    let cd_offset = read_u32_le(archive, eocd + 16) as usize;
    let mut cursor = cd_offset;
    let mut cumulative_unpacked: u64 = 0;

    for _ in 0..total_entries {
        let method = read_u16_le(archive, cursor + 10);
        let crc = read_u32_le(archive, cursor + 16);
        let comp = read_u32_le(archive, cursor + 20) as u64;
        let uncomp = read_u32_le(archive, cursor + 24) as u64;
        let name_len = read_u16_le(archive, cursor + 28) as usize;
        let extra_len = read_u16_le(archive, cursor + 30) as usize;
        let comment_len = read_u16_le(archive, cursor + 32) as usize;
        let external_attr = read_u32_le(archive, cursor + 38);
        let lfh = read_u32_le(archive, cursor + 42) as usize;

        let name = std::str::from_utf8(&archive[cursor + ZIP_CDFH_MIN_LEN..cursor + ZIP_CDFH_MIN_LEN + name_len])
            .map_err(|_| UpdateError::ZipRejected("non-UTF-8 entry name".to_string()))?;
        cursor += ZIP_CDFH_MIN_LEN + name_len + extra_len + comment_len;

        if name.ends_with('/') {
            continue;
        }
        let parts: Vec<&str> = name.split('/').collect();
        if parts.len() < 3 || parts[0] != prefix || !APPS.contains(&parts[1]) {
            continue;
        }

        let lfh_name_len = read_u16_le(archive, lfh + 26) as usize;
        let lfh_extra_len = read_u16_le(archive, lfh + 28) as usize;
        let data_start = lfh + ZIP_LFH_MIN_LEN + lfh_name_len + lfh_extra_len;
        let data_end = data_start + comp as usize;
        let mut slice_reader = io::Cursor::new(&archive[data_start..data_end]);

        let mut target = stage.to_path_buf();
        for part in &parts[1..] {
            target.push(part);
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|source| UpdateError::Io {
                context: "create monitor stage directory",
                source,
            })?;
        }
        let mode = external_attr >> 16;
        let perm = if (mode & 0o111) != 0 { 0o755 } else { 0o644 };
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(perm)
            .open(&target)
            .map_err(|source| UpdateError::Io {
                context: "create monitor staged file",
                source,
            })?;
        inflate_stream_to_writer(
            &mut slice_reader,
            &mut dst,
            method,
            comp,
            uncomp,
            crc,
            &mut cumulative_unpacked,
            MAX_UNPACKED,
        )?;
        dst.set_permissions(fs::Permissions::from_mode(perm))
            .map_err(|source| UpdateError::Io {
                context: "chmod monitor staged file",
                source,
            })?;
    }

    Ok(())
}

fn format_backup_dir_name() -> Result<String, UpdateError> {
    // SAFETY: `libc::time` and `libc::localtime_r` operate on valid stack storage.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return Err(UpdateError::Io {
                context: "localtime_r for backup timestamp",
                source: io::Error::last_os_error(),
            });
        }
        Ok(format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}-install",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        ))
    }
}

fn is_install_backup_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 23
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b'-'
        && bytes[9..15].iter().all(u8::is_ascii_digit)
        && &bytes[15..] == b"-install"
}

/// Prune redundant `YYYYMMDD-HHMMSS-install` backups inside `backups_dir`,
/// always preserving the active fallback backup and any backup whose executables
/// remain mapped in running processes (`scripts/monitor_retention.py::prune`).
pub fn prune_old_backups(apps_dir: &Path, backups_dir: &Path) -> Result<usize, UpdateError> {
    let my_uid = unsafe { libc::getuid() };
    if my_uid == 0 {
        return Err(UpdateError::SwapPrecondition(
            "prune_old_backups requires a non-root user".to_string(),
        ));
    }
    let (_, backups_meta) = open_dir_nofollow(backups_dir).map_err(|_| {
        UpdateError::SwapPrecondition("备份目录异常".to_string())
    })?;
    if backups_meta.uid() != my_uid || (backups_meta.mode() & 0o077) != 0 {
        return Err(UpdateError::SwapPrecondition("备份目录权限异常".to_string()));
    }

    let installed_ver = read_monitor_apps_version(apps_dir, false)?;

    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(backups_dir).map_err(|source| UpdateError::Io {
        context: "read backups directory",
        source,
    })? {
        let entry = entry.map_err(|source| UpdateError::Io {
            context: "iterate backups directory",
            source,
        })?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !is_install_backup_name(&name) {
            continue;
        }
        let meta = match fs::symlink_metadata(entry.path()) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        candidates.push((name, entry.path()));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0));

    let mut valid: Vec<(PathBuf, String, FileStamp)> = Vec::new();
    for (_, path) in candidates {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let stamp = FileStamp::from_meta(&meta);
        if let Ok(ver) = read_monitor_apps_version(&path, true) {
            valid.push((path, ver, stamp));
        }
    }
    if valid.len() < 2 {
        return Ok(0);
    }

    // Query lsof for mapped executables across candidate backups (fail-safe: skip prune on error).
    let mut exe_map: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut lsof_args: Vec<std::ffi::OsString> = vec![
        "-nP".into(),
        "-a".into(),
        "-d".into(),
        "txt".into(),
        "-Fn".into(),
    ];
    for (folder, _, _) in &valid {
        for (app_name, _, exe) in MONITOR_APP_IDENTITIES {
            let p = folder.join(app_name).join("Contents/MacOS").join(exe);
            let p_str = p.to_string_lossy().into_owned();
            exe_map.insert(p_str, folder.clone());
            lsof_args.push(p.into_os_string());
        }
    }
    let arg_refs: Vec<&std::ffi::OsStr> = lsof_args.iter().map(AsRef::as_ref).collect();
    let mapped_folders: HashSet<PathBuf> = match run_cmd_monotonic(
        "/usr/sbin/lsof",
        &arg_refs,
        "/usr/bin:/bin:/usr/sbin",
        None,
        15 * NS_PER_SEC,
    ) {
        Ok(out) if matches!(out.code, Some(0 | 1)) && out.stderr.is_empty() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let mut set = HashSet::new();
            for line in stdout.lines() {
                if let Some(path_str) = line.strip_prefix('n') {
                    let Some(folder) = exe_map.get(path_str) else {
                        return Ok(0);
                    };
                    set.insert(folder.clone());
                }
            }
            if !stdout.is_empty() && set.is_empty() {
                return Ok(0);
            }
            set
        }
        _ => return Ok(0),
    };

    let keep = valid
        .iter()
        .find(|(p, v, _)| mapped_folders.contains(p) && v != &installed_ver)
        .or_else(|| valid.iter().find(|(_, v, _)| v != &installed_ver))
        .unwrap_or(&valid[0])
        .0
        .clone();

    let mut removed = 0usize;
    for (p, _, stamp) in &valid {
        if p == &keep || mapped_folders.contains(p) {
            continue;
        }
        let cur_meta = fs::symlink_metadata(p).map_err(|source| UpdateError::Io {
            context: "re-lstat backup before prune",
            source,
        })?;
        if FileStamp::from_meta(&cur_meta) != *stamp {
            return Err(UpdateError::SwapPrecondition(
                "备份在清理期间变化，停止清理".to_string(),
            ));
        }
        let _ = read_monitor_apps_version(p, true)?;
        fs::remove_dir_all(p).map_err(|source| UpdateError::Io {
            context: "remove pruned monitor backup",
            source,
        })?;
        removed += 1;
    }

    Ok(removed)
}

/// Staged live-handoff transaction for compatible Clash Monitor upgrades
/// (`Sources/handoff.py::Transaction` parity).
#[derive(Debug)]
pub struct PreparedMonitorHandoff {
    apps_dir: PathBuf,
    backups_dir: PathBuf,
    stage_dir: Option<PathBuf>,
    old_ver: String,
    new_ver: String,
    changed: Vec<&'static str>,
}

impl PreparedMonitorHandoff {
    /// Validate preconditions, unpack `archive_bytes` into `backups/.handoff-*`,
    /// verify bundle versions, and enforce exact `resident_fingerprint` parity.
    ///
    /// If `resident_fingerprint` differs, the staging directory is removed and
    /// `UpdateError::ManualUpgradeRequired` is returned.
    pub fn prepare(
        apps_dir: &Path,
        support_dir: &Path,
        old_ver: &str,
        new_ver: &str,
        archive_bytes: &[u8],
    ) -> Result<Self, UpdateError> {
        let old_tuple = parse_semver(old_ver)?;
        let new_tuple = parse_semver(new_ver)?;
        if new_tuple <= old_tuple {
            return Err(UpdateError::SwapPrecondition(
                "新版本必须高于当前版本".to_string(),
            ));
        }

        let my_uid = unsafe { libc::getuid() };
        let my_euid = unsafe { libc::geteuid() };
        if my_uid == 0 || my_euid != my_uid {
            return Err(UpdateError::SwapPrecondition(
                "在线切换需要普通用户权限".to_string(),
            ));
        }

        let (_, apps_meta) = open_dir_nofollow(apps_dir).map_err(|_| {
            UpdateError::SwapPrecondition("应用目录无效".to_string())
        })?;
        if apps_meta.uid() != my_uid {
            return Err(UpdateError::SwapPrecondition("应用目录所有者异常".to_string()));
        }
        if read_monitor_apps_version(apps_dir, false)? != old_ver {
            return Err(UpdateError::SwapPrecondition(
                "安装版本已变化，保持现有网关".to_string(),
            ));
        }
        let baseline = resident_fingerprint(&apps_dir.join(MAIN_APP).join("Contents"))?;

        let (_, support_meta) = open_dir_nofollow(support_dir).map_err(|_| {
            UpdateError::SwapPrecondition("支持目录无效".to_string())
        })?;
        if support_meta.uid() != my_uid {
            return Err(UpdateError::SwapPrecondition("支持目录所有者异常".to_string()));
        }

        let backups_dir = support_dir.join("backups");
        match DirBuilder::new().mode(0o700).create(&backups_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(UpdateError::Io {
                    context: "create backups directory",
                    source,
                })
            }
        }
        let (_, backups_meta) = open_dir_nofollow(&backups_dir).map_err(|_| {
            UpdateError::SwapPrecondition("无法确认安全回滚目录".to_string())
        })?;
        if backups_meta.uid() != my_uid
            || (backups_meta.mode() & 0o077) != 0
            || backups_meta.dev() != apps_meta.dev()
        {
            return Err(UpdateError::SwapPrecondition(
                "无法确认安全回滚目录".to_string(),
            ));
        }

        for entry in fs::read_dir(&backups_dir).map_err(|source| UpdateError::Io {
            context: "scan backups for stale .handoff-*",
            source,
        })? {
            let entry = entry.map_err(|source| UpdateError::Io {
                context: "iterate backups directory",
                source,
            })?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".handoff-"))
            {
                return Err(UpdateError::SwapPrecondition(
                    "有待核对的旧切换记录，请先检查备份".to_string(),
                ));
            }
        }

        let stage_dir = backups_dir.join(format!(".handoff-{}", random_hex_16()?));
        DirBuilder::new()
            .mode(0o700)
            .create(&stage_dir)
            .map_err(|source| UpdateError::Io {
                context: "create .handoff-* stage directory",
                source,
            })?;

        let prep_res = (|| -> Result<(), UpdateError> {
            extract_monitor_zip_to_stage(archive_bytes, new_ver, &stage_dir)?;
            if read_monitor_apps_version(&stage_dir, false)? != new_ver {
                return Err(UpdateError::SwapPrecondition(
                    "更新组件版本不一致".to_string(),
                ));
            }
            let new_fp = resident_fingerprint(&stage_dir.join(MAIN_APP).join("Contents"))?;
            if new_fp != baseline {
                return Err(UpdateError::ManualUpgradeRequired(
                    "新版涉及常驻保护组件，请在方便中断时手动升级。现有连接未变".to_string(),
                ));
            }
            Ok(())
        })();

        if let Err(err) = prep_res {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(err);
        }

        Ok(Self {
            apps_dir: apps_dir.to_path_buf(),
            backups_dir,
            stage_dir: Some(stage_dir),
            old_ver: old_ver.to_string(),
            new_ver: new_ver.to_string(),
            changed: Vec::new(),
        })
    }

    /// Return the active `.handoff-*` staging directory path if still active.
    pub fn stage_dir(&self) -> Option<&Path> {
        self.stage_dir.as_deref()
    }

    /// Atomically swap all 3 bundles from `stage_dir` into `apps_dir` (`APPS`).
    pub fn activate(&mut self) -> Result<(), UpdateError> {
        if !self.changed.is_empty() {
            return Err(UpdateError::SwapPrecondition(
                "handoff already activated".to_string(),
            ));
        }
        let Some(ref stage) = self.stage_dir else {
            return Err(UpdateError::SwapPrecondition(
                "handoff stage missing".to_string(),
            ));
        };
        if read_monitor_apps_version(&self.apps_dir, false)? != self.old_ver
            || read_monitor_apps_version(stage, false)? != self.new_ver
        {
            return Err(UpdateError::SwapPrecondition(
                "安装内容在切换前已改变".to_string(),
            ));
        }
        atomic_swap_apps(&self.apps_dir, stage)?;
        self.changed = APPS.to_vec();
        if read_monitor_apps_version(&self.apps_dir, false)? != self.new_ver {
            let _ = self.rollback();
            return Err(UpdateError::SwapPrecondition("切换后验证失败".to_string()));
        }
        Ok(())
    }

    /// Finalize the handoff by promoting the displaced `old_ver` bundles into a
    /// timestamped `YYYYMMDD-HHMMSS-install` backup directory.
    pub fn commit(&mut self) -> Result<PathBuf, UpdateError> {
        if self.changed.as_slice() != APPS {
            return Err(UpdateError::SwapPrecondition(
                "回滚备份未通过检查".to_string(),
            ));
        }
        let Some(ref stage) = self.stage_dir else {
            return Err(UpdateError::SwapPrecondition(
                "回滚备份未通过检查".to_string(),
            ));
        };
        if read_monitor_apps_version(stage, true)? != self.old_ver {
            return Err(UpdateError::SwapPrecondition(
                "回滚备份未通过检查".to_string(),
            ));
        }

        let target = self.backups_dir.join(format_backup_dir_name()?);
        if fs::symlink_metadata(&target).is_ok() {
            return Err(UpdateError::SwapPrecondition("请稍后重试更新".to_string()));
        }
        fs::rename(stage, &target).map_err(|source| UpdateError::Io {
            context: "commit monitor backup directory",
            source,
        })?;
        self.stage_dir = None;
        self.changed.clear();
        Ok(target)
    }

    /// Roll back any swapped bundles in reverse order and delete `.handoff-*`.
    pub fn rollback(&mut self) -> Result<(), UpdateError> {
        if let Some(ref stage) = self.stage_dir {
            let mut rb_errors: Vec<String> = Vec::new();
            while let Some(name) = self.changed.pop() {
                if let Err(err) = renamex_swap(&stage.join(name), &self.apps_dir.join(name)) {
                    rb_errors.push(format!("{name}: {err}"));
                }
            }
            if !rb_errors.is_empty() {
                return Err(UpdateError::RollbackFailed {
                    failed_app: "monitor-handoff".to_string(),
                    original_error: "handoff rollback requested".to_string(),
                    rollback_error: rb_errors.join("; "),
                });
            }
        } else {
            self.changed.clear();
        }
        if let Some(stage) = self.stage_dir.take() {
            fs::remove_dir_all(&stage).map_err(|source| UpdateError::Io {
                context: "remove .handoff-* after rollback",
                source,
            })?;
        }
        Ok(())
    }

    /// Prune redundant old backups after a successful commit.
    pub fn prune_old_backups(&self) -> Result<usize, UpdateError> {
        prune_old_backups(&self.apps_dir, &self.backups_dir)
    }
}

impl Drop for PreparedMonitorHandoff {
    fn drop(&mut self) {
        if self.changed.is_empty() {
            if let Some(ref stage) = self.stage_dir {
                let _ = fs::remove_dir_all(stage);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::VirtualClock;
    use std::sync::Arc;
    use tempfile::TempDir;

    /// Build a real PKZIP binary archive (STORED entries) from `ZipEntryMeta`
    /// descriptors so tests exercise both `parse_zip_central_directory` and
    /// `validate_release_zip` on genuine ZIP bytes.
    struct TestZipSpec {
        cd_name: String,
        lfh_name: Option<String>,
        payload: Vec<u8>,
        declared_uncompressed: Option<u32>,
        external_attr: u32,
        flag_bits: u16,
    }

    fn build_real_zip(specs: &[TestZipSpec]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();

        for spec in specs {
            let lfh_offset = out.len() as u32;
            let lfh_name = spec.lfh_name.as_deref().unwrap_or(&spec.cd_name);
            let comp_len = spec.payload.len() as u32;
            let uncomp_len = spec.declared_uncompressed.unwrap_or(comp_len);
            let crc = compute_crc32(&spec.payload);

            // Local File Header (30 bytes + filename + payload)
            out.extend_from_slice(&ZIP_LFH_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&spec.flag_bits.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // method = stored
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc.to_le_bytes()); // real IEEE CRC-32
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());
            out.extend_from_slice(&(lfh_name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(lfh_name.as_bytes());
            out.extend_from_slice(&spec.payload);

            // Central Directory File Header (46 bytes + filename)
            cd.extend_from_slice(&ZIP_CDFH_SIG.to_le_bytes());
            cd.extend_from_slice(&0x031Eu16.to_le_bytes()); // version made by: Unix
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&spec.flag_bits.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // method = stored
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
            cd.extend_from_slice(&crc.to_le_bytes()); // real IEEE CRC-32
            cd.extend_from_slice(&comp_len.to_le_bytes());
            cd.extend_from_slice(&uncomp_len.to_le_bytes());
            cd.extend_from_slice(&(spec.cd_name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attr
            cd.extend_from_slice(&spec.external_attr.to_le_bytes());
            cd.extend_from_slice(&lfh_offset.to_le_bytes());
            cd.extend_from_slice(spec.cd_name.as_bytes());
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // End of Central Directory (22 bytes)
        let count = specs.len() as u16;
        out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk num
        out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len

        out
    }

    fn mode_attr(posix_mode: u32) -> u32 {
        posix_mode << 16
    }

    /// Build a synthetic valid arm64 Mach-O image for unit testing header
    /// normalization and malformed-header rejection.
    fn build_synthetic_macho(uuid: [u8; 16], code_body: &[u8], sig_tail: &[u8]) -> Vec<u8> {
        // 2 load commands: LC_UUID (24 bytes) + LC_CODE_SIGNATURE (16 bytes) = 40 bytes.
        let sizeofcmds: u32 = 24 + 16;
        let sig_offset: u32 = (MACH_HEADER_64_SIZE as u32) + sizeofcmds + (code_body.len() as u32);
        let sig_len: u32 = sig_tail.len() as u32;

        let mut img = Vec::new();
        img.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        img.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        img.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
        img.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        img.extend_from_slice(&2u32.to_le_bytes()); // ncmds
        img.extend_from_slice(&sizeofcmds.to_le_bytes());
        img.extend_from_slice(&0u32.to_le_bytes()); // flags
        img.extend_from_slice(&0u32.to_le_bytes()); // reserved

        // LC_UUID (24 bytes)
        img.extend_from_slice(&LC_UUID.to_le_bytes());
        img.extend_from_slice(&24u32.to_le_bytes());
        img.extend_from_slice(&uuid);

        // LC_CODE_SIGNATURE (16 bytes)
        img.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        img.extend_from_slice(&16u32.to_le_bytes());
        img.extend_from_slice(&sig_offset.to_le_bytes());
        img.extend_from_slice(&sig_len.to_le_bytes());

        img.extend_from_slice(code_body);
        img.extend_from_slice(sig_tail);
        img
    }

    #[test]
    fn exact_canonical_constants() {
        assert_eq!(MAX_ARCHIVE, 64 * 1024 * 1024);
        assert_eq!(MAX_UNPACKED, 160 * 1024 * 1024);
        assert_eq!(MAX_ENTRIES, 1024);
        assert_eq!(SANTA_PIN, "2026.11");
        assert_eq!(SANTA_SIZE, 58_524_602);
        assert_eq!(
            SANTA_HASH,
            "c72408b27bc6d1e03ba04e1636a76b68b59be2fa462d3ff02e216caf3867bf22"
        );
        assert_eq!(RENAME_SWAP_FLAG, libc::RENAME_SWAP);
        assert_eq!(ALLOWED_TOP_LEVEL_NOTICES.len(), 4);
    }

    #[test]
    fn manifest_verification_real_ssh_keygen_roundtrip_and_rejections() {
        let tmp = TempDir::new().expect("tempdir");
        let key_path = tmp.path().join("release_key");

        // Generate a fresh ephemeral Ed25519 keypair with ssh-keygen.
        let gen = Command::new("/usr/bin/ssh-keygen")
            .args([
                "-t",
                "ed25519",
                "-N",
                "",
                "-q",
                "-f",
                key_path.to_str().unwrap(),
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .status()
            .expect("spawn ssh-keygen -t ed25519");
        assert!(gen.success(), "ephemeral keygen failed");

        let pub_text = fs::read_to_string(tmp.path().join("release_key.pub")).expect("read pub");
        let pub_fields: Vec<&str> = pub_text.split_whitespace().collect();
        assert!(pub_fields.len() >= 2);
        let signers = format!(
            "{RELEASE_SIGNER_IDENTITY} namespaces=\"{RELEASE_SIGNER_NAMESPACE}\" {} {}\n",
            pub_fields[0], pub_fields[1]
        );

        let name = "Clash-Monitor-0.7.0-macOS-arm64.zip";
        let expected_digest = encode_hex_lower(&Sha256::digest(b"release-archive-payload"));
        let manifest = format!("{expected_digest}  {name}\n");
        let manifest_path = tmp.path().join("SHA256SUMS.txt");
        fs::write(&manifest_path, manifest.as_bytes()).expect("write manifest");

        let sign = Command::new("/usr/bin/ssh-keygen")
            .args([
                "-Y",
                "sign",
                "-f",
                key_path.to_str().unwrap(),
                "-n",
                RELEASE_SIGNER_NAMESPACE,
                manifest_path.to_str().unwrap(),
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .output()
            .expect("spawn ssh-keygen -Y sign");
        assert!(sign.status.success(), "ephemeral signing failed");

        let sig_bytes = fs::read(tmp.path().join("SHA256SUMS.txt.sig")).expect("read sig");

        // 1. Valid manifest + valid signature passes and returns exact digest.
        let verified = verify_manifest_sig(
            manifest.as_bytes(),
            &sig_bytes,
            name,
            signers.as_bytes(),
        )
        .expect("valid manifest must verify");
        assert_eq!(verified, expected_digest);

        // 2. Wrong expected artifact name rejected before signature check.
        assert!(matches!(
            verify_manifest_sig(
                manifest.as_bytes(),
                &sig_bytes,
                "Clash-Monitor-0.7.1-macOS-arm64.zip",
                signers.as_bytes(),
            ),
            Err(UpdateError::ManifestFormat(_))
        ));

        // 3. Multi-line manifest (e.g., polluted with Mihomo source hash) rejected!
        let multi = format!(
            "{manifest}{expected_digest}  mihomo-source.tar.gz\n"
        );
        assert!(matches!(
            verify_manifest_sig(multi.as_bytes(), &sig_bytes, name, signers.as_bytes()),
            Err(UpdateError::ManifestFormat(_))
        ));

        // 4. Uppercase hex, single space, or missing trailing LF rejected!
        let upper = format!("{}  {name}\n", expected_digest.to_uppercase());
        assert!(matches!(
            parse_manifest_line(upper.as_bytes(), name),
            Err(UpdateError::ManifestFormat(_))
        ));
        let single_space = format!("{expected_digest} {name}\n");
        assert!(matches!(
            parse_manifest_line(single_space.as_bytes(), name),
            Err(UpdateError::ManifestFormat(_))
        ));
        let no_lf = format!("{expected_digest}  {name}");
        assert!(matches!(
            parse_manifest_line(no_lf.as_bytes(), name),
            Err(UpdateError::ManifestFormat(_))
        ));

        // 5. Tampered digest or tampered signature rejected by ssh-keygen -Y verify.
        let tampered_digest = encode_hex_lower(&Sha256::digest(b"evil-payload"));
        let tampered_manifest = format!("{tampered_digest}  {name}\n");
        assert!(matches!(
            verify_manifest_sig(
                tampered_manifest.as_bytes(),
                &sig_bytes,
                name,
                signers.as_bytes(),
            ),
            Err(UpdateError::ManifestSignature(_))
        ));
        assert!(matches!(
            verify_manifest_sig(
                manifest.as_bytes(),
                b"-----BEGIN SSH SIGNATURE-----\nbad\n-----END SSH SIGNATURE-----\n",
                name,
                signers.as_bytes(),
            ),
            Err(UpdateError::ManifestSignature(_))
        ));

        // 6. Signature signed under a different key (bundled production signers) rejected.
        assert!(matches!(
            verify_manifest_sig(
                manifest.as_bytes(),
                &sig_bytes,
                name,
                BUNDLED_RELEASE_SIGNERS,
            ),
            Err(UpdateError::ManifestSignature(_))
        ));
    }

    #[test]
    fn macho_digest_real_built_binary_and_uuid_invariance() {
        // Test against the currently running compiled Rust arm64 test executable:
        // on Apple Silicon, `ld` emits a real arm64 MH_MAGIC_64 binary with
        // LC_UUID and an ad-hoc LC_CODE_SIGNATURE.
        let current = std::env::current_exe().expect("current_exe");
        let tmp = TempDir::new().expect("tempdir");
        let copy_a = tmp.path().join("bin_a");
        let copy_b = tmp.path().join("bin_b");
        fs::copy(&current, &copy_a).expect("copy current_exe to a");
        fs::copy(&current, &copy_b).expect("copy current_exe to b");

        // Re-sign both copies ad-hoc so codesign --verify --strict succeeds even
        // if the test runner binary was modified.
        for p in [&copy_a, &copy_b] {
            let out = Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-", p.to_str().unwrap()])
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("LC_ALL", "C")
                .output()
                .expect("codesign");
            assert!(out.status.success());
        }

        let digest_a = native_macho_digest(&copy_a).expect("digest real arm64 Mach-O");
        let digest_b = native_macho_digest(&copy_b).expect("digest identical copy");
        assert_eq!(digest_a, digest_b);

        // Symlink to signed binary must be rejected!
        let link = tmp.path().join("bin_link");
        std::os::unix::fs::symlink(&copy_a, &link).expect("symlink");
        assert!(matches!(
            native_macho_digest(&link),
            Err(UpdateError::MachoFormat(_))
        ));

        // Corrupt a byte in copy_b -> codesign --verify --strict must reject!
        let mut raw = fs::read(&copy_b).expect("read copy_b");
        let mid = raw.len() / 2;
        raw[mid] ^= 0xff;
        fs::write(&copy_b, &raw).expect("write corrupted copy_b");
        assert!(matches!(
            native_macho_digest(&copy_b),
            Err(UpdateError::CodesignFailed(_))
        ));

        // Synthetic byte tests: different LC_UUID and different signature payload
        // of the same length produce identical digest, while code change flips it.
        let img1 = build_synthetic_macho([0x11; 16], b"arm64-code-bytes", b"sig-aaaa");
        let img2 = build_synthetic_macho([0x99; 16], b"arm64-code-bytes", b"sig-zzzz");
        let img3 = build_synthetic_macho([0x11; 16], b"arm64-code-DIFF!", b"sig-aaaa");
        assert_eq!(
            native_macho_digest_bytes(&img1).unwrap(),
            native_macho_digest_bytes(&img2).unwrap()
        );
        assert_ne!(
            native_macho_digest_bytes(&img1).unwrap(),
            native_macho_digest_bytes(&img3).unwrap()
        );

        // Wrong magic / wrong CPU / truncated signature / missing LC_CODE_SIGNATURE rejected.
        let mut bad_magic = img1.clone();
        bad_magic[0] = 0x00;
        assert!(matches!(
            native_macho_digest_bytes(&bad_magic),
            Err(UpdateError::MachoFormat(_))
        ));

        let mut bad_cpu = img1.clone();
        bad_cpu[4] = 0x07; // x86_64
        assert!(matches!(
            native_macho_digest_bytes(&bad_cpu),
            Err(UpdateError::MachoFormat(_))
        ));

        let mut bad_tail = img1.clone();
        bad_tail.push(0x42); // extra bytes past LC_CODE_SIGNATURE
        assert!(matches!(
            native_macho_digest_bytes(&bad_tail),
            Err(UpdateError::MachoFormat(_))
        ));

        // Duplicate LC_UUID rejected.
        let mut dup_uuid = Vec::new();
        let dup_sizeofcmds: u32 = 24 + 24 + 16;
        let dup_sig_off: u32 = (MACH_HEADER_64_SIZE as u32) + dup_sizeofcmds;
        dup_uuid.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        dup_uuid.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        dup_uuid.extend_from_slice(&0u32.to_le_bytes());
        dup_uuid.extend_from_slice(&2u32.to_le_bytes());
        dup_uuid.extend_from_slice(&3u32.to_le_bytes()); // ncmds = 3
        dup_uuid.extend_from_slice(&dup_sizeofcmds.to_le_bytes());
        dup_uuid.extend_from_slice(&0u32.to_le_bytes());
        dup_uuid.extend_from_slice(&0u32.to_le_bytes());
        for _ in 0..2 {
            dup_uuid.extend_from_slice(&LC_UUID.to_le_bytes());
            dup_uuid.extend_from_slice(&24u32.to_le_bytes());
            dup_uuid.extend_from_slice(&[0xaa; 16]);
        }
        dup_uuid.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        dup_uuid.extend_from_slice(&16u32.to_le_bytes());
        dup_uuid.extend_from_slice(&dup_sig_off.to_le_bytes());
        dup_uuid.extend_from_slice(&4u32.to_le_bytes());
        dup_uuid.extend_from_slice(b"sig!");
        assert!(matches!(
            native_macho_digest_bytes(&dup_uuid),
            Err(UpdateError::MachoFormat(_))
        ));

        // Missing LC_CODE_SIGNATURE rejected.
        let mut no_sig = Vec::new();
        no_sig.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        no_sig.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        no_sig.extend_from_slice(&0u32.to_le_bytes());
        no_sig.extend_from_slice(&2u32.to_le_bytes());
        no_sig.extend_from_slice(&1u32.to_le_bytes());
        no_sig.extend_from_slice(&24u32.to_le_bytes());
        no_sig.extend_from_slice(&0u32.to_le_bytes());
        no_sig.extend_from_slice(&0u32.to_le_bytes());
        no_sig.extend_from_slice(&LC_UUID.to_le_bytes());
        no_sig.extend_from_slice(&24u32.to_le_bytes());
        no_sig.extend_from_slice(&[0xbb; 16]);
        no_sig.extend_from_slice(b"code");
        assert!(matches!(
            native_macho_digest_bytes(&no_sig),
            Err(UpdateError::MachoFormat(_))
        ));
    }

    #[test]
    fn resident_fingerprint_covers_all_070_components_and_optional_mihomo() {
        let tmp = TempDir::new().expect("tempdir");
        let tiny_arm64 = tmp.path().join("tiny_arm64");
        let lipo = Command::new("/usr/bin/lipo")
            .args([
                "-thin",
                "arm64e",
                "/usr/bin/true",
                "-output",
                tiny_arm64.to_str().unwrap(),
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        assert!(lipo.status.success(), "lipo -thin arm64e failed");
        let contents = tmp.path().join("Clash Monitor.app/Contents");
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        fs::create_dir_all(contents.join("Frameworks")).unwrap();
        fs::create_dir_all(contents.join("Resources")).unwrap();
        fs::create_dir_all(contents.join("Helpers")).unwrap();

        let place_signed = |rel: &str| {
            let dst = contents.join(rel);
            fs::copy(&tiny_arm64, &dst).unwrap();
            let out = Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-", dst.to_str().unwrap()])
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("LC_ALL", "C")
                .output()
                .unwrap();
            assert!(out.status.success());
        };

        for rel in [
            "MacOS/cfc-gateway",
            "MacOS/cfc-checks",
            "MacOS/cm-helper",
            "MacOS/cfc-cli",
            "Frameworks/CMStatus.dylib",
        ] {
            place_signed(rel);
        }
        fs::write(contents.join("Resources/release_signers"), BUNDLED_RELEASE_SIGNERS).unwrap();
        fs::write(contents.join("Resources/Claude Code.command"), b"#!/bin/sh\n").unwrap();

        // Without Helpers/mihomo: succeeds with 7 entries.
        let fp_without = resident_fingerprint(&contents).expect("fp without mihomo");
        assert_eq!(fp_without.len(), 7);
        assert!(!fp_without.contains_key("Helpers/mihomo"));

        // Adding Helpers/mihomo changes the fingerprint map (8 entries).
        place_signed("Helpers/mihomo");
        let fp_with = resident_fingerprint(&contents).expect("fp with mihomo");
        assert_eq!(fp_with.len(), 8);
        assert!(fp_with.contains_key("Helpers/mihomo"));
        assert_ne!(fp_without, fp_with);

        // Replacing release_signers with a symlink fails closed.
        let target = tmp.path().join("outside_signers");
        fs::write(&target, BUNDLED_RELEASE_SIGNERS).unwrap();
        fs::remove_file(contents.join("Resources/release_signers")).unwrap();
        std::os::unix::fs::symlink(&target, contents.join("Resources/release_signers")).unwrap();
        assert!(resident_fingerprint(&contents).is_err());
    }

    #[test]
    fn zip_safety_checks_accept_valid_and_reject_all_attack_classes() {
        let ver = "0.7.0";
        let prefix = "Clash-Monitor-0.7.0-macOS-arm64";

        // 1. Valid release ZIP with all 4 notices and all 3 .app bundles passes.
        let valid_zip = build_real_zip(&[
            TestZipSpec {
                cd_name: format!("{prefix}/"),
                lfh_name: None,
                payload: vec![],
                declared_uncompressed: None,
                external_attr: mode_attr(0o040_755),
                flag_bits: 0,
            },
            TestZipSpec {
                cd_name: format!("{prefix}/SOURCE.txt"),
                lfh_name: None,
                payload: b"source".to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
            },
            TestZipSpec {
                cd_name: format!("{prefix}/INSTALL.md"),
                lfh_name: None,
                payload: b"install".to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
            },
            TestZipSpec {
                cd_name: format!("{prefix}/Rust-Notices.html"),
                lfh_name: None,
                payload: b"<html></html>".to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
            },
            TestZipSpec {
                cd_name: format!("{prefix}/Third-Party-Notices.txt"),
                lfh_name: None,
                payload: b"notices".to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
            },
            TestZipSpec {
                cd_name: format!("{prefix}/Clash Monitor.app/Contents/Info.plist"),
                lfh_name: None,
                payload: b"<plist/>".to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
            },
            TestZipSpec {
                cd_name: format!("{prefix}/Claude Gateway.app/Contents/MacOS/ClaudeGateway"),
                lfh_name: None,
                payload: b"bin".to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_755),
                flag_bits: 0,
            },
            TestZipSpec {
                cd_name: format!(
                    "{prefix}/Clash Monitor Checks.app/Contents/MacOS/ClashForClaudeChecks"
                ),
                lfh_name: None,
                payload: b"bin".to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_755),
                flag_bits: 0,
            },
        ]);
        let summary = validate_release_zip(&valid_zip, ver).expect("valid release zip");
        assert_eq!(summary.entry_count, 8);
        assert_eq!(summary.notice_files.len(), 4);
        assert_eq!(summary.app_file_count, 3);

        // 2. Reject `..` path traversal.
        let dotdot = build_real_zip(&[TestZipSpec {
            cd_name: format!("{prefix}/Clash Monitor.app/../../evil"),
            lfh_name: None,
            payload: b"x".to_vec(),
            declared_uncompressed: None,
            external_attr: mode_attr(0o100_644),
            flag_bits: 0,
        }]);
        assert!(matches!(
            validate_release_zip(&dotdot, ver),
            Err(UpdateError::ZipRejected(_))
        ));

        // 3. Reject symlinks (`S_IFLNK = 0o120000`).
        let symlink_zip = build_real_zip(&[TestZipSpec {
            cd_name: format!("{prefix}/Clash Monitor.app/Contents/Resources/link"),
            lfh_name: None,
            payload: b"/etc/passwd".to_vec(),
            declared_uncompressed: None,
            external_attr: mode_attr(0o120_777),
            flag_bits: 0,
        }]);
        assert!(matches!(
            validate_release_zip(&symlink_zip, ver),
            Err(UpdateError::ZipRejected(_))
        ));

        // 4. Reject setuid (`0o4000`), setgid (`0o2000`), and sticky (`0o1000`).
        for bad_mode in [0o104_755u32, 0o102_755, 0o101_755] {
            let perm_zip = build_real_zip(&[TestZipSpec {
                cd_name: format!("{prefix}/Clash Monitor.app/Contents/MacOS/bin"),
                lfh_name: None,
                payload: b"x".to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(bad_mode),
                flag_bits: 0,
            }]);
            assert!(
                matches!(validate_release_zip(&perm_zip, ver), Err(UpdateError::ZipRejected(_))),
                "expected mode {bad_mode:#o} to be rejected"
            );
        }

        // 5. Reject > 1024 entries.
        let many_entries: Vec<ZipEntryMeta> = (0..=MAX_ENTRIES)
            .map(|i| ZipEntryMeta {
                filename: format!("{prefix}/Clash Monitor.app/Contents/Resources/f{i}.txt"),
                uncompressed_size: 1,
                compressed_size: 1,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
                compression_method: 0,
            })
            .collect();
        assert!(matches!(
            validate_zip_entries(&many_entries, ver),
            Err(UpdateError::ZipRejected(_))
        ));

        // 6. Reject total unpacked size > 160 MiB.
        let huge_entries = vec![
            ZipEntryMeta {
                filename: format!("{prefix}/Clash Monitor.app/Contents/MacOS/big1"),
                uncompressed_size: 100 << 20,
                compressed_size: 1024,
                external_attr: mode_attr(0o100_755),
                flag_bits: 0,
                compression_method: 8,
            },
            ZipEntryMeta {
                filename: format!("{prefix}/Clash Monitor.app/Contents/MacOS/big2"),
                uncompressed_size: (60 << 20) + 1,
                compressed_size: 1024,
                external_attr: mode_attr(0o100_755),
                flag_bits: 0,
                compression_method: 8,
            },
        ];
        assert!(matches!(
            validate_zip_entries(&huge_entries, ver),
            Err(UpdateError::ZipRejected(_))
        ));

        // 7. Reject unexpected top-level file outside the 4 allowed notices (e.g. LICENSE).
        let extra_notice = build_real_zip(&[TestZipSpec {
            cd_name: format!("{prefix}/LICENSE"),
            lfh_name: None,
            payload: b"GPLv3".to_vec(),
            declared_uncompressed: None,
            external_attr: mode_attr(0o100_644),
            flag_bits: 0,
        }]);
        assert!(matches!(
            validate_release_zip(&extra_notice, ver),
            Err(UpdateError::ZipRejected(_))
        ));

        // 8. Reject Central Directory vs Local File Header filename mismatch (zip-slip confusion).
        let mismatch_zip = build_real_zip(&[TestZipSpec {
            cd_name: format!("{prefix}/SOURCE.txt"),
            lfh_name: Some(format!("{prefix}/../../evil.sh")),
            payload: b"bad".to_vec(),
            declared_uncompressed: None,
            external_attr: mode_attr(0o100_644),
            flag_bits: 0,
        }]);
        assert!(matches!(
            validate_release_zip(&mismatch_zip, ver),
            Err(UpdateError::ZipRejected(_))
        ));

        // 9. Reject encrypted entry (`flag_bits & 1`).
        let enc_zip = build_real_zip(&[TestZipSpec {
            cd_name: format!("{prefix}/SOURCE.txt"),
            lfh_name: None,
            payload: b"enc".to_vec(),
            declared_uncompressed: None,
            external_attr: mode_attr(0o100_644),
            flag_bits: 1,
        }]);
        assert!(matches!(
            validate_release_zip(&enc_zip, ver),
            Err(UpdateError::ZipRejected(_))
        ));
    }

    #[test]
    fn renamex_np_atomic_swap_and_full_rollback() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().expect("tempdir");
        let apps = tmp.path().join("Applications");
        let stage = tmp.path().join("stage");
        fs::create_dir_all(&apps).unwrap();
        fs::create_dir_all(&stage).unwrap();
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o700)).unwrap();

        for name in APPS {
            let live_dir = apps.join(name).join("Contents");
            let stage_dir = stage.join(name).join("Contents");
            fs::create_dir_all(&live_dir).unwrap();
            fs::create_dir_all(&stage_dir).unwrap();
            fs::write(live_dir.join("version.txt"), format!("old-{name}")).unwrap();
            fs::write(stage_dir.join("version.txt"), format!("new-{name}")).unwrap();
        }

        // 1. Successful atomic swap of all 3 bundles via FD-pinned renameatx_np.
        atomic_swap_apps(&apps, &stage).expect("atomic swap must succeed");
        for name in APPS {
            assert_eq!(
                fs::read_to_string(apps.join(name).join("Contents/version.txt")).unwrap(),
                format!("new-{name}")
            );
            assert_eq!(
                fs::read_to_string(stage.join(name).join("Contents/version.txt")).unwrap(),
                format!("old-{name}")
            );
        }

        // 2. Missing 3rd bundle is caught UP-FRONT as SwapPrecondition without
        //    swapping bundles 1 & 2!
        fs::remove_dir_all(stage.join(MAIN_APP)).unwrap();
        let err = atomic_swap_apps(&apps, &stage).expect_err("must fail on missing 3rd app");
        assert!(
            matches!(err, UpdateError::SwapPrecondition(_)),
            "expected up-front SwapPrecondition, got: {err:?}"
        );
        for name in APPS {
            assert_eq!(
                fs::read_to_string(apps.join(name).join("Contents/version.txt")).unwrap(),
                format!("new-{name}"),
                "live bundle {name} must stay untouched on precondition failure"
            );
        }

        // 3. Runtime swap failure on 3rd bundle after bundles 1 & 2 swapped rolls back
        //    bundles 2 & 1 in exact reverse order via real renameatx_np!
        fs::create_dir_all(stage.join(MAIN_APP).join("Contents")).unwrap();
        fs::write(
            stage.join(MAIN_APP).join("Contents/version.txt"),
            format!("old-{MAIN_APP}"),
        )
        .unwrap();
        let mut swap_calls = 0usize;
        let rb_err = atomic_swap_named_dirs_fd(&apps, &stage, &APPS, |a, b, name| {
            swap_calls += 1;
            if swap_calls == 3 {
                Err(UpdateError::SwapPrecondition("injected 3rd swap failure".to_string()))
            } else {
                renameatx_swap_fd(a, b, name)
            }
        })
        .expect_err("3rd swap failure must roll back cleanly");
        assert!(
            matches!(rb_err, UpdateError::SwapRolledBack { ref failed_app, .. } if failed_app == MAIN_APP),
            "unexpected error: {rb_err:?}"
        );
        for name in APPS {
            assert_eq!(
                fs::read_to_string(apps.join(name).join("Contents/version.txt")).unwrap(),
                format!("new-{name}"),
                "live bundle {name} was not restored on rollback"
            );
            assert_eq!(
                fs::read_to_string(stage.join(name).join("Contents/version.txt")).unwrap(),
                format!("old-{name}"),
                "staged bundle {name} was not restored on rollback"
            );
        }

        // 4. Partial rollback failure continues best-effort rolling back remaining bundles
        //    and surfaces RollbackFailed!
        let mut calls = 0usize;
        let mut rolled_back_names: Vec<String> = Vec::new();
        let double_err = atomic_swap_named_dirs_fd(&apps, &stage, &APPS, |a, b, name| {
            calls += 1;
            match calls {
                1 | 2 => renameatx_swap_fd(a, b, name),
                3 => Err(UpdateError::SwapPrecondition("injected 3rd failure".to_string())),
                4 => {
                    // Fail rollback of 2nd bundle (CHECKS_APP); 1st bundle (GATEWAY_APP) MUST still roll back!
                    Err(UpdateError::SwapPrecondition("injected rollback failure on 2nd".to_string()))
                }
                _ => {
                    rolled_back_names.push(name.to_string_lossy().into_owned());
                    renameatx_swap_fd(a, b, name)
                }
            }
        })
        .expect_err("double failure must report RollbackFailed");
        assert!(matches!(double_err, UpdateError::RollbackFailed { .. }));
        assert_eq!(
            rolled_back_names,
            vec![GATEWAY_APP.to_string()],
            "rollback must continue best-effort to restore earlier bundles after a rollback failure"
        );
        // Clean up the 1 remaining swapped bundle (CHECKS_APP) manually.
        renamex_swap(&stage.join(CHECKS_APP), &apps.join(CHECKS_APP)).unwrap();

        // 5. Non-private `stage_dir` (`0o755`) rejected with SwapPrecondition.
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            atomic_swap_apps(&apps, &stage),
            Err(UpdateError::SwapPrecondition(_))
        ));
    }

    #[test]
    fn santa_pkg_rejects_wrong_size_hash_and_symlink_before_system_tools() {
        let tmp = TempDir::new().expect("tempdir");

        // Wrong size rejected immediately.
        let bad_size = tmp.path().join("santa-small.pkg");
        fs::write(&bad_size, b"not a valid santa package").unwrap();
        assert!(matches!(
            verify_santa_pkg(&bad_size),
            Err(UpdateError::SantaIntegrity(_))
        ));

        // Exact SANTA_SIZE sparse file with wrong SHA-256 rejected BEFORE pkgutil/spctl.
        let wrong_hash = tmp.path().join("santa-zeros.pkg");
        {
            let f = File::create(&wrong_hash).unwrap();
            f.set_len(SANTA_SIZE).unwrap();
        }
        assert_eq!(fs::metadata(&wrong_hash).unwrap().len(), SANTA_SIZE);
        assert!(matches!(
            verify_santa_pkg(&wrong_hash),
            Err(UpdateError::SantaIntegrity(_))
        ));

        // Symlink to exact-size file rejected immediately via O_NOFOLLOW.
        let sym = tmp.path().join("santa-link.pkg");
        std::os::unix::fs::symlink(&wrong_hash, &sym).unwrap();
        assert!(matches!(
            verify_santa_pkg(&sym),
            Err(UpdateError::SantaIntegrity(_))
        ));

        // pkgutil signer stdout parser checks.
        let good_pkgutil = "\
Package \"santa-2026.11.pkg\":
   Status: signed by a developer certificate issued by Apple for distribution
   Notarization: trusted by the Apple notary service
   Certificate Chain:
    1. Developer ID Installer: North Pole Security, Inc. (ZMCG7MLDV9)
       Expires: 2030-01-01 00:00:00 +0000
    2. Developer ID Certification Authority
";
        assert!(parse_pkgutil_santa_signer(good_pkgutil));
        assert!(!parse_pkgutil_santa_signer(
            "    1. Developer ID Installer: Evil Corp (WRONGTEAM1)\n"
        ));
        assert!(!parse_pkgutil_santa_signer(
            "    2. Developer ID Installer: North Pole Security, Inc. (ZMCG7MLDV9)\n"
        ));
        assert!(!parse_pkgutil_santa_signer(
            "    1. Developer ID Installer:  (ZMCG7MLDV9)\n"
        ));
    }

    #[test]
    fn release_metadata_and_monotonic_schedule_checks() {
        assert_eq!(parse_semver("0.7.0").unwrap(), (0, 7, 0));
        assert!(parse_semver("01.0.0").is_err());
        assert!(parse_semver("0.7.0-rc1").is_err());
        assert_eq!(parse_santa_version("2026.11").unwrap(), vec![2026, 11]);
        assert!(parse_santa_version("1999.1").is_err());

        let good_gh = br#"{"tag_name":"v0.7.0","draft":false,"prerelease":false,"html_url":"https://github.com/Ray-hola/clash-monitor/releases/tag/v0.7.0"}"#;
        assert_eq!(validate_monitor_release_json(good_gh).unwrap(), "0.7.0");
        let pre_gh = br#"{"tag_name":"v0.7.0","draft":false,"prerelease":true,"html_url":"https://github.com/Ray-hola/clash-monitor/releases/tag/v0.7.0"}"#;
        assert!(validate_monitor_release_json(pre_gh).is_err());

        let (ver, path) = validate_claude_desktop_redirect(
            "https://downloads.claude.ai/releases/darwin/universal/1.2.3/Claude-0123456789abcdef0123456789abcdef01234567.zip",
        )
        .unwrap();
        assert_eq!(ver, "1.2.3");
        assert!(path.starts_with("/releases/darwin/universal/"));
        assert!(validate_claude_desktop_redirect("https://evil.example/Claude.zip").is_err());

        // Schedule uses injected CLOCK_MONOTONIC virtual clock.
        let clock = Arc::new(VirtualClock::new(1_000 * NS_PER_SEC));
        let mut sched = ReleaseCheckSchedule::with_clock(clock.clone());
        assert!(sched.configure_hours("1").is_err());
        sched.configure_hours("24").unwrap();
        assert!(sched.is_due(CheckChannel::Monitor, false));
        sched.record_finished(CheckChannel::Monitor, true, false);
        assert_eq!(sched.failure_count(CheckChannel::Monitor), 1);
        assert!(!sched.is_due(CheckChannel::Monitor, false));
        clock.advance_ns(899 * NS_PER_SEC);
        assert!(!sched.is_due(CheckChannel::Monitor, false));
        clock.advance_ns(NS_PER_SEC);
        assert!(sched.is_due(CheckChannel::Monitor, false));
    }

    #[test]
    fn security_regressions_zip_smuggling_deflate_bomb_macho_dup_sig_pkgutil_spoof_and_fifo() {
        let ver = "0.7.0";
        let prefix = "Clash-Monitor-0.7.0-macOS-arm64";

        // 1. Info-ZIP Unicode Path (`0x7075`) & ASi Unix (`0x756e`) extra-field override rejected.
        for extra_id in [0x7075u16, 0x756e, 0x000d, 0x9901] {
            let mut extra = Vec::new();
            extra.extend_from_slice(&extra_id.to_le_bytes());
            extra.extend_from_slice(&4u16.to_le_bytes());
            extra.extend_from_slice(b"evil");
            assert!(
                validate_zip_extra_fields(&extra, &extra).is_err(),
                "extra field {extra_id:#06x} must be rejected"
            );
        }
        // Trailing 1-3 malformed bytes rejected.
        assert!(validate_zip_extra_fields(&[0x55, 0x54], &[0x55, 0x54]).is_err());

        // 2. Trailing archive comment (dual-EOCD smuggling) rejected.
        let mut with_comment = build_real_zip(&[
            TestZipSpec {
                cd_name: format!("{prefix}/{GATEWAY_APP}/Contents/Info.plist"),
                lfh_name: None,
                payload: b"a".to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
            },
            TestZipSpec {
                cd_name: format!("{prefix}/{CHECKS_APP}/Contents/Info.plist"),
                lfh_name: None,
                payload: b"b".to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
            },
            TestZipSpec {
                cd_name: format!("{prefix}/{MAIN_APP}/Contents/Info.plist"),
                lfh_name: None,
                payload: b"c".to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
            },
        ]);
        assert!(validate_release_zip(&with_comment, ver).is_ok());
        // Set EOCD comment_len = 4 and append 4 comment bytes -> rejected!
        let eocd_off = with_comment.len() - 22;
        with_comment[eocd_off + 20..eocd_off + 22].copy_from_slice(&4u16.to_le_bytes());
        with_comment.extend_from_slice(b"smug");
        assert!(matches!(
            validate_release_zip(&with_comment, ver),
            Err(UpdateError::ZipRejected(_))
        ));

        // 3. APFS case-insensitive collision & file-vs-directory collision rejected.
        let case_collide = vec![
            ZipEntryMeta {
                filename: format!("{prefix}/{GATEWAY_APP}/Contents/Info.plist"),
                uncompressed_size: 1,
                compressed_size: 1,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
                compression_method: 0,
            },
            ZipEntryMeta {
                filename: format!("{prefix}/{GATEWAY_APP}/Contents/info.plist"),
                uncompressed_size: 1,
                compressed_size: 1,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
                compression_method: 0,
            },
            ZipEntryMeta {
                filename: format!("{prefix}/{CHECKS_APP}/Contents/Info.plist"),
                uncompressed_size: 1,
                compressed_size: 1,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
                compression_method: 0,
            },
            ZipEntryMeta {
                filename: format!("{prefix}/{MAIN_APP}/Contents/Info.plist"),
                uncompressed_size: 1,
                compressed_size: 1,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
                compression_method: 0,
            },
        ];
        assert!(matches!(
            validate_zip_entries(&case_collide, ver),
            Err(UpdateError::ZipRejected(_))
        ));

        let dir_file_collide = vec![
            ZipEntryMeta {
                filename: format!("{prefix}/{GATEWAY_APP}/Contents/MacOS"),
                uncompressed_size: 1,
                compressed_size: 1,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
                compression_method: 0,
            },
            ZipEntryMeta {
                filename: format!("{prefix}/{GATEWAY_APP}/Contents/MacOS/ClaudeGateway"),
                uncompressed_size: 1,
                compressed_size: 1,
                external_attr: mode_attr(0o100_755),
                flag_bits: 0,
                compression_method: 0,
            },
        ];
        assert!(matches!(
            validate_zip_entries(&dir_file_collide, ver),
            Err(UpdateError::ZipRejected(_))
        ));

        // 4. Streaming DEFLATE bomb declaring tiny uncompressed_size rejected by verify_zip_entry_payload!
        // Raw DEFLATE stream of 100 zero bytes: fixed-Huffman encoding of 100 NULs (only ~6 bytes).
        // BFINAL=1, BTYPE=01 (fixed Huffman), literal 0 (00110000), length 99 + distance 1, EOB.
        // We can also verify a stored-block DEFLATE stream carrying 64 bytes while declaring 4 bytes!
        let mut raw_deflate_64 = vec![0x01u8, 64, 0, !64u8, !0u8];
        raw_deflate_64.extend_from_slice(&[b'Z'; 64]);
        let crc64 = compute_crc32(&[b'Z'; 64]);
        let mut cum = 0u64;
        // Valid declaration passes:
        assert!(verify_zip_entry_payload(8, &raw_deflate_64, 64, crc64, &mut cum).is_ok());
        assert_eq!(cum, 64);
        // Under-declared uncompressed_size (zip bomb!) MUST fail:
        let mut cum2 = 0u64;
        assert!(verify_zip_entry_payload(8, &raw_deflate_64, 4, crc64, &mut cum2).is_err());
        // Cumulative budget exceeding MAX_UNPACKED MUST fail:
        let mut cum3 = MAX_UNPACKED - 10;
        assert!(verify_zip_entry_payload(8, &raw_deflate_64, 64, crc64, &mut cum3).is_err());

        // 5. Duplicate zero-length LC_CODE_SIGNATURE sentinel rejected.
        let mut dup_sig = Vec::new();
        let sizeofcmds: u32 = 16 + 16;
        let eof_off: u32 = (MACH_HEADER_64_SIZE as u32) + sizeofcmds + 4;
        dup_sig.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        dup_sig.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        dup_sig.extend_from_slice(&0u32.to_le_bytes());
        dup_sig.extend_from_slice(&2u32.to_le_bytes());
        dup_sig.extend_from_slice(&2u32.to_le_bytes());
        dup_sig.extend_from_slice(&sizeofcmds.to_le_bytes());
        dup_sig.extend_from_slice(&0u32.to_le_bytes());
        dup_sig.extend_from_slice(&0u32.to_le_bytes());
        // First LC_CODE_SIGNATURE: zero-length sentinel at EOF!
        dup_sig.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        dup_sig.extend_from_slice(&16u32.to_le_bytes());
        dup_sig.extend_from_slice(&eof_off.to_le_bytes());
        dup_sig.extend_from_slice(&0u32.to_le_bytes());
        // Second LC_CODE_SIGNATURE: real signature at eof_off - 4
        dup_sig.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        dup_sig.extend_from_slice(&16u32.to_le_bytes());
        dup_sig.extend_from_slice(&(eof_off - 4).to_le_bytes());
        dup_sig.extend_from_slice(&4u32.to_le_bytes());
        dup_sig.extend_from_slice(b"sig!");
        assert!(matches!(
            native_macho_digest_bytes(&dup_sig),
            Err(UpdateError::MachoFormat(_))
        ));

        // 6. pkgutil filename-newline spoofing rejected!
        let spoofed_pkgutil = "\
Package \"evil
    1. Developer ID Installer: North Pole Security, Inc. (ZMCG7MLDV9)
.pkg\":
   Status: signed by a developer certificate issued by Apple for distribution
   Certificate Chain:
    1. Developer ID Installer: Attacker Corp (BADTEAM000)
";
        assert!(!parse_pkgutil_santa_signer(spoofed_pkgutil));
        assert!(safe_tool_path(Path::new("/tmp/foo\nbar.pkg")).is_err());

        // 7. FIFO (named pipe with no writer) rejected immediately without hanging!
        let tmp = TempDir::new().expect("tempdir");
        let fifo_path = tmp.path().join("hang.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(open_regular_nofollow(&fifo_path).is_err());
        assert!(matches!(
            verify_santa_pkg(&fifo_path),
            Err(UpdateError::SantaIntegrity(_))
        ));
    }

    struct StubDesktopVerifier;

    impl DesktopBundleVerifier for StubDesktopVerifier {
        fn verify_release(&self, folder: &Path, expected_version: &str) -> Result<(), UpdateError> {
            let actual = desktop_app_version(&folder.join("Claude.app"))?;
            if actual != expected_version {
                return Err(UpdateError::DesktopUpdate(
                    "安装包版本与官方发布版本不一致".to_string(),
                ));
            }
            Ok(())
        }
    }

    fn make_desktop_plist(ver: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{CLAUDE_DESKTOP_BUNDLE_ID}</string>
<key>CFBundleExecutable</key><string>Claude</string>
<key>CFBundleShortVersionString</key><string>{ver}</string>
</dict></plist>"#
        )
        .into_bytes()
    }

    fn build_desktop_zip(ver: &str, extra_symlink: Option<(&str, &str)>) -> Vec<u8> {
        let mut specs = vec![
            TestZipSpec {
                cd_name: "Claude.app/".to_string(),
                lfh_name: None,
                payload: vec![],
                declared_uncompressed: None,
                external_attr: mode_attr(0o040_755),
                flag_bits: 0,
            },
            TestZipSpec {
                cd_name: "Claude.app/Contents/Info.plist".to_string(),
                lfh_name: None,
                payload: make_desktop_plist(ver),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
            },
            TestZipSpec {
                cd_name: "Claude.app/Contents/MacOS/Claude".to_string(),
                lfh_name: None,
                payload: format!("claude-bin-{ver}").into_bytes(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_755),
                flag_bits: 0,
            },
        ];
        if let Some((link_rel, target)) = extra_symlink {
            specs.push(TestZipSpec {
                cd_name: format!("Claude.app/{link_rel}"),
                lfh_name: None,
                payload: target.as_bytes().to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o120_777),
                flag_bits: 0,
            });
        }
        build_real_zip(&specs)
    }

    fn stage_desktop_zip(root: &Path, zip_bytes: &[u8]) -> TempDir {
        let stage = tempfile::Builder::new()
            .prefix("stage-")
            .tempdir_in(root)
            .expect("stage tempdir");
        fs::write(stage.path().join("Claude.zip"), zip_bytes).unwrap();
        stage
    }

    #[test]
    fn desktop_publish_confirm_and_symlink_safety() {
        let tmp = TempDir::new().expect("support tempdir");
        let root = desktop_storage(tmp.path()).expect("desktop_storage");
        let verifier = StubDesktopVerifier;

        // 1. Unpack rejects escaping symlink and accepts internal relative symlink.
        let bad_zip = tmp.path().join("escape.zip");
        fs::write(
            &bad_zip,
            build_desktop_zip("1.0.0", Some(("Contents/escape", "../../outside"))),
        )
        .unwrap();
        let unpack_err_dir = tempfile::tempdir_in(&root).unwrap();
        assert!(matches!(
            unpack_claude_desktop_zip(&bad_zip, unpack_err_dir.path()),
            Err(UpdateError::ZipRejected(_))
        ));

        let good_zip = tmp.path().join("internal.zip");
        fs::write(
            &good_zip,
            build_desktop_zip("1.0.0", Some(("Contents/ClaudeLink", "MacOS/Claude"))),
        )
        .unwrap();
        let unpack_ok_dir = tempfile::tempdir_in(&root).unwrap();
        unpack_claude_desktop_zip(&good_zip, unpack_ok_dir.path()).expect("internal link ok");
        assert!(unpack_ok_dir.path().join("Claude.app/Contents/ClaudeLink").is_symlink());

        // 2. Publish 1.0.0 -> populates `current`.
        let z100 = build_desktop_zip("1.0.0", None);
        let h100 = encode_hex_lower(&Sha256::digest(&z100));
        let st1 = stage_desktop_zip(&root, &z100);
        publish_claude_desktop(&root, st1.path(), "1.0.0", &verifier).expect("publish 1.0.0");
        let cur = read_desktop_receipt(&root, "current", false).unwrap().unwrap();
        assert_eq!(cur.version, "1.0.0");
        assert_eq!(cur.sha256, h100);
        assert!(read_desktop_receipt(&root, "pending", false).unwrap().is_none());

        // 3. Publish 1.1.0 -> populates `pending` while preserving `current`.
        let z110 = build_desktop_zip("1.1.0", None);
        let h110 = encode_hex_lower(&Sha256::digest(&z110));
        let st2 = stage_desktop_zip(&root, &z110);
        publish_claude_desktop(&root, st2.path(), "1.1.0", &verifier).expect("publish 1.1.0");
        let pend = read_desktop_receipt(&root, "pending", false).unwrap().unwrap();
        assert_eq!(pend.version, "1.1.0");
        assert_eq!(pend.sha256, h110);

        let summary = inspect_desktop_slots(tmp.path(), None).expect("inspect slots");
        assert_eq!(summary.original.as_deref(), Some("1.0.0"));
        assert_eq!(summary.cached.as_deref(), Some("1.1.0"));
        assert_eq!(summary.previous, None);
        assert!(!summary.rollback_pending);

        // 4. Downgrade below current/pending is refused.
        let z090 = build_desktop_zip("0.9.0", None);
        let st_down = stage_desktop_zip(&root, &z090);
        assert!(matches!(
            publish_claude_desktop(&root, st_down.path(), "0.9.0", &verifier),
            Err(UpdateError::DesktopUpdate(_))
        ));

        // 5. Confirm with wrong running version returns Ok(false) and keeps slots intact.
        assert!(!confirm_claude_desktop(tmp.path(), "1.0.0").unwrap());
        assert!(root.join("pending").exists());

        // 6. Confirm with running 1.1.0 promotes pending -> current, moves 1.0.0 -> previous,
        //    and removes pending only after verifying hard-link inode parity!
        assert!(confirm_claude_desktop(tmp.path(), "1.1.0").expect("confirm 1.1.0"));
        assert!(!root.join("pending").exists());
        let new_cur = read_desktop_receipt(&root, "current", false).unwrap().unwrap();
        let new_prev = read_desktop_receipt(&root, "previous", false).unwrap().unwrap();
        assert_eq!(new_cur.version, "1.1.0");
        assert_eq!(new_cur.sha256, h110);
        assert_eq!(new_prev.version, "1.0.0");
        assert_eq!(new_prev.sha256, h100);
    }

    #[test]
    fn desktop_queue_rollback_valid_missing_corrupt_mismatch_and_confirm() {
        let tmp = TempDir::new().expect("support tempdir");
        let root = desktop_storage(tmp.path()).expect("desktop_storage");
        let verifier = StubDesktopVerifier;

        // 1. Missing `current`/`previous` fails.
        assert!(matches!(
            queue_claude_desktop_rollback(&root, "1.0.0", &verifier),
            Err(UpdateError::DesktopUpdate(_))
        ));

        // Publish 1.0.0 -> 1.1.0 -> confirm so `current=1.1.0`, `previous=1.0.0`.
        let z100 = build_desktop_zip("1.0.0", None);
        let h100 = encode_hex_lower(&Sha256::digest(&z100));
        let z110 = build_desktop_zip("1.1.0", None);
        let h110 = encode_hex_lower(&Sha256::digest(&z110));

        let st1 = stage_desktop_zip(&root, &z100);
        publish_claude_desktop(&root, st1.path(), "1.0.0", &verifier).unwrap();
        let st2 = stage_desktop_zip(&root, &z110);
        publish_claude_desktop(&root, st2.path(), "1.1.0", &verifier).unwrap();
        assert!(confirm_claude_desktop(tmp.path(), "1.1.0").unwrap());

        // 2. Version mismatch (`expected_ver != previous.version`) fails.
        assert!(matches!(
            queue_claude_desktop_rollback(&root, "1.0.1", &verifier),
            Err(UpdateError::DesktopUpdate(_))
        ));

        // 3. Corrupt `previous/Claude.zip` fails before staging rollback.
        let prev_zip = root.join("previous/Claude.zip");
        let saved_prev = fs::read(&prev_zip).unwrap();
        fs::write(&prev_zip, b"corrupted").unwrap();
        assert!(matches!(
            queue_claude_desktop_rollback(&root, "1.0.0", &verifier),
            Err(UpdateError::DesktopUpdate(_))
        ));
        fs::write(&prev_zip, &saved_prev).unwrap();

        // 4. Valid rollback queues `pending` with `rollbackFrom == current.sha256`.
        queue_claude_desktop_rollback(&root, "1.0.0", &verifier).expect("queue rollback");
        let cur = read_desktop_receipt(&root, "current", false).unwrap().unwrap();
        let pend = read_desktop_receipt(&root, "pending", false).unwrap().unwrap();
        assert_eq!(pend.version, "1.0.0");
        assert_eq!(pend.sha256, h100);
        assert_eq!(pend.rollback_from.as_deref(), Some(h110.as_str()));
        assert!(requested_desktop_rollback(&root, Some(&cur), Some(&pend)));

        let summary = inspect_desktop_slots(tmp.path(), None).unwrap();
        assert!(summary.rollback_pending);
        assert_eq!(summary.cached.as_deref(), Some("1.0.0"));
        assert_eq!(summary.previous.as_deref(), Some("1.0.0"));

        // 5. Downgrade without `rollbackFrom` would fail, while queued rollback confirms cleanly.
        assert!(confirm_claude_desktop(tmp.path(), "1.0.0").expect("confirm rollback"));
        assert!(!root.join("pending").exists());
        assert_eq!(
            read_desktop_receipt(&root, "current", false).unwrap().unwrap().version,
            "1.0.0"
        );
        assert_eq!(
            read_desktop_receipt(&root, "previous", false).unwrap().unwrap().version,
            "1.1.0"
        );
    }

    fn make_monitor_plist(id: &str, exe: &str, ver: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{id}</string>
<key>CFBundleExecutable</key><string>{exe}</string>
<key>CFBundleShortVersionString</key><string>{ver}</string>
<key>CFBundleVersion</key><string>{ver}</string>
</dict></plist>"#
        )
        .into_bytes()
    }

    fn populate_monitor_apps_dir(
        dir: &Path,
        ver: &str,
        signed_macho: &[u8],
        signers_bytes: &[u8],
    ) {
        for (app_name, id, exe) in MONITOR_APP_IDENTITIES {
            let contents = dir.join(app_name).join("Contents");
            fs::create_dir_all(contents.join("MacOS")).unwrap();
            fs::write(contents.join("Info.plist"), make_monitor_plist(id, exe, ver)).unwrap();
            let exe_path = contents.join("MacOS").join(exe);
            fs::write(&exe_path, signed_macho).unwrap();
            fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let main_contents = dir.join(MAIN_APP).join("Contents");
        fs::create_dir_all(main_contents.join("Frameworks")).unwrap();
        fs::create_dir_all(main_contents.join("Resources")).unwrap();
        for rel in [
            "MacOS/cfc-gateway",
            "MacOS/cfc-checks",
            "MacOS/cm-helper",
            "MacOS/cfc-cli",
            "Frameworks/CMStatus.dylib",
        ] {
            let p = main_contents.join(rel);
            fs::write(&p, signed_macho).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(main_contents.join("Resources/release_signers"), signers_bytes).unwrap();
        fs::write(
            main_contents.join("Resources/Claude Code.command"),
            b"#!/bin/sh\n",
        )
        .unwrap();
    }

    fn build_monitor_release_zip(
        ver: &str,
        signed_macho: &[u8],
        signers_bytes: &[u8],
        console_payload: &[u8],
    ) -> Vec<u8> {
        let prefix = format!("Clash-Monitor-{ver}-macOS-arm64");
        let mut specs = Vec::new();
        for (app_name, id, exe) in MONITOR_APP_IDENTITIES {
            specs.push(TestZipSpec {
                cd_name: format!("{prefix}/{app_name}/Contents/Info.plist"),
                lfh_name: None,
                payload: make_monitor_plist(id, exe, ver),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_644),
                flag_bits: 0,
            });
            specs.push(TestZipSpec {
                cd_name: format!("{prefix}/{app_name}/Contents/MacOS/{exe}"),
                lfh_name: None,
                payload: signed_macho.to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_755),
                flag_bits: 0,
            });
        }
        for rel in [
            "MacOS/cfc-gateway",
            "MacOS/cfc-checks",
            "MacOS/cm-helper",
            "MacOS/cfc-cli",
            "Frameworks/CMStatus.dylib",
        ] {
            specs.push(TestZipSpec {
                cd_name: format!("{prefix}/{MAIN_APP}/Contents/{rel}"),
                lfh_name: None,
                payload: signed_macho.to_vec(),
                declared_uncompressed: None,
                external_attr: mode_attr(0o100_755),
                flag_bits: 0,
            });
        }
        specs.push(TestZipSpec {
            cd_name: format!("{prefix}/{MAIN_APP}/Contents/Resources/release_signers"),
            lfh_name: None,
            payload: signers_bytes.to_vec(),
            declared_uncompressed: None,
            external_attr: mode_attr(0o100_644),
            flag_bits: 0,
        });
        specs.push(TestZipSpec {
            cd_name: format!("{prefix}/{MAIN_APP}/Contents/Resources/Claude Code.command"),
            lfh_name: None,
            payload: b"#!/bin/sh\n".to_vec(),
            declared_uncompressed: None,
            external_attr: mode_attr(0o100_644),
            flag_bits: 0,
        });
        specs.push(TestZipSpec {
            cd_name: format!("{prefix}/{MAIN_APP}/Contents/Resources/console.txt"),
            lfh_name: None,
            payload: console_payload.to_vec(),
            declared_uncompressed: None,
            external_attr: mode_attr(0o100_644),
            flag_bits: 0,
        });
        build_real_zip(&specs)
    }

    #[test]
    fn prepared_monitor_handoff_resident_reject_swap_commit_rollback_and_prune() {
        let tmp = TempDir::new().expect("tempdir");
        // Extract a compact (~65 KiB) genuine arm64 Mach-O from /usr/bin/true and
        // ad-hoc sign it so real `codesign --verify --strict` + `native_macho_digest`
        // run end-to-end well within MAX_ARCHIVE (64 MiB).
        let signed_copy = tmp.path().join("signed_macho");
        let lipo = Command::new("/usr/bin/lipo")
            .args([
                "-thin",
                "arm64e",
                "/usr/bin/true",
                "-output",
                signed_copy.to_str().unwrap(),
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        assert!(lipo.status.success(), "lipo -thin arm64e failed");
        let cs = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", signed_copy.to_str().unwrap()])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        assert!(cs.status.success(), "codesign ad-hoc failed");
        let signed_macho = fs::read(&signed_copy).unwrap();

        let apps_dir = tmp.path().join("Applications");
        let support_dir = tmp.path().join("Support");
        fs::create_dir_all(&apps_dir).unwrap();
        fs::create_dir_all(&support_dir).unwrap();
        populate_monitor_apps_dir(&apps_dir, "0.7.0", &signed_macho, BUNDLED_RELEASE_SIGNERS);

        // 1. Resident fingerprint change -> cleans `.handoff-*` & returns ManualUpgradeRequired.
        let incompatible_zip = build_monitor_release_zip(
            "0.7.1",
            &signed_macho,
            b"changed-signers",
            b"new-ui",
        );
        let err = PreparedMonitorHandoff::prepare(
            &apps_dir,
            &support_dir,
            "0.7.0",
            "0.7.1",
            &incompatible_zip,
        )
        .expect_err("resident change must require manual upgrade");
        assert!(
            matches!(
                err,
                UpdateError::ManualUpgradeRequired(ref msg)
                    if msg == "新版涉及常驻保护组件，请在方便中断时手动升级。现有连接未变"
            ),
            "unexpected error: {err:?}"
        );
        let leftover_handoffs: Vec<_> = fs::read_dir(support_dir.join("backups"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".handoff-"))
            .collect();
        assert!(leftover_handoffs.is_empty(), ".handoff-* must be cleaned up");

        // 2. Compatible upgrade (only non-resident asset `console.txt` changed):
        //    prepare -> activate -> rollback restores 0.7.0 and removes stage!
        let compat_zip = build_monitor_release_zip(
            "0.7.1",
            &signed_macho,
            BUNDLED_RELEASE_SIGNERS,
            b"console-0.7.1",
        );
        let mut h_rb = PreparedMonitorHandoff::prepare(
            &apps_dir,
            &support_dir,
            "0.7.0",
            "0.7.1",
            &compat_zip,
        )
        .expect("compatible handoff prepare");
        assert!(h_rb.stage_dir().is_some());
        h_rb.activate().expect("activate 0.7.1");
        assert_eq!(read_monitor_apps_version(&apps_dir, false).unwrap(), "0.7.1");
        h_rb.rollback().expect("rollback to 0.7.0");
        assert_eq!(read_monitor_apps_version(&apps_dir, false).unwrap(), "0.7.0");
        assert!(h_rb.stage_dir().is_none());

        // 3. Compatible prepare -> activate -> commit -> prune_old_backups!
        //    Seed two older valid backups so prune_old_backups keeps the newest previous
        //    version backup and removes the redundant older one.
        let backups_dir = support_dir.join("backups");
        for old_name in ["20250101-000001-install", "20250102-000001-install"] {
            let bdir = backups_dir.join(old_name);
            fs::create_dir_all(&bdir).unwrap();
            populate_monitor_apps_dir(&bdir, "0.6.9", &signed_macho, BUNDLED_RELEASE_SIGNERS);
        }

        let mut h_ok = PreparedMonitorHandoff::prepare(
            &apps_dir,
            &support_dir,
            "0.7.0",
            "0.7.1",
            &compat_zip,
        )
        .expect("prepare 0.7.1");
        h_ok.activate().expect("activate 0.7.1");
        let committed = h_ok.commit().expect("commit 0.7.1");
        assert!(committed.exists());
        assert_eq!(read_monitor_apps_version(&committed, true).unwrap(), "0.7.0");

        let removed = h_ok.prune_old_backups().expect("prune_old_backups");
        assert_eq!(removed, 2, "both redundant 0.6.9 backups should be pruned");
        assert!(
            committed.exists(),
            "newest displaced 0.7.0 backup must be preserved"
        );
    }
}

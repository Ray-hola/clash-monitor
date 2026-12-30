//! Built-in Mihomo runtime directory manager, supply-chain binary verifier,
//! `nobody`-isolated process supervisor, bounded redacted stderr ring buffer,
//! and strict 4-operation Unix socket broker client (`work/core.sock`) for
//! `cm-helper` (`docs/M-1-ARCHITECTURE-DECISIONS.md` §3.3, §3.4, §3.5, §6).
//!
//! Security invariants enforced by this module:
//! - Zero YAML parsing crates (Zero-YAML Root TCB).
//! - All monotonic timestamps & cooldowns use `libc::CLOCK_MONOTONIC` integer
//!   nanoseconds (`MonotonicNs` via [`crate::ffi::monotonic_now_ns`]) — NEVER
//!   `std::time::Instant` (which pauses across macOS system sleep).
//! - Runtime tree (`/private/var/run/clash-monitor-<uid>` in production, or a
//!   caller-supplied base directory for unprivileged unit tests) is opened and
//!   manipulated strictly with `O_NOFOLLOW` / `O_DIRECTORY` + `openat`/`fstat`/
//!   `fchown`/`fchmod`/`renameat` and serialized with exclusive `helper.lock`.
//! - Binary supply-chain verification opens the candidate binary with
//!   `O_RDONLY | O_NOFOLLOW`, computes SHA-256 over the exact bytes read from
//!   that open FD, requires a constant-time match against the pinned digest,
//!   and atomically writes those exact verified bytes to `bin/mihomo` (`0550`).
//! - `nobody` identity is resolved dynamically via `getpwnam_r("nobody")` as
//!   unsigned `u32` (macOS `4294967294 = 0xffff_fffe`, never hardcoded `65534`).
//! - Child process `pre_exec` performs ONLY async-signal-safe syscalls:
//!   `setsid()`, `setrlimit(RLIMIT_CORE, 0)`, and (when dropping privileges)
//!   `setgroups(1, &nobody_gid)` + `setgid` + `setuid` + identity self-check.
//! - Termination uses `killpg` on the child's session/process group on both
//!   async `stop()` and synchronous `Drop`.
//! - `work/core.sock` HTTP/1.1 client exposes ONLY the 4 safe brokered
//!   operations (`get_configs`, `get_proxies`, `select_proxy`, `probe_leaf_delay`)
//!   with zero secret leakage.

use crate::config::{parse_strict_json_bytes_with_limits, StrictJsonLimits};
use crate::ffi::{self, ListenerResult, NS_PER_SEC};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::{Child, ChildStderr, Command};
use tokio::task::JoinHandle;

/// Darwin `KAUTH_UID_NONE` (`<sys/kauth.h>`): `~(uid_t)0 - 100`.
const KAUTH_UID_NONE: u32 = u32::MAX - 100;
/// Darwin `KAUTH_GID_NONE` (`<sys/kauth.h>`): `~(gid_t)0 - 100`.
const KAUTH_GID_NONE: u32 = u32::MAX - 100;

/// Maximum proxy entries accepted from untrusted `work/core.sock` `/proxies`.
const MAX_CORE_PROXIES: usize = 2_048;
/// Maximum member entries in a single group's `all` array from `/proxies`.
const MAX_CORE_GROUP_MEMBERS: usize = 2_048;
/// Maximum serialized redacted `/proxies` graph budget (strictly below `MAX_IPC_FRAME`).
const MAX_REDACTED_PROXIES_BYTES: usize = 768 * 1024;
/// Maximum chunk count accepted by the HTTP/1.1 chunked body reader.
const MAX_HTTP_CHUNKS: usize = 16_384;
/// Maximum extra wire framing overhead above `max_body_bytes` in chunked responses.
const MAX_HTTP_CHUNK_WIRE_OVERHEAD: usize = 64 * 1024;
/// Maximum recursive depth when clearing `work/`.
const MAX_WORK_CLEAR_DEPTH: usize = 16;
/// Maximum directory entries deleted during a single `work/` recursive clear.
const MAX_WORK_CLEAR_ENTRIES: usize = 16_384;

extern "C" {
    fn pthread_setugid_np(uid: libc::uid_t, gid: libc::gid_t) -> libc::c_int;
}

/// RAII per-thread credential drop guard (`pthread_setugid_np`) for root `cm-helper`
/// when connecting to `nobody`-writable `work/core.sock` so a symlink race can NEVER
/// connect root to a `0600 root:wheel` socket.
struct ThreadUgidGuard {
    active: bool,
}

impl ThreadUgidGuard {
    fn enter(uid: u32, gid: u32) -> Result<Self, RunnerError> {
        // SAFETY: Darwin per-thread credential override (`<unistd.h>`).
        let rc = unsafe { pthread_setugid_np(uid, gid) };
        if rc != 0 {
            return Err(RunnerError::Io(format!(
                "pthread_setugid_np({uid}, {gid}) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Self { active: true })
    }
}

impl Drop for ThreadUgidGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: Restores process credentials on this thread (`KAUTH_UID_NONE`/`KAUTH_GID_NONE`).
            let rc = unsafe { pthread_setugid_np(KAUTH_UID_NONE, KAUTH_GID_NONE) };
            assert_eq!(
                rc,
                0,
                "failed to restore thread credentials via pthread_setugid_np(KAUTH_UID_NONE, KAUTH_GID_NONE): {}",
                io::Error::last_os_error()
            );
            self.active = false;
        }
    }
}

// ===========================================================================
// 1. Constants & Sleep-Advancing Monotonic Clock Abstraction
// ===========================================================================

/// Integer nanoseconds from `libc::clock_gettime(libc::CLOCK_MONOTONIC)`.
pub type MonotonicNs = u64;

/// Production canonical runtime base directory (no `/var` symlink).
pub const PRODUCTION_RUNTIME_BASE: &str = "/private/var/run";

/// Directory name prefix under the runtime base (`clash-monitor-<uid>`).
pub const RUNTIME_DIR_PREFIX: &str = "clash-monitor-";

/// Built-in Mihomo local proxy listener port (`127.0.0.1:17893`).
pub const MANAGED_PROXY_PORT: u16 = 17893;

/// Maximum candidate `mihomo` binary size accepted by the supply-chain verifier (128 MiB).
pub const MAX_MIHOMO_BINARY_BYTES: usize = 128 * 1024 * 1024;

/// Maximum `cfg/config.json` byte length (`MAX_MANAGED_CONFIG_BYTES`, §0 / §3.3).
pub const MAX_CONFIG_JSON_BYTES: usize = 512 * 1024;

/// Maximum HTTP/1.1 response header block size accepted from `work/core.sock`.
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Maximum HTTP/1.1 response header lines accepted from `work/core.sock`.
pub const MAX_HTTP_HEADERS: usize = 64;

/// Maximum response body size for `GET /configs` (64 KiB).
pub const MAX_CONFIGS_RESPONSE_BYTES: usize = 64 * 1024;

/// Maximum response body size for `GET /proxies` (1 MiB).
pub const MAX_PROXIES_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum response body size for `PUT /proxies/<group>` (4 KiB).
pub const MAX_SELECT_RESPONSE_BYTES: usize = 4 * 1024;

/// Maximum response body size for `GET /proxies/<leaf>/delay` (4 KiB).
pub const MAX_DELAY_RESPONSE_BYTES: usize = 4 * 1024;

/// Maximum allowed proxy group DAG depth (§6.1 / §6.2).
pub const MAX_DAG_DEPTH: usize = 4;

/// Maximum UTF-8 byte length of a proxy or group identifier (§6.2).
pub const MAX_PROXY_NAME_BYTES: usize = 128;

/// Minimum allowed `timeout_ms` for `probe_leaf_delay` (§3.3).
pub const MIN_DELAY_TIMEOUT_MS: u64 = 500;

/// Maximum allowed `timeout_ms` for `probe_leaf_delay` (§3.3).
pub const MAX_DELAY_TIMEOUT_MS: u64 = 5_000;

/// Default `timeout_ms` for leaf delay probes (§0).
pub const DEFAULT_DELAY_TIMEOUT_MS: u64 = 3_500;

/// Expected HTTP status code requested by `probe_leaf_delay` (§0).
pub const DELAY_PROBE_EXPECTED_STATUS: u16 = 204;

/// Per-node delay probe cooldown in nanoseconds (`3s` on `CLOCK_MONOTONIC`, §0 / §3.3).
pub const DELAY_PROBE_COOLDOWN_NS: MonotonicNs = 3 * NS_PER_SEC;

/// Maximum entries tracked in the per-node cooldown table (memory DoS bound).
const MAX_COOLDOWN_TRACKED_NODES: usize = 256;

/// Nanoseconds per millisecond.
const NS_PER_MS: u64 = 1_000_000;

/// Default HTTP timeout for fast control calls (`/configs`, `/proxies`, `PUT`).
pub const DEFAULT_CORE_HTTP_TIMEOUT: Duration = Duration::from_secs(2);

/// Default graceful `SIGTERM` wait before escalating to `SIGKILL` via `killpg`.
pub const DEFAULT_STOP_GRACE_TIMEOUT: Duration = Duration::from_secs(3);

/// Default bounded stderr ring buffer line capacity.
pub const DEFAULT_STDERR_MAX_LINES: usize = 128;

/// Default bounded stderr ring buffer total byte capacity (16 KiB).
pub const DEFAULT_STDERR_MAX_BYTES: usize = 16 * 1024;

/// Default maximum length of any single stored stderr line (512 bytes).
pub const DEFAULT_STDERR_MAX_LINE_BYTES: usize = 512;

/// Maximum Darwin `sockaddr_un.sun_path` byte length (excluding trailing NUL).
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 103;

/// Optional compile-time pinned `Contents/Helpers/mihomo` SHA-256 hex digest.
pub const PINNED_MIHOMO_SHA256: Option<&str> = option_env!("CM_MIHOMO_SHA256");

/// Fixed server-side allowlisted connectivity test URLs (`failover.py::TEST_URLS`,
/// `gateway-rs/src/digest.rs::TEST_URLS`, §0 / §3.3).
pub const TEST_URLS: &[&str] = &[
    "http://www.gstatic.com/generate_204",
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
];

/// Sleep-advancing monotonic clock source returning exact integer nanoseconds.
pub trait MonotonicClock: Send + Sync + fmt::Debug {
    fn now_ns(&self) -> MonotonicNs;
}

/// Production monotonic clock backed by `libc::clock_gettime(libc::CLOCK_MONOTONIC)`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemMonotonicClock;

impl MonotonicClock for SystemMonotonicClock {
    #[inline]
    fn now_ns(&self) -> MonotonicNs {
        ffi::monotonic_now_ns()
    }
}

// ===========================================================================
// 2. Errors
// ===========================================================================

/// Errors produced by runtime directory management, binary verification,
/// process supervision, and `work/core.sock` broker operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerError {
    /// Caller supplied an invalid parameter (sentinel UID, empty path, invalid digest syntax).
    InvalidArgument(String),
    /// Dynamic `getpwnam_r("nobody")` lookup failed or resolved to an unsafe ID.
    NobodyLookupFailed(String),
    /// Runtime directory failed `O_NOFOLLOW` / `O_DIRECTORY`, ownership, or mode validation.
    RuntimeDirViolation(String),
    /// Another helper instance already holds exclusive `helper.lock`.
    AlreadyLocked(PathBuf),
    /// Candidate binary SHA-256 did not match the pinned expected digest.
    BinaryUntrusted { expected: String, actual: String },
    /// Candidate binary failed `O_NOFOLLOW`, regular-file, setuid, or size validation.
    BinaryVerificationFailed(String),
    /// Spawning or configuring the child Mihomo process failed.
    ProcessSpawnFailed(String),
    /// Operation required a running Mihomo child process.
    ProcessNotRunning,
    /// `work/core.sock` path failed symlink/socket/length validation.
    SocketInvalid(String),
    /// HTTP/1.1 framing, smuggling defense, size bound, or JSON payload violation.
    HttpProtocol(String),
    /// Core socket request timed out.
    Timeout(String),
    /// `select_proxy` target violated the `select != GLOBAL` or member whitelist.
    SelectForbidden(String),
    /// Post-select live proxy graph failed DAG, `GLOBAL`, `now`, or leaf verification.
    DagVerificationFailed(String),
    /// `probe_leaf_delay` target is not an allowed leaf proxy node.
    NotALeaf(String),
    /// `probe_leaf_delay` URL is not in [`TEST_URLS`].
    DisallowedTestUrl(String),
    /// `probe_leaf_delay` `timeout_ms` is outside `500..=5000`.
    InvalidTimeoutMs(u64),
    /// Global delay probe concurrency slot (`1`) is already in use.
    ProbeBusy,
    /// Per-node `3s` delay probe cooldown is still active.
    ProbeRateLimited { retry_after_ms: u64 },
    /// Core reported non-200 or zero delay for a leaf probe.
    ProbeNoResponse { status: u16, detail: String },
    /// Underlying OS I/O error (never embeds secrets).
    Io(String),
}

impl fmt::Display for RunnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::NobodyLookupFailed(msg) => write!(f, "nobody lookup failed: {msg}"),
            Self::RuntimeDirViolation(msg) => write!(f, "runtime directory violation: {msg}"),
            Self::AlreadyLocked(path) => {
                write!(f, "runtime directory lock already held: {}", path.display())
            }
            Self::BinaryUntrusted { expected, actual } => write!(
                f,
                "mihomo binary SHA-256 mismatch (expected {expected}, got {actual})"
            ),
            Self::BinaryVerificationFailed(msg) => {
                write!(f, "mihomo binary verification failed: {msg}")
            }
            Self::ProcessSpawnFailed(msg) => write!(f, "failed to spawn mihomo: {msg}"),
            Self::ProcessNotRunning => f.write_str("managed mihomo process is not running"),
            Self::SocketInvalid(msg) => write!(f, "invalid core socket: {msg}"),
            Self::HttpProtocol(msg) => write!(f, "core.sock HTTP protocol error: {msg}"),
            Self::Timeout(msg) => write!(f, "core.sock request timeout: {msg}"),
            Self::SelectForbidden(msg) => write!(f, "proxy select forbidden: {msg}"),
            Self::DagVerificationFailed(msg) => {
                write!(f, "post-select proxy DAG verification failed: {msg}")
            }
            Self::NotALeaf(msg) => write!(f, "proxy target is not a leaf node: {msg}"),
            Self::DisallowedTestUrl(url) => {
                write!(f, "delay probe URL {url:?} is not in fixed TEST_URLS")
            }
            Self::InvalidTimeoutMs(ms) => write!(
                f,
                "delay probe timeout_ms {ms} outside {MIN_DELAY_TIMEOUT_MS}..={MAX_DELAY_TIMEOUT_MS}"
            ),
            Self::ProbeBusy => f.write_str("another leaf delay probe is already in flight"),
            Self::ProbeRateLimited { retry_after_ms } => {
                write!(f, "leaf delay probe rate-limited (retry after {retry_after_ms}ms)")
            }
            Self::ProbeNoResponse { status, detail } => {
                write!(f, "leaf delay probe failed (HTTP {status}): {detail}")
            }
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for RunnerError {}

// ===========================================================================
// 3. Dynamic `nobody` Lookup (Unsigned u32, Never Hardcoded 65534)
// ===========================================================================

/// Dynamically resolved `nobody` account credentials (`uid`, `gid` as unsigned `u32`).
///
/// On macOS, `nobody` resolves to `4294967294` (`0xffff_fffe`), NOT `65534`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NobodyIdentity {
    pub uid: u32,
    pub gid: u32,
}

/// Dynamically look up the OS `nobody` user via thread-safe `libc::getpwnam_r("nobody")`.
///
/// Preserves unsigned `u32` IDs (such as macOS `4294967294`), never hardcodes
/// `65534` or any numeric fallback, and fails closed if `nobody` is missing or
/// resolves to root (`0`) or the invalid sentinel (`u32::MAX`).
pub fn lookup_nobody() -> Result<NobodyIdentity, RunnerError> {
    let name = CString::new("nobody").expect("static string contains no NUL");

    // SAFETY: `sysconf(_SC_GETPW_R_SIZE_MAX)` is a read-only POSIX query.
    let hinted = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    let mut buf_len: usize = if hinted > 0 {
        (hinted as usize).clamp(1024, 65_536)
    } else {
        4096
    };

    loop {
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let mut buf = vec![0u8; buf_len];

        // SAFETY: `name` is NUL-terminated, `pwd` and `result` are valid aligned
        // stack slots, and `buf` has length `buf_len`.
        let rc = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };

        if rc == libc::ERANGE && buf_len < 65_536 {
            buf_len = (buf_len * 2).min(65_536);
            continue;
        }
        if rc != 0 {
            return Err(RunnerError::NobodyLookupFailed(format!(
                "getpwnam_r(\"nobody\") failed: {}",
                io::Error::from_raw_os_error(rc)
            )));
        }
        if result.is_null() {
            return Err(RunnerError::NobodyLookupFailed(
                "passwd database has no \"nobody\" entry".into(),
            ));
        }

        let uid: u32 = pwd.pw_uid;
        let gid: u32 = pwd.pw_gid;
        if uid == 0 || gid == 0 || uid == u32::MAX || gid == u32::MAX {
            return Err(RunnerError::NobodyLookupFailed(format!(
                "unsafe nobody identity resolved (uid={uid}, gid={gid})"
            )));
        }

        return Ok(NobodyIdentity { uid, gid });
    }
}

// ===========================================================================
// 4. Low-Level Safe FD & Crypto Helpers
// ===========================================================================

fn path_to_cstring(path: &Path) -> Result<CString, RunnerError> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(RunnerError::InvalidArgument("path must not be empty".into()));
    }
    CString::new(bytes)
        .map_err(|_| RunnerError::InvalidArgument("path contains interior NUL".into()))
}

fn single_component_cstring(name: &str) -> Result<CString, RunnerError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.as_bytes().contains(&b'/')
        || name.as_bytes().contains(&0)
    {
        return Err(RunnerError::InvalidArgument(format!(
            "invalid single path component: {name:?}"
        )));
    }
    CString::new(name)
        .map_err(|_| RunnerError::InvalidArgument("path component contains interior NUL".into()))
}

fn fstat_fd(fd: &OwnedFd) -> Result<libc::stat, RunnerError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open descriptor and `st` is writable.
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), &mut st) };
    if rc != 0 {
        return Err(RunnerError::Io(format!(
            "fstat failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(st)
}

fn fstatat_nofollow(dir_fd: &OwnedFd, name: &CStr) -> io::Result<Option<libc::stat>> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is valid, `name` is NUL-terminated, `st` is writable.
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        return Ok(Some(st));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        Ok(None)
    } else {
        Err(err)
    }
}

fn fchmod_fd(fd: &OwnedFd, mode: libc::mode_t) -> Result<(), RunnerError> {
    // SAFETY: `fd` is an open file descriptor owned by this struct.
    if unsafe { libc::fchmod(fd.as_raw_fd(), mode) } != 0 {
        return Err(RunnerError::Io(format!(
            "fchmod(0o{:o}) failed: {}",
            mode,
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn fchown_fd(fd: &OwnedFd, uid: u32, gid: u32) -> Result<(), RunnerError> {
    // SAFETY: `fd` is an open file descriptor owned by this struct.
    if unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) } != 0 {
        return Err(RunnerError::Io(format!(
            "fchown(uid={uid}, gid={gid}) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn fsync_fd(fd: &OwnedFd) -> Result<(), RunnerError> {
    // SAFETY: `fd` is an open file descriptor.
    if unsafe { libc::fsync(fd.as_raw_fd()) } != 0 {
        return Err(RunnerError::Io(format!(
            "fsync failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn fsync_dir_best_effort(fd: &OwnedFd) {
    // SAFETY: `fd` is an open directory descriptor; best-effort durability sync.
    unsafe {
        let _ = libc::fsync(fd.as_raw_fd());
    }
}

fn open_dir_path(path: &Path, reject_ancestor_symlinks: bool) -> Result<OwnedFd, RunnerError> {
    if reject_ancestor_symlinks {
        if !path.is_absolute() {
            return Err(RunnerError::RuntimeDirViolation(format!(
                "strict directory path {} must be absolute",
                path.display()
            )));
        }
        let root_c = CString::new("/").expect("static string has no NUL");
        // SAFETY: Opening `/` with O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC.
        let raw_root = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_root < 0 {
            return Err(RunnerError::RuntimeDirViolation(format!(
                "failed to open root directory '/': {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `raw_root >= 0` is a freshly opened unique FD.
        let mut cur_fd = unsafe { OwnedFd::from_raw_fd(raw_root) };

        for comp in path.components() {
            match comp {
                Component::RootDir | Component::CurDir => continue,
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(RunnerError::RuntimeDirViolation(format!(
                        "directory path {} contains forbidden component",
                        path.display()
                    )));
                }
                Component::Normal(seg) => {
                    let c_seg = CString::new(seg.as_bytes()).map_err(|_| {
                        RunnerError::InvalidArgument("path component contains interior NUL".into())
                    })?;
                    // Walk component-by-component with O_NOFOLLOW | O_DIRECTORY so no
                    // ancestor (e.g. `/var` or `/tmp`) nor target may be a symlink.
                    // SAFETY: `cur_fd` is a valid directory FD; `c_seg` is a single component.
                    let raw = unsafe {
                        libc::openat(
                            cur_fd.as_raw_fd(),
                            c_seg.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if raw < 0 {
                        let err = io::Error::last_os_error();
                        return Err(RunnerError::RuntimeDirViolation(format!(
                            "failed to traverse {} component {:?} with O_NOFOLLOW|O_DIRECTORY: {err}",
                            path.display(),
                            seg
                        )));
                    }
                    // SAFETY: `raw >= 0` is a freshly opened unique FD.
                    let next_fd = unsafe { OwnedFd::from_raw_fd(raw) };
                    let st = fstat_fd(&next_fd)?;
                    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                        return Err(RunnerError::RuntimeDirViolation(format!(
                            "component {:?} of {} is not a directory",
                            seg,
                            path.display()
                        )));
                    }
                    cur_fd = next_fd;
                }
            }
        }
        return Ok(cur_fd);
    }

    let c_path = path_to_cstring(path)?;
    // SAFETY: `c_path` is a valid NUL-terminated path.
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let err = io::Error::last_os_error();
        return Err(RunnerError::RuntimeDirViolation(format!(
            "failed to open directory {} with O_NOFOLLOW|O_DIRECTORY: {err}",
            path.display()
        )));
    }
    // SAFETY: `raw >= 0` is a freshly opened unique FD.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let st = fstat_fd(&fd)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(RunnerError::RuntimeDirViolation(format!(
            "{} is not a directory",
            path.display()
        )));
    }
    Ok(fd)
}

fn ensure_subdir(
    parent_fd: &OwnedFd,
    name: &str,
    mode: libc::mode_t,
    allowed_existing_uids: &[u32],
    chown_target: Option<(u32, u32)>,
) -> Result<OwnedFd, RunnerError> {
    let c_name = single_component_cstring(name)?;

    // Create with restrictive `0o700` first to close the transient BSD GID-inheritance
    // permission window before `fchown_fd` + `fchmod_fd(mode)`.
    // SAFETY: `parent_fd` is a valid directory FD and `c_name` is a single component.
    let mk_rc = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), c_name.as_ptr(), 0o700) };
    if mk_rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(RunnerError::RuntimeDirViolation(format!(
                "mkdirat({name}) failed: {err}"
            )));
        }
    }

    // Open with O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC to reject symlink/file races.
    let raw = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let err = io::Error::last_os_error();
        return Err(RunnerError::RuntimeDirViolation(format!(
            "openat({name}, O_DIRECTORY|O_NOFOLLOW) failed: {err}"
        )));
    }
    // SAFETY: `raw >= 0` is a freshly opened unique FD.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let st = fstat_fd(&fd)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(RunnerError::RuntimeDirViolation(format!(
            "runtime entry {name} is not a directory"
        )));
    }
    if !allowed_existing_uids.contains(&st.st_uid) {
        return Err(RunnerError::RuntimeDirViolation(format!(
            "runtime directory {name} has unexpected owner uid {} (allowed: {:?})",
            st.st_uid, allowed_existing_uids
        )));
    }

    if let Some((uid, gid)) = chown_target {
        fchown_fd(&fd, uid, gid)?;
    }
    fchmod_fd(&fd, mode)?;
    Ok(fd)
}

/// Generate `n_bytes` of CSPRNG randomness encoded as lowercase hex (`2 * n_bytes` chars).
fn random_hex(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    // SAFETY: Darwin `arc4random_buf` fills any writable byte buffer and never fails.
    unsafe {
        libc::arc4random_buf(buf.as_mut_ptr().cast::<libc::c_void>(), buf.len());
    }
    encode_lower_hex(&buf)
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute lowercase hexadecimal SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_lower_hex(&digest)
}

/// Return `true` strictly for a 64-character lowercase hexadecimal SHA-256 string.
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Constant-time equality comparison over equal-length byte slices.
fn ct_eq_slices(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Write `bytes` to a unique `O_CREAT | O_EXCL | O_NOFOLLOW` temp file inside
/// `dir_fd`, `fsync`, apply optional `fchown` and final `fchmod`, verify the
/// destination is not a symlink, and atomically `renameat` into `target_name`.
fn atomic_write_in_dir(
    dir_fd: &OwnedFd,
    target_name: &str,
    tmp_prefix: &str,
    bytes: &[u8],
    initial_mode: libc::mode_t,
    final_mode: libc::mode_t,
    chown_target: Option<(u32, u32)>,
) -> Result<(), RunnerError> {
    let c_target = single_component_cstring(target_name)?;

    // Reject a pre-existing symlink at target_name before creating anything.
    if let Some(st) = fstatat_nofollow(dir_fd, &c_target).map_err(|e| {
        RunnerError::RuntimeDirViolation(format!("fstatat({target_name}) failed: {e}"))
    })? {
        let kind = st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK || kind != libc::S_IFREG {
            return Err(RunnerError::RuntimeDirViolation(format!(
                "refusing to replace non-regular/symlink target {target_name}"
            )));
        }
    }

    // Create exclusive temp file inside the validated directory FD.
    let (tmp_c_name, tmp_fd) = {
        let mut created = None;
        for _ in 0..8 {
            let candidate = format!(".{tmp_prefix}.tmp.{}", random_hex(8));
            let c_tmp = single_component_cstring(&candidate)?;
            // SAFETY: `dir_fd` is a valid directory FD; `c_tmp` is a single component.
            let raw = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    c_tmp.as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    initial_mode as libc::c_uint,
                )
            };
            if raw >= 0 {
                // SAFETY: `raw >= 0` is a freshly created unique FD.
                created = Some((c_tmp, unsafe { OwnedFd::from_raw_fd(raw) }));
                break;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EEXIST) {
                continue;
            }
            return Err(RunnerError::Io(format!(
                "openat temp file for {target_name} failed: {err}"
            )));
        }
        created.ok_or_else(|| {
            RunnerError::Io(format!(
                "failed to allocate unique temp filename for {target_name}"
            ))
        })?
    };

    // Write full payload, fsync, fchown, fchmod, then close before atomic renameat.
    let write_res: Result<(), RunnerError> = (|| {
        // Ensure initial mode is restrictive regardless of process umask.
        fchmod_fd(&tmp_fd, initial_mode)?;
        let mut file = File::from(tmp_fd);
        file.write_all(bytes)
            .map_err(|e| RunnerError::Io(format!("write_all({target_name}) failed: {e}")))?;
        let owned = OwnedFd::from(file);
        fsync_fd(&owned)?;
        if let Some((uid, gid)) = chown_target {
            fchown_fd(&owned, uid, gid)?;
        }
        fchmod_fd(&owned, final_mode)?;
        drop(owned);

        // Re-check destination is not a symlink right before renameat.
        if let Some(st) = fstatat_nofollow(dir_fd, &c_target).map_err(|e| {
            RunnerError::RuntimeDirViolation(format!("fstatat({target_name}) failed: {e}"))
        })? {
            let kind = st.st_mode & libc::S_IFMT;
            if kind == libc::S_IFLNK || kind != libc::S_IFREG {
                return Err(RunnerError::RuntimeDirViolation(format!(
                    "refusing to replace non-regular/symlink target {target_name}"
                )));
            }
        }

        // SAFETY: Both names are single components inside `dir_fd`.
        if unsafe {
            libc::renameat(
                dir_fd.as_raw_fd(),
                tmp_c_name.as_ptr(),
                dir_fd.as_raw_fd(),
                c_target.as_ptr(),
            )
        } != 0
        {
            return Err(RunnerError::Io(format!(
                "renameat to {target_name} failed: {}",
                io::Error::last_os_error()
            )));
        }
        fsync_dir_best_effort(dir_fd);
        Ok(())
    })();

    if write_res.is_err() {
        // Best-effort cleanup of temp file on failure.
        unsafe {
            let _ = libc::unlinkat(dir_fd.as_raw_fd(), tmp_c_name.as_ptr(), 0);
        }
    }

    write_res
}

/// Remove a regular file or socket inside `dir_fd` (ignoring `ENOENT`), refusing symlinks.
fn safe_unlink_in_dir(
    dir_fd: &OwnedFd,
    name: &str,
    allow_socket: bool,
) -> Result<bool, RunnerError> {
    let c_name = single_component_cstring(name)?;
    let Some(st) = fstatat_nofollow(dir_fd, &c_name)
        .map_err(|e| RunnerError::RuntimeDirViolation(format!("fstatat({name}) failed: {e}")))?
    else {
        return Ok(false);
    };
    let kind = st.st_mode & libc::S_IFMT;
    if kind == libc::S_IFLNK {
        return Err(RunnerError::RuntimeDirViolation(format!(
            "refusing to unlink unexpected symlink {name}"
        )));
    }
    let allowed = kind == libc::S_IFREG || (allow_socket && kind == libc::S_IFSOCK);
    if !allowed {
        return Err(RunnerError::RuntimeDirViolation(format!(
            "refusing to unlink unexpected file type at {name}"
        )));
    }
    // SAFETY: `dir_fd` is valid and `c_name` is a single component.
    if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0) } != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        return Err(RunnerError::Io(format!("unlinkat({name}) failed: {err}")));
    }
    Ok(true)
}

/// Depth- and entry-bounded recursive directory cleaner using strictly `openat`
/// (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`) and `unlinkat`, removing symlinks
/// directly without ever following them.
fn clear_dir_recursive(dir_fd: &OwnedFd) -> Result<(), RunnerError> {
    let mut deleted = 0usize;
    clear_dir_recursive_inner(dir_fd, 0, &mut deleted)
}

fn clear_dir_recursive_inner(
    dir_fd: &OwnedFd,
    depth: usize,
    deleted: &mut usize,
) -> Result<(), RunnerError> {
    if depth > MAX_WORK_CLEAR_DEPTH {
        return Err(RunnerError::RuntimeDirViolation(format!(
            "directory nesting exceeded maximum cleanup depth {MAX_WORK_CLEAR_DEPTH}"
        )));
    }
    // SAFETY: `dir_fd` is a valid open directory FD.
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(RunnerError::Io(format!(
            "F_DUPFD_CLOEXEC failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: Rewind duplicated FD before `fdopendir`.
    unsafe {
        libc::lseek(dup_fd, 0, libc::SEEK_SET);
    }
    // SAFETY: `dup_fd` is a valid owned directory descriptor.
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(dup_fd);
        }
        return Err(RunnerError::Io(format!("fdopendir failed: {err}")));
    }

    let mut names: Vec<CString> = Vec::new();
    loop {
        // SAFETY: `dirp` is a valid open `DIR*`.
        let entry = unsafe { libc::readdir(dirp) };
        if entry.is_null() {
            break;
        }
        // SAFETY: `d_name` is NUL-terminated inside `dirent`.
        let cname = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = cname.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(cname.to_owned());
        if deleted.saturating_add(names.len()) > MAX_WORK_CLEAR_ENTRIES {
            unsafe {
                libc::closedir(dirp);
            }
            return Err(RunnerError::RuntimeDirViolation(format!(
                "directory cleanup exceeded entry cap {MAX_WORK_CLEAR_ENTRIES}"
            )));
        }
    }
    // SAFETY: Always close `dirp` (which also closes `dup_fd`).
    unsafe {
        libc::closedir(dirp);
    }

    for cname in names {
        *deleted = deleted.saturating_add(1);
        if *deleted > MAX_WORK_CLEAR_ENTRIES {
            return Err(RunnerError::RuntimeDirViolation(format!(
                "directory cleanup exceeded entry cap {MAX_WORK_CLEAR_ENTRIES}"
            )));
        }
        if let Some(st) = fstatat_nofollow(dir_fd, &cname)
            .map_err(|e| RunnerError::Io(format!("fstatat during cleanup failed: {e}")))?
        {
            if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                // Open child dir without following symlinks and clear recursively first.
                // SAFETY: `dir_fd` is valid and `cname` is a direct child component.
                let raw_sub = unsafe {
                    libc::openat(
                        dir_fd.as_raw_fd(),
                        cname.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if raw_sub < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::ENOENT) {
                        continue;
                    }
                    return Err(RunnerError::Io(format!(
                        "openat subdir during cleanup failed: {err}"
                    )));
                }
                // SAFETY: `raw_sub >= 0` is a freshly opened unique FD.
                let sub_fd = unsafe { OwnedFd::from_raw_fd(raw_sub) };
                clear_dir_recursive_inner(&sub_fd, depth + 1, deleted)?;
                drop(sub_fd);

                // SAFETY: `dir_fd` is valid and `cname` is an empty direct child directory.
                if unsafe {
                    libc::unlinkat(dir_fd.as_raw_fd(), cname.as_ptr(), libc::AT_REMOVEDIR)
                } != 0
                {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ENOENT) {
                        return Err(RunnerError::Io(format!(
                            "unlinkat(AT_REMOVEDIR) during cleanup failed: {err}"
                        )));
                    }
                }
            } else {
                // Regular file, symlink, socket, FIFO, etc.: unlinkat(..., 0) NEVER follows symlinks.
                // SAFETY: Single entry name directly inside `dir_fd`.
                if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), cname.as_ptr(), 0) } != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ENOENT) {
                        return Err(RunnerError::Io(format!(
                            "unlinkat during cleanup failed: {err}"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

// ===========================================================================
// 5. Binary Supply-Chain Verifier (O_RDONLY | O_NOFOLLOW, SHA-256 over Open FD)
// ===========================================================================

/// Metadata for a supply-chain-verified `mihomo` binary installed into `bin/mihomo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedBinary {
    pub path: PathBuf,
    pub sha256: String,
    pub size_bytes: usize,
}

/// Resolve `<bundle>/Contents/Helpers/mihomo` from the helper's own canonical
/// executable path (`<bundle>/Contents/MacOS/cm-helper`), refusing symlinks on
/// `Contents`, `Contents/Helpers`, and `Contents/Helpers/mihomo`.
pub fn locate_bundle_mihomo(helper_exe: &Path) -> Result<PathBuf, RunnerError> {
    if !helper_exe.is_absolute() {
        return Err(RunnerError::BinaryVerificationFailed(
            "helper executable path must be absolute".into(),
        ));
    }
    if helper_exe
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(RunnerError::BinaryVerificationFailed(
            "helper executable path must not contain '..'".into(),
        ));
    }
    let macos_dir = helper_exe.parent().ok_or_else(|| {
        RunnerError::BinaryVerificationFailed("helper path missing parent directory".into())
    })?;
    if macos_dir.file_name() != Some(OsStr::new("MacOS")) {
        return Err(RunnerError::BinaryVerificationFailed(
            "helper executable must reside under Contents/MacOS/".into(),
        ));
    }
    let contents_dir = macos_dir.parent().ok_or_else(|| {
        RunnerError::BinaryVerificationFailed("helper path missing Contents/ directory".into())
    })?;
    if contents_dir.file_name() != Some(OsStr::new("Contents")) {
        return Err(RunnerError::BinaryVerificationFailed(
            "helper executable must reside under Contents/MacOS/".into(),
        ));
    }

    let helpers_dir = contents_dir.join("Helpers");
    let candidate = helpers_dir.join("mihomo");

    // Verify neither Contents nor Contents/Helpers nor mihomo is a symlink.
    for (label, p, expect_dir) in [
        ("Contents", contents_dir, true),
        ("Contents/Helpers", helpers_dir.as_path(), true),
        ("Contents/Helpers/mihomo", candidate.as_path(), false),
    ] {
        let meta = fs::symlink_metadata(p).map_err(|e| {
            RunnerError::BinaryVerificationFailed(format!("cannot stat {label}: {e}"))
        })?;
        if meta.file_type().is_symlink() {
            return Err(RunnerError::BinaryVerificationFailed(format!(
                "{label} must not be a symlink"
            )));
        }
        if expect_dir && !meta.is_dir() {
            return Err(RunnerError::BinaryVerificationFailed(format!(
                "{label} is not a directory"
            )));
        }
        if !expect_dir && !meta.is_file() {
            return Err(RunnerError::BinaryVerificationFailed(format!(
                "{label} is not a regular file"
            )));
        }
    }

    Ok(candidate)
}

/// Open `candidate_path` with component-wise ancestor `openat(O_DIRECTORY | O_NOFOLLOW)`
/// plus `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` on the final file (preventing
/// FIFO hangs and ancestor symlink TOCTOU), verify it is a non-setuid regular file within
/// [`MAX_MIHOMO_BINARY_BYTES`], stream ALL bytes from the open FD into memory while
/// computing SHA-256 (retrying `EINTR`), and require a constant-time match against
/// `expected_sha256`.
///
/// Returning the exact in-memory bytes read from the open FD ensures callers
/// write the verified buffer directly without a second path lookup (zero TOCTOU).
pub fn read_and_verify_binary_sha256(
    candidate_path: &Path,
    expected_sha256: &str,
) -> Result<Vec<u8>, RunnerError> {
    if !is_valid_sha256_hex(expected_sha256) {
        return Err(RunnerError::InvalidArgument(
            "expected_sha256 must be 64 lowercase hexadecimal characters".into(),
        ));
    }
    if !candidate_path.is_absolute()
        || candidate_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(RunnerError::BinaryVerificationFailed(
            "candidate binary path must be clean and absolute".into(),
        ));
    }
    let parent = candidate_path.parent().ok_or_else(|| {
        RunnerError::BinaryVerificationFailed("candidate binary missing parent directory".into())
    })?;
    let file_name = candidate_path.file_name().ok_or_else(|| {
        RunnerError::BinaryVerificationFailed("candidate binary missing file name".into())
    })?;
    let c_name = CString::new(file_name.as_bytes()).map_err(|_| {
        RunnerError::BinaryVerificationFailed("candidate binary name contains NUL".into())
    })?;

    // Walk every ancestor component from `/` with O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
    // (equivalent to Darwin O_NOFOLLOW_ANY with explicit component diagnostics).
    let parent_fd = open_dir_path(parent, true).map_err(|e| {
        RunnerError::BinaryVerificationFailed(format!(
            "candidate binary ancestor validation failed: {e}"
        ))
    })?;

    // Open strictly with O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK so an
    // attacker-planted FIFO or blocking device can NEVER hang root `open()`.
    // SAFETY: `parent_fd` is a validated directory FD; `c_name` is a single component.
    let raw = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw < 0 {
        let err = io::Error::last_os_error();
        return Err(RunnerError::BinaryVerificationFailed(format!(
            "openat(O_RDONLY|O_NOFOLLOW|O_NONBLOCK) failed for candidate binary: {err}"
        )));
    }
    // SAFETY: `raw >= 0` is a freshly opened unique FD.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let st = fstat_fd(&fd)?;

    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(RunnerError::BinaryVerificationFailed(
            "candidate mihomo binary is not a regular file".into(),
        ));
    }
    if (st.st_mode & (libc::S_ISUID | libc::S_ISGID)) != 0 {
        return Err(RunnerError::BinaryVerificationFailed(
            "candidate mihomo binary must not carry setuid or setgid bits".into(),
        ));
    }
    if st.st_size <= 0 {
        return Err(RunnerError::BinaryVerificationFailed(
            "candidate mihomo binary is empty".into(),
        ));
    }
    let stated_size = usize::try_from(st.st_size).map_err(|_| {
        RunnerError::BinaryVerificationFailed("candidate binary size overflow".into())
    })?;
    if stated_size > MAX_MIHOMO_BINARY_BYTES {
        return Err(RunnerError::BinaryVerificationFailed(format!(
            "candidate binary size {stated_size} exceeds maximum {MAX_MIHOMO_BINARY_BYTES}"
        )));
    }

    // Stream from the ALREADY-OPEN verified regular-file FD into memory and SHA-256.
    let mut file = File::from(fd);
    let mut bytes = Vec::with_capacity(stated_size.min(4 * 1024 * 1024));
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 64 * 1024];

    loop {
        let n = match file.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(RunnerError::BinaryVerificationFailed(format!(
                    "failed reading candidate FD: {e}"
                )));
            }
        };
        if n == 0 {
            break;
        }
        if bytes.len().saturating_add(n) > MAX_MIHOMO_BINARY_BYTES {
            return Err(RunnerError::BinaryVerificationFailed(format!(
                "candidate binary grew past maximum {MAX_MIHOMO_BINARY_BYTES} while reading"
            )));
        }
        hasher.update(&chunk[..n]);
        bytes.extend_from_slice(&chunk[..n]);
    }

    if bytes.is_empty() {
        return Err(RunnerError::BinaryVerificationFailed(
            "candidate mihomo binary yielded 0 bytes".into(),
        ));
    }

    let actual = encode_lower_hex(&hasher.finalize());
    if !ct_eq_slices(actual.as_bytes(), expected_sha256.as_bytes()) {
        return Err(RunnerError::BinaryUntrusted {
            expected: expected_sha256.to_owned(),
            actual,
        });
    }

    Ok(bytes)
}

/// Atomically locate `<bundle>/Contents/Helpers/mihomo` from `helper_exe` and
/// verify its SHA-256 over a single `O_NOFOLLOW | O_NONBLOCK` component-walked FD
/// (eliminating the locate-then-open TOCTOU gap).
pub fn open_and_verify_bundle_mihomo(
    helper_exe: &Path,
    expected_sha256: &str,
) -> Result<Vec<u8>, RunnerError> {
    let candidate = locate_bundle_mihomo(helper_exe)?;
    read_and_verify_binary_sha256(&candidate, expected_sha256)
}

// ===========================================================================
// 6. Runtime Directory Manager (`/private/var/run/clash-monitor-<uid>`)
// ===========================================================================

/// Ownership and permission enforcement mode for [`RuntimeDir`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnershipPolicy {
    /// Production root helper layout:
    /// - root, `bin/`, `cfg/`: `0750 root:nobody`
    /// - `bin/mihomo`: `0550 root:nobody`
    /// - `cfg/config.json`: `0440 root:nobody`
    /// - `work/`: `0700 nobody:nobody`
    RootAndNobody(NobodyIdentity),
    /// Unprivileged unit-test layout: verifies current `(uid, gid)` ownership
    /// without invoking privileged `fchown(0, nobody)`, while still enforcing
    /// `O_NOFOLLOW | O_DIRECTORY`, exclusive `helper.lock`, `0750`/`0700`/`0550`/`0440`
    /// permissions, and atomic temp+rename writes.
    CurrentUser { uid: u32, gid: u32 },
}

impl OwnershipPolicy {
    fn expected_owner_uid(self) -> u32 {
        match self {
            Self::RootAndNobody(_) => 0,
            Self::CurrentUser { uid, .. } => uid,
        }
    }

    fn root_group_chown(self) -> Option<(u32, u32)> {
        match self {
            Self::RootAndNobody(nobody) => Some((0, nobody.gid)),
            Self::CurrentUser { .. } => None,
        }
    }

    fn work_chown(self) -> Option<(u32, u32)> {
        match self {
            Self::RootAndNobody(nobody) => Some((nobody.uid, nobody.gid)),
            Self::CurrentUser { .. } => None,
        }
    }

    fn lock_chown(self) -> Option<(u32, u32)> {
        match self {
            Self::RootAndNobody(_) => Some((0, 0)),
            Self::CurrentUser { .. } => None,
        }
    }

    /// Runtime UID/GID under which the spawned Mihomo child is expected to execute.
    pub fn child_identity(self) -> (u32, u32) {
        match self {
            Self::RootAndNobody(nobody) => (nobody.uid, nobody.gid),
            Self::CurrentUser { uid, gid } => (uid, gid),
        }
    }
}

/// Configuration for opening/creating a [`RuntimeDir`].
#[derive(Debug, Clone)]
pub struct RuntimeDirConfig {
    /// Parent directory (e.g. `/private/var/run` in production, or a temp dir in unit tests).
    pub base_dir: PathBuf,
    /// Protected user UID used to name `clash-monitor-<uid>`.
    pub uid: u32,
    /// Ownership policy (`RootAndNobody` in production, `CurrentUser` in unprivileged tests).
    pub ownership: OwnershipPolicy,
    /// If `true`, opens `base_dir` with Darwin `O_NOFOLLOW_ANY` so no ancestor may be a symlink.
    pub reject_ancestor_symlinks: bool,
}

impl RuntimeDirConfig {
    /// Build production configuration targeting `/private/var/run/clash-monitor-<uid>`
    /// with dynamically resolved `nobody` credentials and `O_NOFOLLOW_ANY`.
    pub fn production(uid: u32) -> Result<Self, RunnerError> {
        if uid == 0 || uid == u32::MAX {
            return Err(RunnerError::InvalidArgument(format!(
                "production runtime dir requires non-root non-sentinel uid, got {uid}"
            )));
        }
        let nobody = lookup_nobody()?;
        Ok(Self {
            base_dir: PathBuf::from(PRODUCTION_RUNTIME_BASE),
            uid,
            ownership: OwnershipPolicy::RootAndNobody(nobody),
            reject_ancestor_symlinks: true,
        })
    }

    /// Build an unprivileged configuration rooted at `base_dir` for unit testing.
    pub fn for_unprivileged_tests(
        base_dir: impl Into<PathBuf>,
        uid: u32,
    ) -> Result<Self, RunnerError> {
        if uid == u32::MAX {
            return Err(RunnerError::InvalidArgument(
                "uid must not be u32::MAX sentinel".into(),
            ));
        }
        // SAFETY: POSIX `geteuid`/`getegid` are always safe.
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        Ok(Self {
            base_dir: base_dir.into(),
            uid,
            ownership: OwnershipPolicy::CurrentUser {
                uid: euid,
                gid: egid,
            },
            reject_ancestor_symlinks: false,
        })
    }

    /// Compute the full path `<base_dir>/clash-monitor-<uid>`.
    pub fn runtime_path(&self) -> PathBuf {
        self.base_dir
            .join(format!("{RUNTIME_DIR_PREFIX}{}", self.uid))
    }
}

/// Validated, lock-held runtime directory tree (`bin/`, `cfg/`, `work/`, `helper.lock`).
///
/// All held descriptors carry `O_CLOEXEC` so child processes never inherit them.
#[derive(Debug)]
pub struct RuntimeDir {
    config: RuntimeDirConfig,
    dir_name: String,
    root_path: PathBuf,
    base_fd: OwnedFd,
    root_fd: OwnedFd,
    bin_fd: OwnedFd,
    cfg_fd: OwnedFd,
    work_fd: Arc<OwnedFd>,
    /// Held open for the entire lifetime of `RuntimeDir` to maintain the exclusive `flock`.
    _lock_fd: OwnedFd,
}

impl RuntimeDir {
    /// Open/create and strictly validate the runtime directory tree and acquire
    /// the exclusive non-blocking `helper.lock`, re-verifying `(st_dev, st_ino)`
    /// of both `clash-monitor-<uid>` and `helper.lock` AFTER `flock()` succeeds
    /// to eliminate open-vs-cleanup races.
    pub fn open(config: RuntimeDirConfig) -> Result<Self, RunnerError> {
        if config.uid == u32::MAX {
            return Err(RunnerError::InvalidArgument(
                "uid must not be u32::MAX sentinel".into(),
            ));
        }
        if matches!(config.ownership, OwnershipPolicy::RootAndNobody(_)) && config.uid == 0 {
            return Err(RunnerError::InvalidArgument(
                "production runtime dir uid must be non-zero".into(),
            ));
        }

        let dir_name = format!("{RUNTIME_DIR_PREFIX}{}", config.uid);
        let c_dir_name = single_component_cstring(&dir_name)?;
        let root_path = config.base_dir.join(&dir_name);
        let owner_uid = config.ownership.expected_owner_uid();
        let is_prod = matches!(config.ownership, OwnershipPolicy::RootAndNobody(_));

        // 1. Validate base directory with O_NOFOLLOW | O_DIRECTORY (+ ancestor walk in prod).
        let base_fd = open_dir_path(&config.base_dir, config.reject_ancestor_symlinks)?;
        if is_prod {
            let base_st = fstat_fd(&base_fd)?;
            if base_st.st_uid != 0 {
                return Err(RunnerError::RuntimeDirViolation(format!(
                    "production base directory {} must be owned by root (got uid {})",
                    config.base_dir.display(),
                    base_st.st_uid
                )));
            }
            if (base_st.st_mode & 0o002) != 0 {
                return Err(RunnerError::RuntimeDirViolation(format!(
                    "production base directory {} must not be world-writable",
                    config.base_dir.display()
                )));
            }
        }

        // 2-3. Acquire `root_fd` + exclusive `flock(helper.lock)`, then re-verify
        //      `(st_dev, st_ino)` of BOTH `root_fd` and `lock_fd` against the directory
        //      entries AFTER locking (retrying on concurrent `cleanup()` race).
        let lock_name = single_component_cstring("helper.lock")?;
        let mut locked_pair: Option<(OwnedFd, OwnedFd)> = None;
        for _attempt in 0..5 {
            let root_fd = ensure_subdir(
                &base_fd,
                &dir_name,
                0o750,
                &[owner_uid],
                config.ownership.root_group_chown(),
            )?;

            // SAFETY: `root_fd` is a validated directory FD; `lock_name` is a single component.
            let raw_lock = unsafe {
                libc::openat(
                    root_fd.as_raw_fd(),
                    lock_name.as_ptr(),
                    libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if raw_lock < 0 {
                let err = io::Error::last_os_error();
                return Err(RunnerError::RuntimeDirViolation(format!(
                    "openat(helper.lock, O_NOFOLLOW) failed: {err}"
                )));
            }
            // SAFETY: `raw_lock >= 0` is a freshly opened unique FD.
            let lock_fd = unsafe { OwnedFd::from_raw_fd(raw_lock) };
            let lock_st = fstat_fd(&lock_fd)?;
            if (lock_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(RunnerError::RuntimeDirViolation(
                    "helper.lock is not a regular file".into(),
                ));
            }
            if lock_st.st_uid != owner_uid {
                return Err(RunnerError::RuntimeDirViolation(format!(
                    "helper.lock owned by unexpected uid {} (expected {owner_uid})",
                    lock_st.st_uid
                )));
            }
            if lock_st.st_nlink != 1 {
                return Err(RunnerError::RuntimeDirViolation(format!(
                    "helper.lock has unexpected hard-link count {}",
                    lock_st.st_nlink
                )));
            }
            if let Some((uid, gid)) = config.ownership.lock_chown() {
                fchown_fd(&lock_fd, uid, gid)?;
            }
            fchmod_fd(&lock_fd, 0o600)?;

            // Acquire exclusive non-blocking flock before trusting or mutating subdirs.
            // SAFETY: `lock_fd` is an open regular file descriptor.
            if unsafe { libc::flock(lock_fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Err(RunnerError::AlreadyLocked(root_path.join("helper.lock")));
                }
                return Err(RunnerError::Io(format!("flock(helper.lock) failed: {err}")));
            }

            // Re-verify AFTER flock() that neither `clash-monitor-<uid>` nor `helper.lock`
            // was unlinked or replaced by a racing `cleanup()`.
            let root_fd_st = fstat_fd(&root_fd)?;
            let dir_entry_st = fstatat_nofollow(&base_fd, &c_dir_name).map_err(|e| {
                RunnerError::RuntimeDirViolation(format!("post-flock fstatat({dir_name}) failed: {e}"))
            })?;
            let lock_fd_st = fstat_fd(&lock_fd)?;
            let lock_entry_st = fstatat_nofollow(&root_fd, &lock_name).map_err(|e| {
                RunnerError::RuntimeDirViolation(format!("post-flock fstatat(helper.lock) failed: {e}"))
            })?;

            let dir_matches = dir_entry_st.is_some_and(|st| {
                st.st_dev == root_fd_st.st_dev && st.st_ino == root_fd_st.st_ino
            });
            let lock_matches = lock_entry_st.is_some_and(|st| {
                st.st_dev == lock_fd_st.st_dev
                    && st.st_ino == lock_fd_st.st_ino
                    && st.st_nlink == 1
            });

            if dir_matches && lock_matches {
                locked_pair = Some((root_fd, lock_fd));
                break;
            }
            // Concurrent cleanup unlinked the dir or lock inode before we locked it; retry!
        }

        let (root_fd, lock_fd) = locked_pair.ok_or_else(|| {
            RunnerError::RuntimeDirViolation(
                "helper.lock/runtime directory raced concurrently with cleanup".into(),
            )
        })?;

        // 4. Create/validate `bin/` (`0750 root:nobody`), `cfg/` (`0750 root:nobody`),
        //    and `work/` (`0700 nobody:nobody`).
        let bin_fd = ensure_subdir(
            &root_fd,
            "bin",
            0o750,
            &[owner_uid],
            config.ownership.root_group_chown(),
        )?;
        let cfg_fd = ensure_subdir(
            &root_fd,
            "cfg",
            0o750,
            &[owner_uid],
            config.ownership.root_group_chown(),
        )?;
        let work_allowed_uids: Vec<u32> = match config.ownership {
            OwnershipPolicy::RootAndNobody(nobody) => vec![0, nobody.uid],
            OwnershipPolicy::CurrentUser { uid, .. } => vec![uid],
        };
        let work_fd = Arc::new(ensure_subdir(
            &root_fd,
            "work",
            0o700,
            &work_allowed_uids,
            config.ownership.work_chown(),
        )?);

        // In production, scrub any stale `nobody`-written artifacts in `work/` on open.
        if is_prod {
            clear_dir_recursive(&work_fd)?;
        }

        Ok(Self {
            config,
            dir_name,
            root_path,
            base_fd,
            root_fd,
            bin_fd,
            cfg_fd,
            work_fd,
            _lock_fd: lock_fd,
        })
    }

    /// Convenience constructor for production `/private/var/run/clash-monitor-<uid>`.
    pub fn open_production(uid: u32) -> Result<Self, RunnerError> {
        Self::open(RuntimeDirConfig::production(uid)?)
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.root_path.join("bin")
    }

    pub fn mihomo_bin_path(&self) -> PathBuf {
        self.root_path.join("bin").join("mihomo")
    }

    pub fn cfg_dir(&self) -> PathBuf {
        self.root_path.join("cfg")
    }

    pub fn config_path(&self) -> PathBuf {
        self.root_path.join("cfg").join("config.json")
    }

    pub fn work_dir(&self) -> PathBuf {
        self.root_path.join("work")
    }

    pub fn core_sock_path(&self) -> PathBuf {
        self.root_path.join("work").join("core.sock")
    }

    pub fn lock_path(&self) -> PathBuf {
        self.root_path.join("helper.lock")
    }

    pub fn ownership(&self) -> OwnershipPolicy {
        self.config.ownership
    }

    pub fn uid(&self) -> u32 {
        self.config.uid
    }

    /// Supply-chain verify `candidate_path` (`O_RDONLY | O_NOFOLLOW`, SHA-256 over
    /// open FD) and atomically install the exact verified bytes into `bin/mihomo`
    /// with mode `0550` (`root:nobody` in production).
    pub fn install_verified_binary(
        &self,
        candidate_path: &Path,
        expected_sha256: &str,
    ) -> Result<VerifiedBinary, RunnerError> {
        let verified_bytes = read_and_verify_binary_sha256(candidate_path, expected_sha256)?;
        let size_bytes = verified_bytes.len();

        atomic_write_in_dir(
            &self.bin_fd,
            "mihomo",
            "mihomo",
            &verified_bytes,
            0o700,
            0o550,
            self.config.ownership.root_group_chown(),
        )?;

        Ok(VerifiedBinary {
            path: self.mihomo_bin_path(),
            sha256: expected_sha256.to_owned(),
            size_bytes,
        })
    }

    /// Atomically write `cfg/config.json` (`0440`, `root:nobody` in production)
    /// via temp file + `fsync` + `fchown` + `fchmod(0o440)` + `renameat`.
    pub fn write_config_atomic(&self, config_json_bytes: &[u8]) -> Result<PathBuf, RunnerError> {
        if config_json_bytes.is_empty() {
            return Err(RunnerError::InvalidArgument(
                "config.json payload must not be empty".into(),
            ));
        }
        if config_json_bytes.len() > MAX_CONFIG_JSON_BYTES {
            return Err(RunnerError::InvalidArgument(format!(
                "config.json size {} exceeds maximum {MAX_CONFIG_JSON_BYTES}",
                config_json_bytes.len()
            )));
        }
        // Fail closed if payload is not a valid JSON object (Zero-YAML Root TCB).
        let parsed: Value = serde_json::from_slice(config_json_bytes).map_err(|e| {
            RunnerError::InvalidArgument(format!("config.json is not valid JSON: {e}"))
        })?;
        if !parsed.is_object() {
            return Err(RunnerError::InvalidArgument(
                "config.json top-level value must be a JSON object".into(),
            ));
        }

        atomic_write_in_dir(
            &self.cfg_fd,
            "config.json",
            "config.json",
            config_json_bytes,
            0o600,
            0o440,
            self.config.ownership.root_group_chown(),
        )?;

        Ok(self.config_path())
    }

    /// Remove `cfg/config.json` (used on `StopManagedCore`), ignoring `ENOENT`.
    pub fn remove_config(&self) -> Result<bool, RunnerError> {
        safe_unlink_in_dir(&self.cfg_fd, "config.json", false)
    }

    /// Recursively scrub `work/` without following symlinks (defeats `nobody`-planted
    /// symlinks, directories, or residual copied secrets across restarts).
    pub fn clear_work_dir(&self) -> Result<(), RunnerError> {
        clear_dir_recursive(&self.work_fd)
    }

    /// Remove stale `work/core.sock` (including any attacker-planted symlink or
    /// directory at `core.sock`, never following symlinks), ignoring `ENOENT`.
    pub fn remove_core_socket(&self) -> Result<bool, RunnerError> {
        let c_name = single_component_cstring("core.sock")?;
        let Some(st) = fstatat_nofollow(&self.work_fd, &c_name).map_err(|e| {
            RunnerError::RuntimeDirViolation(format!("fstatat(core.sock) failed: {e}"))
        })?
        else {
            return Ok(false);
        };
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            let raw_sub = unsafe {
                libc::openat(
                    self.work_fd.as_raw_fd(),
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw_sub >= 0 {
                let sub_fd = unsafe { OwnedFd::from_raw_fd(raw_sub) };
                clear_dir_recursive(&sub_fd)?;
                drop(sub_fd);
            }
            if unsafe {
                libc::unlinkat(self.work_fd.as_raw_fd(), c_name.as_ptr(), libc::AT_REMOVEDIR)
            } != 0
            {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOENT) {
                    return Err(RunnerError::Io(format!("rmdir(core.sock) failed: {err}")));
                }
                return Ok(false);
            }
            return Ok(true);
        }
        // Regular file, socket, symlink, FIFO: `unlinkat(..., 0)` removes entry without following.
        if unsafe { libc::unlinkat(self.work_fd.as_raw_fd(), c_name.as_ptr(), 0) } != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(RunnerError::Io(format!("unlinkat(core.sock) failed: {err}")));
        }
        Ok(true)
    }

    /// Verify `bin/mihomo` and `cfg/config.json` exist as regular non-symlink,
    /// non-hardlinked files with expected ownership and modes before launching Mihomo.
    pub fn validate_ready_to_spawn(&self) -> Result<(), RunnerError> {
        let expected_owner = self.config.ownership.expected_owner_uid();
        let expected_gid = match self.config.ownership {
            OwnershipPolicy::RootAndNobody(n) => Some(n.gid),
            OwnershipPolicy::CurrentUser { .. } => None,
        };

        let bin_name = single_component_cstring("mihomo")?;
        let bin_st = fstatat_nofollow(&self.bin_fd, &bin_name)
            .map_err(|e| RunnerError::RuntimeDirViolation(format!("stat bin/mihomo failed: {e}")))?
            .ok_or_else(|| {
                RunnerError::RuntimeDirViolation("bin/mihomo has not been installed".into())
            })?;
        if (bin_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(RunnerError::RuntimeDirViolation(
                "bin/mihomo is not a regular file".into(),
            ));
        }
        if bin_st.st_uid != expected_owner
            || bin_st.st_nlink != 1
            || expected_gid.is_some_and(|g| bin_st.st_gid != g)
        {
            return Err(RunnerError::RuntimeDirViolation(
                "bin/mihomo has unexpected ownership or hard-link count".into(),
            ));
        }
        if (bin_st.st_mode & 0o7777) != 0o550 {
            return Err(RunnerError::RuntimeDirViolation(format!(
                "bin/mihomo has unexpected mode 0o{:o} (expected 0o550)",
                bin_st.st_mode & 0o7777
            )));
        }

        let cfg_name = single_component_cstring("config.json")?;
        let cfg_st = fstatat_nofollow(&self.cfg_fd, &cfg_name)
            .map_err(|e| {
                RunnerError::RuntimeDirViolation(format!("stat cfg/config.json failed: {e}"))
            })?
            .ok_or_else(|| {
                RunnerError::RuntimeDirViolation("cfg/config.json has not been written".into())
            })?;
        if (cfg_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(RunnerError::RuntimeDirViolation(
                "cfg/config.json is not a regular file".into(),
            ));
        }
        if cfg_st.st_uid != expected_owner
            || cfg_st.st_nlink != 1
            || expected_gid.is_some_and(|g| cfg_st.st_gid != g)
        {
            return Err(RunnerError::RuntimeDirViolation(
                "cfg/config.json has unexpected ownership or hard-link count".into(),
            ));
        }
        if (cfg_st.st_mode & 0o7777) != 0o440 {
            return Err(RunnerError::RuntimeDirViolation(format!(
                "cfg/config.json has unexpected mode 0o{:o} (expected 0o440)",
                cfg_st.st_mode & 0o7777
            )));
        }

        Ok(())
    }

    /// Cleanly remove runtime directory contents (`bin/`, `cfg/`, `work/`, `helper.lock`)
    /// and remove `clash-monitor-<uid>` without following any symlinks, holding
    /// `_lock_fd` across `unlink(helper.lock)` AND `rmdir(clash-monitor-<uid>)`.
    pub fn cleanup(self) -> Result<(), RunnerError> {
        clear_dir_recursive(&self.bin_fd)?;
        clear_dir_recursive(&self.cfg_fd)?;
        clear_dir_recursive(&self.work_fd)?;

        for sub in ["bin", "cfg", "work"] {
            let c_sub = single_component_cstring(sub)?;
            // SAFETY: Single component inside `self.root_fd`.
            if unsafe {
                libc::unlinkat(self.root_fd.as_raw_fd(), c_sub.as_ptr(), libc::AT_REMOVEDIR)
            } != 0
            {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOENT) {
                    return Err(RunnerError::Io(format!("rmdir({sub}) failed: {err}")));
                }
            }
        }

        // Unlink `helper.lock` immediately before `rmdir` while STILL holding `_lock_fd`!
        let _ = safe_unlink_in_dir(&self.root_fd, "helper.lock", false);
        let c_root = single_component_cstring(&self.dir_name)?;
        drop(self.bin_fd);
        drop(self.cfg_fd);
        drop(self.work_fd);
        drop(self.root_fd);

        // SAFETY: `self.base_fd` is valid and `c_root` is a single component.
        // Keeping `self._lock_fd` alive across `AT_REMOVEDIR` prevents concurrent
        // lock acquisition on the same inode before the directory is gone.
        let rmdir_rc = unsafe {
            libc::unlinkat(self.base_fd.as_raw_fd(), c_root.as_ptr(), libc::AT_REMOVEDIR)
        };
        let rmdir_err = if rmdir_rc != 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        drop(self._lock_fd);

        if let Some(err) = rmdir_err {
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(RunnerError::Io(format!(
                    "rmdir({}) failed: {err}",
                    self.dir_name
                )));
            }
        }
        Ok(())
    }
}

// ===========================================================================
// 7. Bounded Redacted Stderr Ring Buffer
// ===========================================================================

/// Volatile zeroization of secret string memory on drop.
fn zeroize_string(mut s: String) {
    // SAFETY: We obtain a mutable slice over the backing bytes and zero every byte
    // with `write_volatile` before dropping the allocation.
    unsafe {
        let bytes = s.as_bytes_mut();
        for b in bytes.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    drop(s);
}

struct SecretBag {
    /// Registered runtime secrets sorted longest-first so longer tokens are
    /// scrubbed before shorter substrings.
    secrets: Vec<String>,
}

impl Drop for SecretBag {
    fn drop(&mut self) {
        for s in self.secrets.drain(..) {
            zeroize_string(s);
        }
    }
}

struct StderrRingInner {
    lines: VecDeque<String>,
    total_bytes: usize,
    max_lines: usize,
    max_bytes: usize,
    max_line_bytes: usize,
    dropped_lines: u64,
    secrets: SecretBag,
}

/// Thread-safe, strictly bounded, credential-redacting stderr ring buffer.
#[derive(Clone)]
pub struct RedactedStderrBuffer {
    inner: Arc<Mutex<StderrRingInner>>,
}

impl fmt::Debug for RedactedStderrBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("RedactedStderrBuffer")
            .field("line_count", &guard.lines.len())
            .field("total_bytes", &guard.total_bytes)
            .field("dropped_lines", &guard.dropped_lines)
            .field("registered_secrets", &guard.secrets.secrets.len())
            .finish()
    }
}

impl Default for RedactedStderrBuffer {
    fn default() -> Self {
        Self::new(
            DEFAULT_STDERR_MAX_LINES,
            DEFAULT_STDERR_MAX_BYTES,
            DEFAULT_STDERR_MAX_LINE_BYTES,
        )
    }
}

impl RedactedStderrBuffer {
    /// Construct a ring buffer with explicit line, total byte, and per-line bounds.
    pub fn new(max_lines: usize, max_bytes: usize, max_line_bytes: usize) -> Self {
        let max_lines = max_lines.max(1);
        let max_line_bytes = max_line_bytes.max(32);
        let max_bytes = max_bytes.max(max_line_bytes);
        Self {
            inner: Arc::new(Mutex::new(StderrRingInner {
                lines: VecDeque::with_capacity(max_lines.min(256)),
                total_bytes: 0,
                max_lines,
                max_bytes,
                max_line_bytes,
                dropped_lines: 0,
                secrets: SecretBag {
                    secrets: Vec::new(),
                },
            })),
        }
    }

    /// Register runtime secrets (proxy auth user/pass, node UUIDs, Trojan passwords,
    /// Reality keys) to be scrubbed verbatim from every stderr line.
    pub fn register_secrets<S: AsRef<str>>(&self, secrets: &[S]) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for s in secrets {
            let val = s.as_ref();
            // Avoid scrubbing trivial 1-3 character tokens that corrupt normal log words.
            if val.len() < 4 {
                continue;
            }
            if !guard.secrets.secrets.iter().any(|existing| existing == val) {
                guard.secrets.secrets.push(val.to_owned());
            }
        }
        guard
            .secrets
            .secrets
            .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    }

    /// Zeroize and clear all registered secrets (e.g. on process stop).
    pub fn clear_secrets(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for s in guard.secrets.secrets.drain(..) {
            zeroize_string(s);
        }
    }

    /// Redact a single raw line using both registered secrets and structured patterns.
    pub fn redact_line(&self, raw: &str) -> String {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        redact_line_with_secrets(raw, &guard.secrets.secrets, guard.max_line_bytes)
    }

    /// Redact and append a line into the bounded ring buffer, evicting oldest entries
    /// whenever `max_lines` or `max_bytes` would be exceeded.
    pub fn push_line(&self, raw: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cleaned = redact_line_with_secrets(raw, &guard.secrets.secrets, guard.max_line_bytes);
        let line_len = cleaned.len();

        while guard.lines.len() >= guard.max_lines
            || (guard.total_bytes.saturating_add(line_len) > guard.max_bytes
                && !guard.lines.is_empty())
        {
            if let Some(evicted) = guard.lines.pop_front() {
                guard.total_bytes = guard.total_bytes.saturating_sub(evicted.len());
                guard.dropped_lines = guard.dropped_lines.saturating_add(1);
            }
        }

        guard.total_bytes = guard.total_bytes.saturating_add(line_len);
        guard.lines.push_back(cleaned);
    }

    /// Snapshot all currently buffered redacted lines.
    pub fn lines(&self) -> Vec<String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.lines.iter().cloned().collect()
    }

    /// Join currently buffered redacted lines with `\n`.
    pub fn text(&self) -> String {
        self.lines().join("\n")
    }

    /// Number of oldest lines evicted due to ring capacity bounds.
    pub fn dropped_lines(&self) -> u64 {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.dropped_lines
    }

    /// Total byte count currently retained in the ring buffer.
    pub fn total_bytes(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.total_bytes
    }

    /// Per-line cap configured on this buffer.
    pub fn max_line_bytes(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.max_line_bytes
    }
}

/// Extract sensitive credential values from a Stage-1/Stage-2 Mihomo JSON config
/// so they are automatically registered in [`RedactedStderrBuffer`].
pub fn extract_config_secrets(config: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_secret = |s: &str| {
        if s.len() >= 4 {
            out.push(s.to_owned());
        }
    };

    if let Some(auths) = config.get("authentication").and_then(Value::as_array) {
        for item in auths {
            if let Some(s) = item.as_str() {
                push_secret(s);
                if let Some((u, p)) = s.split_once(':') {
                    push_secret(u);
                    push_secret(p);
                }
            }
        }
    }
    if let Some(secret) = config.get("secret").and_then(Value::as_str) {
        push_secret(secret);
    }
    if let Some(listeners) = config.get("listeners").and_then(Value::as_array) {
        for l in listeners {
            if let Some(users) = l.get("users").and_then(Value::as_array) {
                for u in users {
                    if let Some(name) = u.get("username").and_then(Value::as_str) {
                        push_secret(name);
                    }
                    if let Some(pass) = u.get("password").and_then(Value::as_str) {
                        push_secret(pass);
                    }
                }
            }
        }
    }
    if let Some(proxies) = config.get("proxies").and_then(Value::as_array) {
        for p in proxies {
            for key in ["uuid", "password", "private-key"] {
                if let Some(v) = p.get(key).and_then(Value::as_str) {
                    push_secret(v);
                }
            }
            if let Some(reality) = p.get("reality-opts").and_then(Value::as_object) {
                for key in ["public-key", "short-id"] {
                    if let Some(v) = reality.get(key).and_then(Value::as_str) {
                        push_secret(v);
                    }
                }
            }
        }
    }
    out
}

fn redact_line_with_secrets(raw: &str, secrets: &[String], max_line_bytes: usize) -> String {
    // 1. Strip control characters (prevent CR/ANSI terminal spoofing) while keeping tabs/spaces.
    let mut s = String::with_capacity(raw.len().min(max_line_bytes * 2));
    for ch in raw.chars() {
        match ch {
            '\n' | '\r' => {}
            '\t' => s.push(' '),
            c if c.is_control() => {}
            c => s.push(c),
        }
    }

    // 2. Scrub exact registered secrets (longest first).
    for secret in secrets {
        if !secret.is_empty() && s.contains(secret.as_str()) {
            s = s.replace(secret.as_str(), "[REDACTED]");
        }
    }

    // 3. Scrub HTTP Authorization / Proxy-Authorization headers.
    s = redact_auth_headers(&s);

    // 4. Scrub URI userinfo (`scheme://user:pass@host`).
    s = redact_uri_userinfo(&s);

    // 5. Scrub structured key=value / JSON credential fields.
    s = redact_structured_credential_fields(&s);

    // 6. Scrub any remaining RFC 4122 UUIDs (`8-4-4-4-12` hex).
    s = redact_rfc4122_uuids(&s);

    // 7. Enforce per-line UTF-8-safe byte bound.
    truncate_utf8_bytes(&s, max_line_bytes)
}

fn redact_auth_headers(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        let rest_lower = &lower[i..];
        let matched_prefix = if rest_lower.starts_with("proxy-authorization:") {
            Some("proxy-authorization:".len())
        } else if rest_lower.starts_with("authorization:") {
            Some("authorization:".len())
        } else {
            None
        };
        if let Some(plen) = matched_prefix {
            out.push_str(&input[i..i + plen]);
            out.push_str(" [REDACTED]");
            // Skip until delimiter (quote/comma/semicolon/closing brace/end).
            let mut j = i + plen;
            let bytes = input.as_bytes();
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            while j < bytes.len() && !matches!(bytes[j], b'"' | b',' | b';' | b'}' | b']') {
                j += 1;
            }
            i = j;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_uri_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("://") {
        let after_scheme = pos + 3;
        out.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];
        // Find end of authority (whitespace, `/`, `?`, `#`, `"`, `'`, `)`, `]`, `,`).
        let auth_end = rest
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | ']' | ',')
            })
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[auth_end..];
    }
    out.push_str(rest);
    out
}

fn redact_structured_credential_fields(input: &str) -> String {
    const KEYS: &[&str] = &[
        "authentication",
        "private-key",
        "private_key",
        "public-key",
        "public_key",
        "short-id",
        "short_id",
        "password",
        "passwd",
        "secret",
        "token",
        "uuid",
    ];
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < input.len() {
        let at_word_boundary = i == 0
            || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'-' && bytes[i - 1] != b'_';

        let mut matched: Option<usize> = None;
        if at_word_boundary {
            for &key in KEYS {
                if lower[i..].starts_with(key) {
                    let after_key = i + key.len();
                    // Check separator: `"` optional, then `:` or `=`.
                    let mut p = after_key;
                    if p < bytes.len() && bytes[p] == b'"' {
                        p += 1;
                    }
                    while p < bytes.len() && bytes[p] == b' ' {
                        p += 1;
                    }
                    if p < bytes.len() && (bytes[p] == b':' || bytes[p] == b'=') {
                        matched = Some(p + 1);
                        break;
                    }
                }
            }
        }

        if let Some(sep_end) = matched {
            out.push_str(&input[i..sep_end]);
            let mut j = sep_end;
            while j < bytes.len() && bytes[j] == b' ' {
                out.push(' ');
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                out.push('"');
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'\\' && j + 1 < bytes.len() {
                        j += 2;
                        continue;
                    }
                    if bytes[j] == b'"' {
                        break;
                    }
                    j += 1;
                }
                out.push_str("[REDACTED]");
                if j < bytes.len() && bytes[j] == b'"' {
                    out.push('"');
                    j += 1;
                }
            } else if j < bytes.len() && bytes[j] == b'[' {
                out.push('[');
                j += 1;
                while j < bytes.len() && bytes[j] != b']' {
                    j += 1;
                }
                out.push_str("[REDACTED]");
                if j < bytes.len() && bytes[j] == b']' {
                    out.push(']');
                    j += 1;
                }
            } else {
                while j < bytes.len()
                    && !matches!(
                        bytes[j],
                        b' ' | b',' | b';' | b'&' | b'}' | b']' | b')' | b'"' | b'\''
                    )
                {
                    j += 1;
                }
                out.push_str("[REDACTED]");
            }
            i = j;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_rfc4122_uuid_at(bytes: &[u8]) -> bool {
    if bytes.len() < 36 {
        return false;
    }
    for (idx, &b) in bytes[..36].iter().enumerate() {
        let is_dash = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn redact_rfc4122_uuids(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_hexdigit();
        let next_ok = i + 36 >= bytes.len() || !bytes[i + 36].is_ascii_hexdigit();
        if prev_ok && next_ok && is_rfc4122_uuid_at(&bytes[i..]) {
            out.push_str("[REDACTED-UUID]");
            i += 36;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    const SUFFIX: &str = "...[truncated]";
    if max_bytes <= SUFFIX.len() {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        return s[..end].to_owned();
    }
    let mut end = max_bytes - SUFFIX.len();
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + SUFFIX.len());
    out.push_str(&s[..end]);
    out.push_str(SUFFIX);
    out
}

/// Spawn a bounded async task draining `child.stderr` into `buffer`.
///
/// Caps per-line accumulation before newline so an unbounded stream without `\n`
/// cannot cause OOM.
fn spawn_stderr_drain(mut stderr: ChildStderr, buffer: RedactedStderrBuffer) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut chunk = [0u8; 4096];
        // Allow slightly more than max_line_bytes before redacting so secrets near the
        // tail are still recognized before truncation, while capping memory strictly.
        let line_cap = buffer.max_line_bytes().saturating_mul(4).clamp(1024, 8192);
        let mut pending: Vec<u8> = Vec::with_capacity(512);
        let mut discarding_until_nl = false;

        loop {
            match stderr.read(&mut chunk).await {
                Ok(0) => {
                    if !pending.is_empty() {
                        let line = String::from_utf8_lossy(&pending);
                        buffer.push_line(&line);
                        pending.clear();
                    }
                    break;
                }
                Ok(n) => {
                    for &b in &chunk[..n] {
                        if b == b'\n' {
                            if !pending.is_empty() || !discarding_until_nl {
                                let line = String::from_utf8_lossy(&pending);
                                if !line.trim().is_empty() {
                                    buffer.push_line(&line);
                                }
                            }
                            pending.clear();
                            discarding_until_nl = false;
                        } else if !discarding_until_nl {
                            if pending.len() < line_cap {
                                pending.push(b);
                            } else {
                                discarding_until_nl = true;
                            }
                        }
                    }
                }
                Err(_) => break,
            }
        }
    })
}

// ===========================================================================
// 8. Core Socket Broker Client (`work/core.sock`) — ONLY 4 Safe Operations
// ===========================================================================

/// Trimmed `tun` sub-object returned by [`CoreBrokerClient::get_configs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrimmedTunConfig {
    pub enable: bool,
    #[serde(rename = "auto-route")]
    pub auto_route: bool,
}

/// Trimmed `/configs` snapshot returned by [`CoreBrokerClient::get_configs`]
/// (`{mode, tun: {enable, auto-route}, allow-lan}` — zero secrets, §3.3 `0x12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrimmedCoreConfig {
    pub mode: String,
    pub tun: TrimmedTunConfig,
    #[serde(rename = "allow-lan")]
    pub allow_lan: bool,
}

/// Sanitized latency history entry inside [`RedactedProxyEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelayHistoryEntry {
    pub time: String,
    pub delay: u64,
}

/// Strictly redacted proxy node or group returned by [`CoreBrokerClient::get_proxies`]
/// (§3.3 `0x13`: ONLY `name`, `type`, `now`, `all`, `alive`, `history`, `dialer-proxy`,
/// `provider-name`; zero node secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedProxyEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alive: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<DelayHistoryEntry>,
    #[serde(rename = "dialer-proxy", skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<String>,
    #[serde(rename = "provider-name", skip_serializing_if = "Option::is_none")]
    pub provider_name: Option<String>,
}

impl RedactedProxyEntry {
    /// Return `true` strictly when this entry is an allowed built-in leaf proxy
    /// (`vless` or `trojan`, no `all` group members, not a reserved name, and no
    /// `dialer-proxy` or `provider-name` escape).
    pub fn is_allowed_leaf(&self) -> bool {
        if !self.all.is_empty()
            || is_reserved_proxy_name(&self.name)
            || self.dialer_proxy.is_some()
            || self.provider_name.is_some()
        {
            return false;
        }
        is_allowed_leaf_type(&self.proxy_type)
    }

    /// Return `true` when this entry is an allowed built-in group type (`select` / `fallback`).
    pub fn is_allowed_group(&self) -> bool {
        is_allowed_group_type(&self.proxy_type) && !self.all.is_empty()
    }

    /// Return `true` when this entry is a selector group (`Selector` / `select`).
    pub fn is_selector_group(&self) -> bool {
        matches!(
            self.proxy_type.to_ascii_lowercase().as_str(),
            "selector" | "select"
        )
    }
}

/// Strictly redacted `/proxies` graph returned by [`CoreBrokerClient::get_proxies`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedProxyGraph {
    pub proxies: BTreeMap<String, RedactedProxyEntry>,
}

/// Verified active route and DAG digest computed from a live [`RedactedProxyGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedRoute {
    /// Ordered chain `[entry_group, ..., active_leaf]`.
    pub active_chain: Vec<String>,
    /// Deterministic SHA-256 hex digest of the active chain.
    pub route_epoch: String,
}

/// Outcome returned by [`CoreBrokerClient::select_proxy`] after post-select DAG verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectProxyOutcome {
    pub group: String,
    pub member: String,
    pub active_chain: Vec<String>,
    pub route_epoch: String,
}

/// Informational outcome returned by [`CoreBrokerClient::probe_leaf_delay`].
///
/// Strictly informational — NEVER grants or extends any traffic admission lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelayProbeOutcome {
    pub leaf: String,
    pub url: String,
    pub delay_ms: u64,
    pub probed_at_ns: MonotonicNs,
}

/// Closed-world allowlist for `select_proxy` and `probe_leaf_delay`, built from
/// the helper-validated built-in Mihomo configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectWhitelist {
    /// Dedicated entry selector group bound to `listeners[0].proxy` and `GLOBAL`.
    pub entry_group: String,
    /// Map of allowed `select` group names (`!= GLOBAL`) -> allowed member names.
    pub selectors: BTreeMap<String, Vec<String>>,
    /// Set of allowed leaf proxy names (`vless` / `trojan`).
    pub allowed_leaves: BTreeSet<String>,
}

impl SelectWhitelist {
    /// Construct and validate a [`SelectWhitelist`], rejecting `GLOBAL` or reserved names.
    pub fn new(
        entry_group: impl Into<String>,
        selectors: BTreeMap<String, Vec<String>>,
        allowed_leaves: BTreeSet<String>,
    ) -> Result<Self, RunnerError> {
        let entry_group = entry_group.into();
        validate_proxy_identifier(&entry_group, "entry_group")?;
        if is_reserved_proxy_name(&entry_group) {
            return Err(RunnerError::SelectForbidden(format!(
                "entry_group {entry_group:?} is a reserved name"
            )));
        }
        for (group, members) in &selectors {
            validate_proxy_identifier(group, "selector group")?;
            if is_reserved_proxy_name(group) {
                return Err(RunnerError::SelectForbidden(format!(
                    "selector group {group:?} is reserved and forbidden"
                )));
            }
            if members.is_empty() {
                return Err(RunnerError::SelectForbidden(format!(
                    "selector group {group:?} must have at least one member"
                )));
            }
            for member in members {
                validate_proxy_identifier(member, "selector member")?;
                if is_reserved_proxy_name(member) {
                    return Err(RunnerError::SelectForbidden(format!(
                        "selector member {member:?} in {group:?} is reserved and forbidden"
                    )));
                }
            }
        }
        for leaf in &allowed_leaves {
            validate_proxy_identifier(leaf, "leaf proxy")?;
            if is_reserved_proxy_name(leaf) {
                return Err(RunnerError::SelectForbidden(format!(
                    "leaf proxy {leaf:?} is reserved and forbidden"
                )));
            }
        }
        Ok(Self {
            entry_group,
            selectors,
            allowed_leaves,
        })
    }

    /// Derive a [`SelectWhitelist`] from a validated built-in Mihomo JSON config.
    pub fn from_config_json(config: &Value) -> Result<Self, RunnerError> {
        let entry_group = config
            .get("listeners")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|l| l.get("proxy"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RunnerError::InvalidArgument(
                    "config missing listeners[0].proxy entry group".into(),
                )
            })?
            .to_owned();

        let mut allowed_leaves = BTreeSet::new();
        if let Some(proxies) = config.get("proxies").and_then(Value::as_array) {
            for node in proxies {
                let name = node
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| RunnerError::InvalidArgument("proxy missing string name".into()))?;
                let kind = node
                    .get("type")
                    .and_then(Value::as_str)
                    .ok_or_else(|| RunnerError::InvalidArgument("proxy missing string type".into()))?;
                if !is_allowed_leaf_type(kind) {
                    return Err(RunnerError::InvalidArgument(format!(
                        "unsupported leaf proxy type {kind:?} for {name:?}"
                    )));
                }
                allowed_leaves.insert(name.to_owned());
            }
        }

        let mut selectors = BTreeMap::new();
        if let Some(groups) = config.get("proxy-groups").and_then(Value::as_array) {
            for group in groups {
                let name = group.get("name").and_then(Value::as_str).ok_or_else(|| {
                    RunnerError::InvalidArgument("proxy-group missing string name".into())
                })?;
                if name.eq_ignore_ascii_case("GLOBAL") {
                    continue;
                }
                let kind = group.get("type").and_then(Value::as_str).unwrap_or("");
                if kind.eq_ignore_ascii_case("select") || kind.eq_ignore_ascii_case("selector") {
                    let members: Vec<String> = group
                        .get("proxies")
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            RunnerError::InvalidArgument(format!(
                                "select group {name:?} missing proxies array"
                            ))
                        })?
                        .iter()
                        .map(|v| {
                            v.as_str().map(ToOwned::to_owned).ok_or_else(|| {
                                RunnerError::InvalidArgument(format!(
                                    "select group {name:?} contains non-string member"
                                ))
                            })
                        })
                        .collect::<Result<_, _>>()?;
                    selectors.insert(name.to_owned(), members);
                }
            }
        }

        Self::new(entry_group, selectors, allowed_leaves)
    }
}

#[derive(Debug, Default)]
struct DelayLimiterState {
    in_flight: bool,
    last_probed_ns: HashMap<String, MonotonicNs>,
}

/// RAII concurrency & cooldown guard guaranteeing the single global probe slot
/// is released on completion, error, timeout, or async cancellation.
struct DelaySlotGuard {
    clock: Arc<dyn MonotonicClock>,
    state: Arc<Mutex<DelayLimiterState>>,
    committed_leaf: Option<String>,
}

impl DelaySlotGuard {
    fn commit_cooldown(&mut self, leaf: &str, acquired_ns: MonotonicNs) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.last_probed_ns.len() >= MAX_COOLDOWN_TRACKED_NODES {
            let now = acquired_ns;
            guard.last_probed_ns.retain(|_, &mut ts| {
                ts > now || now.saturating_sub(ts) < DELAY_PROBE_COOLDOWN_NS
            });
            if guard.last_probed_ns.len() >= MAX_COOLDOWN_TRACKED_NODES {
                if let Some(oldest) = guard
                    .last_probed_ns
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(k, _)| k.clone())
                {
                    guard.last_probed_ns.remove(&oldest);
                }
            }
        }
        guard.last_probed_ns.insert(leaf.to_owned(), acquired_ns);
        self.committed_leaf = Some(leaf.to_owned());
    }
}

impl Drop for DelaySlotGuard {
    fn drop(&mut self) {
        let finished_ns = self.clock.now_ns();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.in_flight = false;
        if let Some(ref leaf) = self.committed_leaf {
            let entry = guard
                .last_probed_ns
                .entry(leaf.clone())
                .or_insert(finished_ns);
            if finished_ns > *entry {
                *entry = finished_ns;
            }
        }
    }
}

/// Pinned identity of the supervised child Mihomo process expected at the
/// peer end of `work/core.sock` (`ffi::peer_audit_info` verified BEFORE sending
/// a single byte).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorePeerPin {
    pub pid: u32,
    pub birth_us: u64,
    pub run_uid: u32,
    pub run_gid: u32,
    pub expected_path: Option<PathBuf>,
}

/// Strictly bounded Unix socket HTTP/1.1 client to `work/core.sock` implementing
/// ONLY the 4 safe brokered operations:
/// 1. [`Self::get_configs`]
/// 2. [`Self::get_proxies`]
/// 3. [`Self::select_proxy`]
/// 4. [`Self::probe_leaf_delay`]
///
/// No arbitrary HTTP verb or path method is exposed publicly.
#[derive(Debug, Clone)]
pub struct CoreBrokerClient {
    socket_path: PathBuf,
    http_timeout: Duration,
    clock: Arc<dyn MonotonicClock>,
    whitelist: Arc<RwLock<Option<SelectWhitelist>>>,
    route_epoch: Arc<RwLock<Option<String>>>,
    route_epoch_gen: Arc<AtomicU64>,
    delay_state: Arc<Mutex<DelayLimiterState>>,
    work_dir_fd: Option<Arc<OwnedFd>>,
    expected_socket_uid: Option<u32>,
    drop_thread_cred: Option<(u32, u32)>,
    peer_pin: Arc<RwLock<Option<CorePeerPin>>>,
}

impl CoreBrokerClient {
    /// Create a broker client targeting `socket_path` using `CLOCK_MONOTONIC`.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self::with_clock(socket_path, Arc::new(SystemMonotonicClock))
    }

    /// Create a broker client with an injectable [`MonotonicClock`] (for deterministic tests).
    pub fn with_clock(socket_path: impl Into<PathBuf>, clock: Arc<dyn MonotonicClock>) -> Self {
        Self {
            socket_path: socket_path.into(),
            http_timeout: DEFAULT_CORE_HTTP_TIMEOUT,
            clock,
            whitelist: Arc::new(RwLock::new(None)),
            route_epoch: Arc::new(RwLock::new(None)),
            route_epoch_gen: Arc::new(AtomicU64::new(0)),
            delay_state: Arc::new(Mutex::new(DelayLimiterState::default())),
            work_dir_fd: None,
            expected_socket_uid: None,
            drop_thread_cred: None,
            peer_pin: Arc::new(RwLock::new(None)),
        }
    }

    fn for_runtime_dir(runtime_dir: &RuntimeDir, clock: Arc<dyn MonotonicClock>) -> Self {
        let mut client = Self::with_clock(runtime_dir.core_sock_path(), clock);
        client.work_dir_fd = Some(Arc::clone(&runtime_dir.work_fd));
        let (child_uid, child_gid) = runtime_dir.ownership().child_identity();
        client.expected_socket_uid = Some(child_uid);
        client.drop_thread_cred = match runtime_dir.ownership() {
            OwnershipPolicy::RootAndNobody(_) => Some((child_uid, child_gid)),
            OwnershipPolicy::CurrentUser { .. } => None,
        };
        client
    }

    /// Override the HTTP timeout for `/configs`, `/proxies`, and `PUT /proxies/<group>`.
    pub fn with_http_timeout(mut self, timeout: Duration) -> Self {
        self.http_timeout = timeout;
        self
    }

    /// Pin the expected `work/core.sock` peer identity verified via `ffi::peer_audit_info`
    /// on every connection prior to writing a single request byte.
    pub fn set_peer_pin(&self, pin: Option<CorePeerPin>) {
        let mut guard = self.peer_pin.write().unwrap_or_else(|e| e.into_inner());
        *guard = pin;
    }

    /// Read the currently installed peer pin, if any.
    pub fn current_peer_pin(&self) -> Option<CorePeerPin> {
        self.peer_pin
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Install or replace the active selector/leaf whitelist and invalidate `route_epoch`.
    pub fn set_whitelist(&self, whitelist: SelectWhitelist) {
        self.invalidate_route_epoch();
        let mut guard = self.whitelist.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(whitelist);
    }

    /// Return the currently verified route epoch, if any.
    pub fn current_route_epoch(&self) -> Option<String> {
        self.route_epoch
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Unconditionally invalidate the active `route_epoch` (fail closed before changes)
    /// and advance the invalidation generation so stale in-flight selects cannot resurrect it.
    pub fn invalidate_route_epoch(&self) {
        let _ = self.invalidate_route_epoch_returning_gen();
    }

    fn invalidate_route_epoch_returning_gen(&self) -> u64 {
        let mut guard = self.route_epoch.write().unwrap_or_else(|e| e.into_inner());
        *guard = None;
        self.route_epoch_gen
            .fetch_add(1, AtomicOrdering::SeqCst)
            .wrapping_add(1)
    }

    /// Return remaining per-node delay probe cooldown in milliseconds (`0` if ready).
    pub fn delay_cooldown_remaining_ms(&self, leaf: &str) -> u64 {
        let now = self.clock.now_ns();
        let guard = self.delay_state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(&last_ns) = guard.last_probed_ns.get(leaf) else {
            return 0;
        };
        if now < last_ns {
            return DELAY_PROBE_COOLDOWN_NS / NS_PER_MS;
        }
        let elapsed = now - last_ns;
        if elapsed >= DELAY_PROBE_COOLDOWN_NS {
            0
        } else {
            (DELAY_PROBE_COOLDOWN_NS - elapsed).div_ceil(NS_PER_MS).max(1)
        }
    }

    /// Safe broker operation 1: `GET /configs` -> trimmed `{mode, tun: {enable, auto-route}, allow-lan}`.
    ///
    /// Drops all secrets, controller settings, DNS, listeners, and extra fields.
    pub async fn get_configs(&self) -> Result<TrimmedCoreConfig, RunnerError> {
        let resp = self
            .send_http11(
                "GET",
                "/configs",
                None,
                MAX_CONFIGS_RESPONSE_BYTES,
                self.http_timeout,
            )
            .await?;
        if resp.status != 200 {
            return Err(RunnerError::HttpProtocol(format!(
                "GET /configs returned HTTP {}",
                resp.status
            )));
        }
        let raw = parse_strict_json_bytes_with_limits(
            &resp.body,
            StrictJsonLimits::control_json(MAX_CONFIGS_RESPONSE_BYTES),
        )
        .map_err(|e| RunnerError::HttpProtocol(format!("invalid /configs JSON: {e}")))?;
        let obj = raw.as_object().ok_or_else(|| {
            RunnerError::HttpProtocol("/configs response must be a JSON object".into())
        })?;

        let mode = obj
            .get("mode")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 32)
            .ok_or_else(|| {
                RunnerError::HttpProtocol("/configs missing valid string 'mode'".into())
            })?
            .to_ascii_lowercase();

        let allow_lan = obj
            .get("allow-lan")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                RunnerError::HttpProtocol("/configs missing boolean 'allow-lan'".into())
            })?;

        let tun_obj = obj.get("tun").and_then(Value::as_object).ok_or_else(|| {
            RunnerError::HttpProtocol("/configs missing object 'tun'".into())
        })?;
        let tun_enable = tun_obj
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                RunnerError::HttpProtocol("/configs missing boolean 'tun.enable'".into())
            })?;
        let tun_auto_route = match tun_obj.get("auto-route") {
            Some(v) => v.as_bool().ok_or_else(|| {
                RunnerError::HttpProtocol("/configs 'tun.auto-route' must be boolean".into())
            })?,
            None => false,
        };

        Ok(TrimmedCoreConfig {
            mode,
            tun: TrimmedTunConfig {
                enable: tun_enable,
                auto_route: tun_auto_route,
            },
            allow_lan,
        })
    }

    /// Safe broker operation 2: `GET /proxies` -> strictly redacted proxy graph (zero secrets).
    ///
    /// Retains ONLY `name`, `type`, `now`, `all`, `alive`, `history[{time, delay}]`,
    /// `dialer-proxy`, and `provider-name`. All node secrets (`uuid`, `password`,
    /// `server`, `port`, `reality-opts`, `public-key`, `short-id`, `ws-opts`, etc.)
    /// are unconditionally discarded.
    pub async fn get_proxies(&self) -> Result<RedactedProxyGraph, RunnerError> {
        let resp = self
            .send_http11(
                "GET",
                "/proxies",
                None,
                MAX_PROXIES_RESPONSE_BYTES,
                self.http_timeout,
            )
            .await?;
        if resp.status != 200 {
            return Err(RunnerError::HttpProtocol(format!(
                "GET /proxies returned HTTP {}",
                resp.status
            )));
        }
        let raw = parse_strict_json_bytes_with_limits(
            &resp.body,
            StrictJsonLimits::control_json(MAX_PROXIES_RESPONSE_BYTES),
        )
        .map_err(|e| RunnerError::HttpProtocol(format!("invalid /proxies JSON: {e}")))?;
        let proxies_obj = raw
            .get("proxies")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                RunnerError::HttpProtocol("/proxies missing 'proxies' object".into())
            })?;
        if proxies_obj.len() > MAX_CORE_PROXIES {
            return Err(RunnerError::HttpProtocol(format!(
                "/proxies entry count {} exceeds cap {MAX_CORE_PROXIES}",
                proxies_obj.len()
            )));
        }

        let mut proxies = BTreeMap::new();
        let mut approx_bytes = 32usize;
        for (name, val) in proxies_obj {
            validate_core_string(name, "proxy name")?;
            let Some(pobj) = val.as_object() else {
                continue;
            };
            let proxy_type = pobj
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !proxy_type.is_empty() {
                validate_core_string(proxy_type, "proxy type")?;
            }
            let proxy_type = proxy_type.to_owned();

            let now = match pobj.get("now").and_then(Value::as_str) {
                Some(s) if !s.is_empty() => {
                    validate_core_string(s, "proxy now")?;
                    Some(s.to_owned())
                }
                _ => None,
            };

            let mut all = Vec::new();
            if let Some(arr) = pobj.get("all").and_then(Value::as_array) {
                if arr.len() > MAX_CORE_GROUP_MEMBERS {
                    return Err(RunnerError::HttpProtocol(format!(
                        "/proxies group `all` length {} exceeds cap {MAX_CORE_GROUP_MEMBERS}",
                        arr.len()
                    )));
                }
                all.reserve(arr.len());
                for item in arr {
                    if let Some(m) = item.as_str() {
                        validate_core_string(m, "proxy group member")?;
                        approx_bytes = approx_bytes.saturating_add(m.len() + 3);
                        all.push(m.to_owned());
                    }
                }
            }

            let alive = pobj.get("alive").and_then(Value::as_bool);
            let history = extract_redacted_history(pobj.get("history"));

            let dialer_proxy = match pobj.get("dialer-proxy").and_then(Value::as_str) {
                Some(s) if !s.is_empty() => {
                    validate_core_string(s, "dialer-proxy")?;
                    Some(s.to_owned())
                }
                _ => None,
            };
            let provider_name = match pobj.get("provider-name").and_then(Value::as_str) {
                Some(s) if !s.is_empty() => {
                    validate_core_string(s, "provider-name")?;
                    Some(s.to_owned())
                }
                _ => None,
            };

            // Bound total redacted payload size strictly below `MAX_IPC_FRAME` (1 MiB)
            // so `0x13 GetProxies` response serialization can never overflow IPC framing.
            approx_bytes = approx_bytes
                .saturating_add(name.len() * 2 + proxy_type.len() + 128)
                .saturating_add(now.as_ref().map_or(0, String::len))
                .saturating_add(dialer_proxy.as_ref().map_or(0, String::len))
                .saturating_add(provider_name.as_ref().map_or(0, String::len))
                .saturating_add(history.len() * 48);
            if approx_bytes > MAX_REDACTED_PROXIES_BYTES {
                return Err(RunnerError::HttpProtocol(format!(
                    "/proxies redacted graph size exceeds {MAX_REDACTED_PROXIES_BYTES} byte cap"
                )));
            }

            proxies.insert(
                name.clone(),
                RedactedProxyEntry {
                    name: name.clone(),
                    proxy_type,
                    now,
                    all,
                    alive,
                    history,
                    dialer_proxy,
                    provider_name,
                },
            );
        }

        Ok(RedactedProxyGraph { proxies })
    }

    /// Safe broker operation 3: `PUT /proxies/<encoded_group>` with `{"name": member}`.
    ///
    /// Enforces:
    /// 1. `group` and `member` syntax + non-reserved (`group != GLOBAL` case-insensitively).
    /// 2. `group` is in the active `SelectWhitelist` and `member` is an allowed member.
    /// 3. Invalidates `route_epoch` BEFORE sending `PUT` to `work/core.sock`.
    /// 4. Queries live `/proxies` post-select and verifies the full reachable DAG
    ///    (zero cycles, depth `<= 4`, `GLOBAL.now == entry_group`, `proxies[group].now == member`,
    ///    no `DIRECT`/`REJECT`/provider/dialer escapes, valid leaf termination).
    /// 5. Publishes and returns the new `route_epoch` only when post-select verification succeeds.
    pub async fn select_proxy(
        &self,
        group: &str,
        member: &str,
    ) -> Result<SelectProxyOutcome, RunnerError> {
        validate_proxy_identifier(group, "group")?;
        validate_proxy_identifier(member, "member")?;

        if group.eq_ignore_ascii_case("GLOBAL") {
            return Err(RunnerError::SelectForbidden(
                "selecting on GLOBAL group is strictly forbidden".into(),
            ));
        }
        if is_reserved_proxy_name(group) {
            return Err(RunnerError::SelectForbidden(format!(
                "selecting on reserved group {group:?} is forbidden"
            )));
        }
        if is_reserved_proxy_name(member) {
            return Err(RunnerError::SelectForbidden(format!(
                "selecting reserved member {member:?} is forbidden"
            )));
        }

        let wl = {
            let guard = self.whitelist.read().unwrap_or_else(|e| e.into_inner());
            guard.clone().ok_or_else(|| {
                RunnerError::SelectForbidden("no selector whitelist configured".into())
            })?
        };

        let allowed_members = wl.selectors.get(group).ok_or_else(|| {
            RunnerError::SelectForbidden(format!(
                "group {group:?} is not a whitelisted select group"
            ))
        })?;
        if !allowed_members.iter().any(|m| m == member) {
            return Err(RunnerError::SelectForbidden(format!(
                "member {member:?} is not allowed in select group {group:?}"
            )));
        }

        // Invalidate route_epoch BEFORE mutating Mihomo core state (§3.3 0x14) and
        // capture generation so concurrent invalidation/stop/whitelist changes prevent
        // a stale in-flight select from resurrecting an outdated route_epoch.
        let select_gen = self.invalidate_route_epoch_returning_gen();

        let body = serde_json::to_vec(&serde_json::json!({ "name": member }))
            .map_err(|e| RunnerError::HttpProtocol(format!("failed serializing select body: {e}")))?;
        let path = format!("/proxies/{}", percent_encode_component(group));
        let resp = self
            .send_http11(
                "PUT",
                &path,
                Some(&body),
                MAX_SELECT_RESPONSE_BYTES,
                self.http_timeout,
            )
            .await?;
        if resp.status != 200 && resp.status != 204 {
            return Err(RunnerError::HttpProtocol(format!(
                "PUT /proxies/<group> rejected with HTTP {}",
                resp.status
            )));
        }

        // Post-select verification: fetch live redacted proxy graph and verify DAG + selection.
        let graph = self.get_proxies().await?;
        let group_entry = graph.proxies.get(group).ok_or_else(|| {
            RunnerError::DagVerificationFailed(format!(
                "selected group {group:?} missing from post-select /proxies"
            ))
        })?;
        if !group_entry.is_selector_group() {
            return Err(RunnerError::DagVerificationFailed(format!(
                "group {group:?} has non-selector type {:?}",
                group_entry.proxy_type
            )));
        }
        if group_entry.now.as_deref() != Some(member) {
            return Err(RunnerError::DagVerificationFailed(format!(
                "post-select group {group:?} has now={:?}, expected Some({member:?})",
                group_entry.now
            )));
        }

        let verified = verify_proxy_dag(&graph, &wl.entry_group, Some(&wl.allowed_leaves))?;
        {
            let mut guard = self.route_epoch.write().unwrap_or_else(|e| e.into_inner());
            if self.route_epoch_gen.load(AtomicOrdering::SeqCst) != select_gen {
                return Err(RunnerError::DagVerificationFailed(
                    "route_epoch was invalidated concurrently during select_proxy".into(),
                ));
            }
            *guard = Some(verified.route_epoch.clone());
        }

        Ok(SelectProxyOutcome {
            group: group.to_owned(),
            member: member.to_owned(),
            active_chain: verified.active_chain,
            route_epoch: verified.route_epoch,
        })
    }

    /// Safe broker operation 4: `GET /proxies/<leaf>/delay?url=<url>&timeout=<ms>&expected=204`.
    ///
    /// Enforces:
    /// 1. `leaf` syntax + non-reserved + verified leaf node (both against configured
    ///    whitelist if present AND against live `/proxies`).
    /// 2. `url` strictly in [`TEST_URLS`].
    /// 3. `timeout_ms` strictly in `500..=5000`.
    /// 4. Global concurrency = `1` (`ProbeBusy` if another probe is in flight, RAII-safe
    ///    on async cancellation) + `3s` per-node cooldown on `CLOCK_MONOTONIC` (`MonotonicNs`).
    pub async fn probe_leaf_delay(
        &self,
        leaf: &str,
        url: &str,
        timeout_ms: u64,
    ) -> Result<DelayProbeOutcome, RunnerError> {
        validate_proxy_identifier(leaf, "leaf")?;
        if is_reserved_proxy_name(leaf) {
            return Err(RunnerError::NotALeaf(format!(
                "reserved target {leaf:?} cannot be delay-probed"
            )));
        }
        if !TEST_URLS.contains(&url) {
            return Err(RunnerError::DisallowedTestUrl(url.to_owned()));
        }
        if !(MIN_DELAY_TIMEOUT_MS..=MAX_DELAY_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(RunnerError::InvalidTimeoutMs(timeout_ms));
        }

        // Static whitelist leaf check (when configured) before consuming concurrency slot.
        {
            let guard = self.whitelist.read().unwrap_or_else(|e| e.into_inner());
            if let Some(ref wl) = *guard {
                if !wl.allowed_leaves.contains(leaf) {
                    return Err(RunnerError::NotALeaf(format!(
                        "{leaf:?} is not in the whitelisted leaf proxy set"
                    )));
                }
            }
        }

        // Acquire concurrency = 1 slot and check 3s per-node cooldown on CLOCK_MONOTONIC.
        let acquired_ns = self.clock.now_ns();
        let mut slot_guard = {
            let mut guard = self.delay_state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.in_flight {
                return Err(RunnerError::ProbeBusy);
            }
            if let Some(&last_ns) = guard.last_probed_ns.get(leaf) {
                if acquired_ns < last_ns {
                    return Err(RunnerError::ProbeRateLimited {
                        retry_after_ms: DELAY_PROBE_COOLDOWN_NS / NS_PER_MS,
                    });
                }
                let elapsed = acquired_ns - last_ns;
                if elapsed < DELAY_PROBE_COOLDOWN_NS {
                    let retry_after_ms = (DELAY_PROBE_COOLDOWN_NS - elapsed)
                        .div_ceil(NS_PER_MS)
                        .max(1);
                    return Err(RunnerError::ProbeRateLimited { retry_after_ms });
                }
            }
            guard.in_flight = true;
            DelaySlotGuard {
                clock: Arc::clone(&self.clock),
                state: Arc::clone(&self.delay_state),
                committed_leaf: None,
            }
        };

        // Verify live `/proxies` confirms `leaf` exists and is a true leaf node (never a group).
        let graph = self.get_proxies().await?;
        let entry = graph.proxies.get(leaf).ok_or_else(|| {
            RunnerError::NotALeaf(format!("proxy {leaf:?} not found in live /proxies"))
        })?;
        if !entry.is_allowed_leaf() {
            return Err(RunnerError::NotALeaf(format!(
                "proxy {leaf:?} (type={:?}) is not a valid leaf node",
                entry.proxy_type
            )));
        }

        // Commit per-node cooldown now that the leaf target is verified.
        slot_guard.commit_cooldown(leaf, acquired_ns);

        let path = format!(
            "/proxies/{}/delay?url={}&timeout={timeout_ms}&expected={DELAY_PROBE_EXPECTED_STATUS}",
            percent_encode_component(leaf),
            percent_encode_component(url),
        );
        let outer_timeout = Duration::from_millis(timeout_ms.saturating_add(500));
        let resp = self
            .send_http11("GET", &path, None, MAX_DELAY_RESPONSE_BYTES, outer_timeout)
            .await?;

        if resp.status != 200 {
            return Err(RunnerError::ProbeNoResponse {
                status: resp.status,
                detail: "core /delay probe returned non-200".into(),
            });
        }
        let val = parse_strict_json_bytes_with_limits(
            &resp.body,
            StrictJsonLimits::control_json(MAX_DELAY_RESPONSE_BYTES),
        )
        .map_err(|e| RunnerError::HttpProtocol(format!("invalid /delay JSON: {e}")))?;
        let delay_ms = val.get("delay").and_then(Value::as_u64).unwrap_or(0);
        if delay_ms == 0 || delay_ms > 60_000 {
            return Err(RunnerError::ProbeNoResponse {
                status: resp.status,
                detail: "core /delay returned missing, zero, or out-of-range delay".into(),
            });
        }

        let probed_at_ns = self.clock.now_ns();
        Ok(DelayProbeOutcome {
            leaf: leaf.to_owned(),
            url: url.to_owned(),
            delay_ms,
            probed_at_ns,
        })
    }

    /// Verify a live [`RedactedProxyGraph`] against the active whitelist (for audit checks).
    pub fn verify_live_graph(&self, graph: &RedactedProxyGraph) -> Result<VerifiedRoute, RunnerError> {
        let wl = {
            let guard = self.whitelist.read().unwrap_or_else(|e| e.into_inner());
            guard.clone().ok_or_else(|| {
                RunnerError::DagVerificationFailed("no selector whitelist configured".into())
            })?
        };
        verify_proxy_dag(graph, &wl.entry_group, Some(&wl.allowed_leaves))
    }

    /// Private HTTP/1.1 transport over `work/core.sock` — never exposed outside the 4 safe ops.
    ///
    /// Defends against root confused-deputy symlink TOCTOU and peer spoofing:
    /// 1. Validates `core.sock` via `fstatat(work_fd, "core.sock", AT_SYMLINK_NOFOLLOW)`
    ///    confirming `S_IFSOCK` and `st_uid == expected_socket_uid`.
    /// 2. Under root (`drop_thread_cred` / `euid == 0`), performs `connect(2)` on a
    ///    blocking worker with `pthread_setugid_np(child_uid, child_gid)` (restored via
    ///    `KAUTH_UID_NONE`/`KAUTH_GID_NONE` on Drop) so root can NEVER connect to a
    ///    `0600 root:wheel` socket across a symlink race.
    /// 3. Immediately after `connect()` and BEFORE writing a single byte, verifies
    ///    `ffi::peer_audit_info(fd)` matches the pinned running child identity.
    async fn send_http11(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<&[u8]>,
        max_body_bytes: usize,
        timeout: Duration,
    ) -> Result<RawHttpResponse, RunnerError> {
        validate_http_request_parts(method, path_and_query)?;
        let expected_uid = self.expected_socket_uid;
        let work_dir_fd = self.work_dir_fd.clone();
        let drop_cred = self.drop_thread_cred;
        let peer_pin = self.current_peer_pin();

        // Fail closed if running as root without dropped per-thread connect credentials
        // or if production RootAndNobody has no pinned child identity.
        let is_root_euid = unsafe { libc::geteuid() } == 0;
        if is_root_euid && drop_cred.is_none() {
            return Err(RunnerError::SocketInvalid(
                "refusing root core.sock connect without dropped per-thread credentials".into(),
            ));
        }
        if drop_cred.is_some() && peer_pin.is_none() {
            return Err(RunnerError::SocketInvalid(
                "refusing core.sock connect without pinned Mihomo peer identity".into(),
            ));
        }

        validate_core_socket_entry(&self.socket_path, work_dir_fd.as_deref(), expected_uid)?;

        let req = build_http11_request(method, path_and_query, body);
        let sock_path = self.socket_path.clone();

        tokio::time::timeout(timeout, async move {
            let mut stream = if let Some((c_uid, c_gid)) = drop_cred {
                let sp = sock_path.clone();
                let wfd = work_dir_fd.clone();
                let std_stream = tokio::task::spawn_blocking(move || -> Result<StdUnixStream, RunnerError> {
                    let _cred_guard = ThreadUgidGuard::enter(c_uid, c_gid)?;
                    validate_core_socket_entry(&sp, wfd.as_deref(), expected_uid)?;
                    let s = StdUnixStream::connect(&sp)
                        .map_err(|e| RunnerError::Io(format!("connect core.sock failed: {e}")))?;
                    s.set_nonblocking(true)
                        .map_err(|e| RunnerError::Io(format!("set_nonblocking failed: {e}")))?;
                    Ok(s)
                })
                .await
                .map_err(|e| RunnerError::Io(format!("core.sock connect worker panicked: {e}")))??;
                UnixStream::from_std(std_stream)
                    .map_err(|e| RunnerError::Io(format!("UnixStream::from_std failed: {e}")))?
            } else {
                UnixStream::connect(&sock_path)
                    .await
                    .map_err(|e| RunnerError::Io(format!("connect core.sock failed: {e}")))?
            };

            // Post-connect Darwin kernel peer audit BEFORE writing a single request byte.
            let peer = ffi::peer_audit_info(stream.as_raw_fd()).map_err(|e| {
                RunnerError::SocketInvalid(format!("core.sock peer audit failed: {e}"))
            })?;
            verify_core_socket_peer(&peer, peer_pin.as_ref(), expected_uid)?;

            stream
                .write_all(&req)
                .await
                .map_err(|e| RunnerError::Io(format!("write core.sock failed: {e}")))?;
            read_http11_response(&mut stream, max_body_bytes).await
        })
        .await
        .map_err(|_| {
            RunnerError::Timeout(format!(
                "{method} {path_and_query} exceeded {}ms",
                timeout.as_millis()
            ))
        })?
    }
}

fn validate_core_string(s: &str, field: &str) -> Result<(), RunnerError> {
    if s.len() > 256 || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(RunnerError::HttpProtocol(format!(
            "/proxies {field} exceeds length cap or contains control characters"
        )));
    }
    Ok(())
}

fn validate_core_socket_entry(
    sock_path: &Path,
    work_dir_fd: Option<&OwnedFd>,
    expected_uid: Option<u32>,
) -> Result<(), RunnerError> {
    let raw = sock_path.as_os_str().as_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err(RunnerError::SocketInvalid(
            "socket path is empty or contains NUL".into(),
        ));
    }
    if raw.len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(RunnerError::SocketInvalid(format!(
            "socket path length {} exceeds Darwin sun_path limit {MAX_UNIX_SOCKET_PATH_BYTES}",
            raw.len()
        )));
    }
    if let Some(work_fd) = work_dir_fd {
        let c_name = single_component_cstring("core.sock")?;
        let st = fstatat_nofollow(work_fd, &c_name)
            .map_err(|e| RunnerError::SocketInvalid(format!("fstatat(core.sock) failed: {e}")))?
            .ok_or_else(|| RunnerError::SocketInvalid("work/core.sock does not exist".into()))?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return Err(RunnerError::SocketInvalid(
                "work/core.sock is not a Unix domain socket (symlink/non-socket rejected)".into(),
            ));
        }
        if let Some(exp_uid) = expected_uid {
            if st.st_uid != exp_uid {
                return Err(RunnerError::SocketInvalid(format!(
                    "work/core.sock owner uid {} != expected {}",
                    st.st_uid, exp_uid
                )));
            }
        }
        return Ok(());
    }
    validate_unix_socket_path(sock_path)?;
    if let Some(exp_uid) = expected_uid {
        let meta = fs::symlink_metadata(sock_path)
            .map_err(|e| RunnerError::SocketInvalid(format!("cannot stat core.sock: {e}")))?;
        if meta.uid() != exp_uid {
            return Err(RunnerError::SocketInvalid(format!(
                "core.sock owner uid {} != expected {}",
                meta.uid(),
                exp_uid
            )));
        }
    }
    Ok(())
}

fn verify_core_socket_peer(
    peer: &ffi::PeerAuditInfo,
    pin: Option<&CorePeerPin>,
    expected_uid: Option<u32>,
) -> Result<(), RunnerError> {
    if let Some(pin) = pin {
        if peer.pid != pin.pid
            || peer.birth_us != pin.birth_us
            || peer.uid != pin.run_uid
            || peer.gid != pin.run_gid
        {
            return Err(RunnerError::SocketInvalid(format!(
                "core.sock peer identity mismatch: got pid={} uid={} gid={}, expected pid={} uid={} gid={}",
                peer.pid, peer.uid, peer.gid, pin.pid, pin.run_uid, pin.run_gid
            )));
        }
        if let Some(ref exp_path) = pin.expected_path {
            if Path::new(&peer.path) != exp_path.as_path() {
                return Err(RunnerError::SocketInvalid(
                    "core.sock peer executable path mismatch".into(),
                ));
            }
        }
        return Ok(());
    }
    if let Some(exp_uid) = expected_uid {
        if peer.uid != exp_uid {
            return Err(RunnerError::SocketInvalid(format!(
                "core.sock peer uid {} != expected {}",
                peer.uid, exp_uid
            )));
        }
    }
    Ok(())
}

/// Verify that `graph` forms a safe, cycle-free proxy DAG rooted at `entry_group`
/// (with `GLOBAL.now == entry_group`, depth `<= MAX_DAG_DEPTH`, zero reserved/direct/
/// provider/dialer escapes, and an active `.now` chain terminating at an allowed leaf).
pub fn verify_proxy_dag(
    graph: &RedactedProxyGraph,
    entry_group: &str,
    allowed_leaves: Option<&BTreeSet<String>>,
) -> Result<VerifiedRoute, RunnerError> {
    let global = graph.proxies.get("GLOBAL").ok_or_else(|| {
        RunnerError::DagVerificationFailed("GLOBAL group missing from /proxies".into())
    })?;
    if !global.is_selector_group() {
        return Err(RunnerError::DagVerificationFailed(format!(
            "GLOBAL has disallowed non-selector type {:?}",
            global.proxy_type
        )));
    }
    if global.dialer_proxy.is_some() {
        return Err(RunnerError::DagVerificationFailed(
            "GLOBAL has forbidden dialer-proxy".into(),
        ));
    }
    if global.provider_name.is_some() {
        return Err(RunnerError::DagVerificationFailed(
            "GLOBAL has forbidden provider-name".into(),
        ));
    }
    if global.all.len() != 1 || global.all[0] != entry_group {
        return Err(RunnerError::DagVerificationFailed(format!(
            "GLOBAL.all must be exactly [{entry_group:?}], got {:?}",
            global.all
        )));
    }
    if global.now.as_deref() != Some(entry_group) {
        return Err(RunnerError::DagVerificationFailed(format!(
            "GLOBAL.now is {:?}, expected Some({entry_group:?})",
            global.now
        )));
    }

    // 1. Exhaustive DFS over ALL reachable edges from `entry_group` to reject any cycle,
    //    excessive depth, dangling target, or unsafe leaf/group type anywhere in the DAG.
    let mut stack: Vec<String> = Vec::with_capacity(MAX_DAG_DEPTH + 1);
    let mut verified_max_depth: HashMap<String, usize> = HashMap::new();
    verify_dag_dfs(
        graph,
        entry_group,
        0,
        &mut stack,
        &mut verified_max_depth,
        allowed_leaves,
    )?;

    // 2. Follow the active `.now` route from `entry_group` to a verified leaf node.
    let mut active_chain: Vec<String> = Vec::with_capacity(MAX_DAG_DEPTH + 1);
    let mut current = entry_group;
    loop {
        if active_chain.iter().any(|seen| seen == current) {
            return Err(RunnerError::DagVerificationFailed(format!(
                "cycle detected along active route at {current:?}"
            )));
        }
        if active_chain.len() > MAX_DAG_DEPTH {
            return Err(RunnerError::DagVerificationFailed(format!(
                "active route depth exceeded maximum {MAX_DAG_DEPTH}"
            )));
        }
        let entry = graph.proxies.get(current).ok_or_else(|| {
            RunnerError::DagVerificationFailed(format!(
                "active route references missing node {current:?}"
            ))
        })?;
        active_chain.push(current.to_owned());

        if entry.is_allowed_leaf() {
            if let Some(leaves) = allowed_leaves {
                if !leaves.contains(current) {
                    return Err(RunnerError::DagVerificationFailed(format!(
                        "active leaf {current:?} is not in allowed leaf set"
                    )));
                }
            }
            break;
        }
        if !entry.is_allowed_group() {
            return Err(RunnerError::DagVerificationFailed(format!(
                "active route node {current:?} has disallowed type {:?}",
                entry.proxy_type
            )));
        }
        let next = entry.now.as_deref().ok_or_else(|| {
            RunnerError::DagVerificationFailed(format!(
                "active route group {current:?} has no selected 'now' member"
            ))
        })?;
        if !entry.all.iter().any(|m| m == next) {
            return Err(RunnerError::DagVerificationFailed(format!(
                "group {current:?} has now={next:?} which is not in its 'all' list"
            )));
        }
        current = next;
    }

    if active_chain.len() < 2 {
        return Err(RunnerError::DagVerificationFailed(
            "entry_group must route through at least one group to a leaf node".into(),
        ));
    }

    let chain_bytes = serde_json::to_vec(&active_chain)
        .map_err(|e| RunnerError::DagVerificationFailed(format!("serialize chain failed: {e}")))?;
    let route_epoch = sha256_hex(&chain_bytes);

    Ok(VerifiedRoute {
        active_chain,
        route_epoch,
    })
}

fn verify_dag_dfs(
    graph: &RedactedProxyGraph,
    node_name: &str,
    depth: usize,
    active_stack: &mut Vec<String>,
    verified_max_depth: &mut HashMap<String, usize>,
    allowed_leaves: Option<&BTreeSet<String>>,
) -> Result<(), RunnerError> {
    if active_stack.iter().any(|s| s == node_name) {
        return Err(RunnerError::DagVerificationFailed(format!(
            "cycle detected in proxy graph involving {node_name:?}"
        )));
    }
    if depth > MAX_DAG_DEPTH {
        return Err(RunnerError::DagVerificationFailed(format!(
            "proxy DAG depth exceeded maximum {MAX_DAG_DEPTH} at {node_name:?}"
        )));
    }
    if let Some(&prev_depth) = verified_max_depth.get(node_name) {
        // Already proven cycle-free and within depth bound from an equal or deeper depth.
        if prev_depth >= depth {
            return Ok(());
        }
    }
    if is_reserved_proxy_name(node_name) {
        return Err(RunnerError::DagVerificationFailed(format!(
            "proxy graph reaches forbidden reserved target {node_name:?}"
        )));
    }
    let entry = graph.proxies.get(node_name).ok_or_else(|| {
        RunnerError::DagVerificationFailed(format!(
            "proxy graph references missing target {node_name:?}"
        ))
    })?;
    if entry.dialer_proxy.is_some() {
        return Err(RunnerError::DagVerificationFailed(format!(
            "proxy {node_name:?} has forbidden dialer-proxy"
        )));
    }
    if entry.provider_name.is_some() {
        return Err(RunnerError::DagVerificationFailed(format!(
            "proxy {node_name:?} has forbidden provider-name"
        )));
    }

    if entry.is_allowed_leaf() {
        if let Some(leaves) = allowed_leaves {
            if !leaves.contains(node_name) {
                return Err(RunnerError::DagVerificationFailed(format!(
                    "leaf {node_name:?} is not in allowed leaf set"
                )));
            }
        }
        verified_max_depth
            .entry(node_name.to_owned())
            .and_modify(|d| *d = (*d).max(depth))
            .or_insert(depth);
        return Ok(());
    }

    if !entry.is_allowed_group() {
        return Err(RunnerError::DagVerificationFailed(format!(
            "node {node_name:?} has disallowed proxy type {:?}",
            entry.proxy_type
        )));
    }

    active_stack.push(node_name.to_owned());
    for member in &entry.all {
        verify_dag_dfs(
            graph,
            member,
            depth + 1,
            active_stack,
            verified_max_depth,
            allowed_leaves,
        )?;
    }
    active_stack.pop();
    verified_max_depth
        .entry(node_name.to_owned())
        .and_modify(|d| *d = (*d).max(depth))
        .or_insert(depth);
    Ok(())
}

fn is_allowed_leaf_type(proxy_type: &str) -> bool {
    matches!(proxy_type.to_ascii_lowercase().as_str(), "vless" | "trojan")
}

fn is_allowed_group_type(proxy_type: &str) -> bool {
    matches!(
        proxy_type.to_ascii_lowercase().as_str(),
        "selector" | "select" | "fallback"
    )
}

fn is_reserved_proxy_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "global" | "direct" | "reject" | "reject-drop" | "rejectdrop" | "pass" | "compatible"
    )
}

fn validate_proxy_identifier(name: &str, field: &str) -> Result<(), RunnerError> {
    if name.is_empty()
        || name.len() > MAX_PROXY_NAME_BYTES
        || name == "."
        || name == ".."
        || name.trim() != name
        || name.bytes().any(|b| {
            b < 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'%' | b'?' | b'#')
        })
    {
        return Err(RunnerError::InvalidArgument(format!(
            "{field} is empty, oversized, or contains forbidden characters"
        )));
    }
    Ok(())
}

fn extract_redacted_history(val: Option<&Value>) -> Vec<DelayHistoryEntry> {
    const MAX_HISTORY_ENTRIES: usize = 16;
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .take(MAX_HISTORY_ENTRIES)
        .filter_map(|item| {
            let obj = item.as_object()?;
            let time = obj.get("time").and_then(Value::as_str)?;
            if time.len() > 64 || time.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return None;
            }
            let delay = obj.get("delay").and_then(Value::as_u64)?;
            Some(DelayHistoryEntry {
                time: time.to_owned(),
                delay,
            })
        })
        .collect()
}

/// Percent-encode a URL path segment or query parameter value (RFC 3986 unreserved
/// characters `A-Z a-z 0-9 - _ . ~` kept verbatim, all other UTF-8 bytes `%XX`).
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

// ---------------------------------------------------------------------------
// Strict Bounded RFC 9112 HTTP/1.1 Parser over UnixStream (Zero Extra Crates)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawHttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn validate_unix_socket_path(path: &Path) -> Result<(), RunnerError> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err(RunnerError::SocketInvalid(
            "socket path is empty or contains NUL".into(),
        ));
    }
    if raw.len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(RunnerError::SocketInvalid(format!(
            "socket path length {} exceeds Darwin sun_path limit {MAX_UNIX_SOCKET_PATH_BYTES}",
            raw.len()
        )));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| RunnerError::SocketInvalid(format!("cannot stat core.sock: {e}")))?;
    if meta.file_type().is_symlink() {
        return Err(RunnerError::SocketInvalid(
            "core.sock path must not be a symlink".into(),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(RunnerError::SocketInvalid(
            "core.sock path is not a Unix domain socket".into(),
        ));
    }
    Ok(())
}

fn validate_http_request_parts(method: &str, path_and_query: &str) -> Result<(), RunnerError> {
    if !matches!(method, "GET" | "PUT") {
        return Err(RunnerError::HttpProtocol(format!(
            "disallowed HTTP method {method:?}"
        )));
    }
    if !path_and_query.starts_with('/')
        || path_and_query.len() > 2048
        || path_and_query.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(RunnerError::HttpProtocol(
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
    if !payload.is_empty() || method == "PUT" {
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

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn parse_http11_head(head_bytes: &[u8]) -> Result<(u16, Option<usize>, bool), RunnerError> {
    let head = std::str::from_utf8(head_bytes)
        .map_err(|_| RunnerError::HttpProtocol("non-UTF-8 HTTP response headers".into()))?;
    let mut lines = head.split("\r\n");

    let status_line = lines
        .next()
        .ok_or_else(|| RunnerError::HttpProtocol("empty HTTP response".into()))?;
    if status_line.contains('\n') || status_line.contains('\r') {
        return Err(RunnerError::HttpProtocol(
            "bare CR/LF in HTTP status line".into(),
        ));
    }
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| RunnerError::HttpProtocol("invalid HTTP version in status line".into()))?;
    let code_str = rest.split(' ').next().unwrap_or("");
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RunnerError::HttpProtocol("invalid HTTP status code".into()));
    }
    let status: u16 = code_str
        .parse()
        .map_err(|_| RunnerError::HttpProtocol("HTTP status code overflow".into()))?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut saw_te = false;
    let mut header_count = 0usize;

    for line in lines {
        if line.contains('\n') || line.contains('\r') {
            return Err(RunnerError::HttpProtocol(
                "bare CR/LF in HTTP header line".into(),
            ));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(RunnerError::HttpProtocol(
                "obsolete line folding (obs-fold) rejected".into(),
            ));
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(RunnerError::HttpProtocol(format!(
                "HTTP response exceeds {MAX_HTTP_HEADERS} headers"
            )));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| RunnerError::HttpProtocol("malformed HTTP header line".into()))?;
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err(RunnerError::HttpProtocol("invalid HTTP header name".into()));
        }
        let val = value.trim();

        if name.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(RunnerError::HttpProtocol(
                    "malformed Content-Length header".into(),
                ));
            }
            let len: usize = val
                .parse()
                .map_err(|_| RunnerError::HttpProtocol("Content-Length overflow".into()))?;
            if let Some(prev) = content_length {
                if prev != len {
                    return Err(RunnerError::HttpProtocol(
                        "conflicting duplicate Content-Length headers".into(),
                    ));
                }
            } else {
                content_length = Some(len);
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if saw_te {
                return Err(RunnerError::HttpProtocol(
                    "duplicate Transfer-Encoding headers rejected".into(),
                ));
            }
            saw_te = true;
            if val.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else {
                return Err(RunnerError::HttpProtocol(format!(
                    "unsupported Transfer-Encoding {val:?}"
                )));
            }
        }
    }

    // RFC 9112 smuggling defense: forbid Content-Length + Transfer-Encoding together.
    if saw_te && content_length.is_some() {
        return Err(RunnerError::HttpProtocol(
            "response contains both Content-Length and Transfer-Encoding".into(),
        ));
    }

    Ok((status, content_length, is_chunked))
}

async fn read_http11_response(
    stream: &mut UnixStream,
    max_body_bytes: usize,
) -> Result<RawHttpResponse, RunnerError> {
    let mut raw = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];

    let header_sep = loop {
        if let Some(pos) = find_header_end(&raw) {
            if pos > MAX_HTTP_HEADER_BYTES {
                return Err(RunnerError::HttpProtocol(format!(
                    "HTTP response headers exceed {MAX_HTTP_HEADER_BYTES} bytes"
                )));
            }
            break pos;
        }
        if raw.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(RunnerError::HttpProtocol(format!(
                "HTTP response headers exceed {MAX_HTTP_HEADER_BYTES} bytes"
            )));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| RunnerError::Io(format!("read core.sock headers failed: {e}")))?;
        if n == 0 {
            return Err(RunnerError::HttpProtocol(
                "unexpected EOF before complete HTTP response headers".into(),
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
    };

    let (status, content_length, is_chunked) = parse_http11_head(&raw[..header_sep])?;
    let mut leftover = raw.split_off(header_sep + 4);

    if status == 204 || status == 304 || (100..200).contains(&status) {
        return Ok(RawHttpResponse {
            status,
            body: Vec::new(),
        });
    }

    if is_chunked {
        let body = read_chunked_body(stream, &mut leftover, max_body_bytes).await?;
        return Ok(RawHttpResponse { status, body });
    }

    if let Some(expected_len) = content_length {
        if expected_len > max_body_bytes {
            return Err(RunnerError::HttpProtocol(format!(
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
                .map_err(|e| RunnerError::Io(format!("read core.sock body failed: {e}")))?;
            if n == 0 {
                return Err(RunnerError::HttpProtocol(format!(
                    "truncated HTTP body: got {} of {expected_len} bytes",
                    leftover.len()
                )));
            }
            leftover.extend_from_slice(&tmp[..n]);
        }
        return Ok(RawHttpResponse {
            status,
            body: leftover,
        });
    }

    // Close-delimited body bounded strictly at max_body_bytes.
    if leftover.len() > max_body_bytes {
        return Err(RunnerError::HttpProtocol(format!(
            "response body exceeds limit {max_body_bytes}"
        )));
    }
    loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| RunnerError::Io(format!("read core.sock body failed: {e}")))?;
        if n == 0 {
            break;
        }
        if leftover.len().saturating_add(n) > max_body_bytes {
            return Err(RunnerError::HttpProtocol(format!(
                "response body exceeds limit {max_body_bytes}"
            )));
        }
        leftover.extend_from_slice(&tmp[..n]);
    }
    Ok(RawHttpResponse {
        status,
        body: leftover,
    })
}

async fn read_chunked_body(
    stream: &mut UnixStream,
    buf: &mut Vec<u8>,
    max_body_bytes: usize,
) -> Result<Vec<u8>, RunnerError> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let mut tmp = [0u8; 4096];
    let max_wire_bytes = max_body_bytes.saturating_add(MAX_HTTP_CHUNK_WIRE_OVERHEAD);
    let mut total_wire_bytes = buf.len();
    if total_wire_bytes > max_wire_bytes {
        return Err(RunnerError::HttpProtocol(
            "chunked wire bytes exceed limit".into(),
        ));
    }
    let mut chunk_count = 0usize;

    loop {
        let line_end = loop {
            if let Some(pos) = find_crlf(&buf[cursor..]) {
                break cursor + pos;
            }
            if buf.len() - cursor > 1024 {
                return Err(RunnerError::HttpProtocol(
                    "chunk header line too long".into(),
                ));
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| RunnerError::Io(format!("chunk header read failed: {e}")))?;
            if n == 0 {
                return Err(RunnerError::HttpProtocol(
                    "unexpected EOF while reading chunk header".into(),
                ));
            }
            total_wire_bytes = total_wire_bytes.saturating_add(n);
            if total_wire_bytes > max_wire_bytes {
                return Err(RunnerError::HttpProtocol(
                    "chunked wire bytes exceed limit".into(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[cursor..line_end])
            .map_err(|_| RunnerError::HttpProtocol("non-UTF-8 chunk size line".into()))?;
        if size_line.contains(';') {
            return Err(RunnerError::HttpProtocol(
                "HTTP chunk extensions are forbidden".into(),
            ));
        }
        let hex_part = size_line.trim_matches(|c| c == ' ' || c == '\t');
        if hex_part.is_empty()
            || hex_part.len() > 16
            || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(RunnerError::HttpProtocol("invalid hex chunk size".into()));
        }
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| RunnerError::HttpProtocol("chunk size overflow".into()))?;
        cursor = line_end + 2;

        if chunk_size == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let end = loop {
                    if let Some(pos) = find_crlf(&buf[cursor..]) {
                        break cursor + pos;
                    }
                    let n = stream
                        .read(&mut tmp)
                        .await
                        .map_err(|e| RunnerError::Io(format!("chunk trailer read failed: {e}")))?;
                    if n == 0 {
                        return Err(RunnerError::HttpProtocol(
                            "unexpected EOF inside chunked trailers before terminating CRLF".into(),
                        ));
                    }
                    total_wire_bytes = total_wire_bytes.saturating_add(n);
                    if total_wire_bytes > max_wire_bytes {
                        return Err(RunnerError::HttpProtocol(
                            "chunked wire bytes exceed limit".into(),
                        ));
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() - cursor > 4096 {
                        return Err(RunnerError::HttpProtocol(
                            "chunk trailers exceed limit".into(),
                        ));
                    }
                };
                if end == cursor {
                    // Explicit empty CRLF line terminates chunked transfer coding.
                    return Ok(out);
                }
                trailer_bytes = trailer_bytes.saturating_add(end - cursor + 2);
                if trailer_bytes > 4096 {
                    return Err(RunnerError::HttpProtocol(
                        "chunk trailers exceed limit".into(),
                    ));
                }
                cursor = end + 2;
            }
        }

        chunk_count = chunk_count.saturating_add(1);
        if chunk_count > MAX_HTTP_CHUNKS {
            return Err(RunnerError::HttpProtocol(format!(
                "chunk count exceeds limit {MAX_HTTP_CHUNKS}"
            )));
        }

        if out.len().saturating_add(chunk_size) > max_body_bytes {
            return Err(RunnerError::HttpProtocol(format!(
                "chunked response exceeds limit {max_body_bytes}"
            )));
        }

        let needed = chunk_size.saturating_add(2);
        while buf.len() - cursor < needed {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| RunnerError::Io(format!("chunk payload read failed: {e}")))?;
            if n == 0 {
                return Err(RunnerError::HttpProtocol(
                    "unexpected EOF inside chunk payload".into(),
                ));
            }
            total_wire_bytes = total_wire_bytes.saturating_add(n);
            if total_wire_bytes > max_wire_bytes {
                return Err(RunnerError::HttpProtocol(
                    "chunked wire bytes exceed limit".into(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }

        out.extend_from_slice(&buf[cursor..cursor + chunk_size]);
        if &buf[cursor + chunk_size..cursor + chunk_size + 2] != b"\r\n" {
            return Err(RunnerError::HttpProtocol(
                "missing CRLF after chunk payload".into(),
            ));
        }
        cursor += needed;

        if cursor >= 8192 {
            buf.drain(..cursor);
            cursor = 0;
        }
    }
}

// ===========================================================================
// 9. Process Supervisor (`pre_exec` Isolation + `killpg` Stop/Drop)
// ===========================================================================

/// Process spawn options for [`MihomoRunner::start`].
#[derive(Debug, Clone)]
pub struct SpawnOptions {
    /// Drop privileges to `nobody` via `setgroups(1, &gid)` + `setgid` + `setuid`
    /// inside async-signal-safe `pre_exec`. Always `true` in production; may be
    /// `false` only in unprivileged unit tests.
    pub drop_to_nobody: bool,
    /// Optional explicit CLI arguments (defaults to `["-d", work_dir, "-f", config_path]`).
    pub custom_args: Option<Vec<OsString>>,
    /// Graceful `SIGTERM` wait before escalating to `SIGKILL` via `killpg`.
    pub stop_grace_timeout: Duration,
}

impl Default for SpawnOptions {
    fn default() -> Self {
        Self {
            drop_to_nobody: true,
            custom_args: None,
            stop_grace_timeout: DEFAULT_STOP_GRACE_TIMEOUT,
        }
    }
}

/// Verified metadata for a currently running child Mihomo process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcessInfo {
    pub pid: u32,
    pub birth_us: Option<u64>,
    pub run_uid: u32,
    pub run_gid: u32,
    pub binary_path: PathBuf,
}

struct ActiveChild {
    child: Child,
    info: RunningProcessInfo,
    stop_grace_timeout: Duration,
    stderr_task: Option<JoinHandle<()>>,
    reaped: bool,
}

/// Safely send `signal` to process group `pgid` via `libc::killpg`, refusing
/// dangerous values (`pgid <= 1`) that could signal our own process group or init.
fn safe_killpg(pid: u32, sig: libc::c_int) {
    if pid <= 1 {
        return;
    }
    let Ok(pgid) = libc::pid_t::try_from(pid) else {
        return;
    };
    // SAFETY: `pgid > 1` is the dedicated `setsid()` process group of the child.
    unsafe {
        let _ = libc::killpg(pgid, sig);
    }
}

/// Immediate lock-free emergency `SIGKILL` of a supervised Mihomo process group
/// (`pgid == pid > 1`), invoked by `AuditActor` on PF tampering or gateway listener loss.
pub fn emergency_killpg(pid: u32) {
    safe_killpg(pid, libc::SIGKILL);
}

/// Non-blocking check whether direct child `pid` has exited WITHOUT reaping it
/// (`waitid(P_PID, pid, ..., WEXITED | WNOWAIT | WNOHANG)`), so the kernel keeps
/// `pid` reserved while we sweep its process group with `killpg(pid, SIGKILL)`.
fn child_exited_no_reap(pid: u32) -> bool {
    let Ok(c_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if c_pid <= 1 {
        return false;
    }
    loop {
        let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: Valid `siginfo_t` output; `WEXITED | WNOWAIT | WNOHANG` does not reap.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                c_pid as libc::id_t,
                &mut si,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        if rc == 0 {
            return si.si_pid == c_pid;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return false;
    }
}

/// Synchronous `killpg` + `WNOWAIT` grandchild sweep + `Child::try_wait` reap
/// used by [`ActiveChild::drop`] so no child or grandchild process can ever leak
/// if [`MihomoRunner`] or an in-flight `.stop().await` future is dropped/cancelled.
///
/// Reaps exclusively through `child.try_wait()` (NEVER raw `libc::waitpid`) so
/// `tokio::process::Child` never double-reaps a recycled PID, and retries `EINTR`.
fn terminate_process_group_sync(child: &mut Child, pid: u32) {
    if pid <= 1 {
        return;
    }

    safe_killpg(pid, libc::SIGTERM);

    // Brief synchronous grace window (~100ms) checking exit WITHOUT reaping yet so
    // PID remains pinned while we unconditionally sweep PGID with SIGKILL.
    for _ in 0..20 {
        if child_exited_no_reap(pid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    // Unconditionally sweep the entire process group with SIGKILL BEFORE final reap
    // so any grandchild ignoring SIGTERM is terminated with zero PID-reuse window.
    safe_killpg(pid, libc::SIGKILL);

    for _ in 0..40 {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        }
    }
}

impl Drop for ActiveChild {
    fn drop(&mut self) {
        if let Some(handle) = self.stderr_task.take() {
            handle.abort();
        }
        if !self.reaped {
            // Even if direct child already exited (zombie), sweep any surviving
            // grandchildren in PGID BEFORE reaping `self.child`.
            if child_exited_no_reap(self.info.pid) {
                safe_killpg(self.info.pid, libc::SIGKILL);
                let _ = self.child.try_wait();
                self.reaped = true;
            } else {
                terminate_process_group_sync(&mut self.child, self.info.pid);
                self.reaped = true;
            }
        }
    }
}

struct ManagedChildGuard {
    active: Option<ActiveChild>,
}

impl ManagedChildGuard {
    fn empty() -> Self {
        Self { active: None }
    }
}

impl Drop for ManagedChildGuard {
    fn drop(&mut self) {
        // Dropping `ActiveChild` performs full stderr abort + SIGKILL PGID sweep + reap.
        drop(self.active.take());
    }
}

/// End-to-end supervisor managing the runtime directory, supply-chain binary
/// verification, atomic `cfg/config.json` writes, `nobody`-isolated child process,
/// redacted stderr ring buffer, and strict 4-operation `work/core.sock` broker.
pub struct MihomoRunner {
    runtime_dir: RuntimeDir,
    broker: CoreBrokerClient,
    stderr_buffer: RedactedStderrBuffer,
    child_guard: ManagedChildGuard,
}

impl fmt::Debug for MihomoRunner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MihomoRunner")
            .field("root_path", &self.runtime_dir.root_path())
            .field(
                "running_pid",
                &self.child_guard.active.as_ref().map(|a| a.info.pid),
            )
            .field("stderr_buffer", &self.stderr_buffer)
            .finish()
    }
}

impl MihomoRunner {
    /// Construct a new supervisor around an already-opened, lock-held [`RuntimeDir`].
    pub fn new(runtime_dir: RuntimeDir) -> Self {
        Self::with_clock(runtime_dir, Arc::new(SystemMonotonicClock))
    }

    /// Construct a supervisor with an injectable [`MonotonicClock`] (for deterministic tests).
    pub fn with_clock(runtime_dir: RuntimeDir, clock: Arc<dyn MonotonicClock>) -> Self {
        let broker = CoreBrokerClient::for_runtime_dir(&runtime_dir, clock);
        Self {
            runtime_dir,
            broker,
            stderr_buffer: RedactedStderrBuffer::default(),
            child_guard: ManagedChildGuard::empty(),
        }
    }

    pub fn runtime_dir(&self) -> &RuntimeDir {
        &self.runtime_dir
    }

    pub fn broker(&self) -> &CoreBrokerClient {
        &self.broker
    }

    pub fn stderr_buffer(&self) -> &RedactedStderrBuffer {
        &self.stderr_buffer
    }

    pub fn running_info(&self) -> Option<&RunningProcessInfo> {
        self.child_guard.active.as_ref().map(|a| &a.info)
    }

    /// Verify `candidate_path` (`O_RDONLY | O_NOFOLLOW`, SHA-256 over open FD) and
    /// atomically install it at `bin/mihomo` (`0550`).
    pub fn install_verified_binary(
        &self,
        candidate_path: &Path,
        expected_sha256: &str,
    ) -> Result<VerifiedBinary, RunnerError> {
        self.runtime_dir
            .install_verified_binary(candidate_path, expected_sha256)
    }

    /// Parse a Stage-2 Mihomo JSON config, register all embedded & extra secrets in
    /// the stderr redactor, install its selector/leaf whitelist on the `core.sock`
    /// broker, invalidate `route_epoch`, and atomically write `cfg/config.json` (`0440`).
    pub fn apply_config(
        &self,
        config_json_bytes: &[u8],
        extra_secrets: &[String],
    ) -> Result<PathBuf, RunnerError> {
        let parsed: Value = serde_json::from_slice(config_json_bytes).map_err(|e| {
            RunnerError::InvalidArgument(format!("config.json is not valid JSON: {e}"))
        })?;
        let whitelist = SelectWhitelist::from_config_json(&parsed)?;
        let mut secrets = extract_config_secrets(&parsed);
        secrets.extend(extra_secrets.iter().cloned());
        self.stderr_buffer.register_secrets(&secrets);
        for s in secrets {
            zeroize_string(s);
        }
        self.broker.set_whitelist(whitelist);
        self.runtime_dir.write_config_atomic(config_json_bytes)
    }

    /// Spawn `bin/mihomo` inside an isolated session/process group (`setsid`),
    /// with `RLIMIT_CORE = 0`, cleared environment (`DYLD_*` stripped), bounded
    /// redacted stderr ring buffer, and (when `options.drop_to_nobody == true`)
    /// async-signal-safe `setgroups(1, &nobody_gid)` + `setgid` + `setuid`.
    pub async fn start(&mut self, options: SpawnOptions) -> Result<RunningProcessInfo, RunnerError> {
        if !options.drop_to_nobody
            && (matches!(self.runtime_dir.ownership(), OwnershipPolicy::RootAndNobody(_))
                || unsafe { libc::geteuid() } == 0)
        {
            return Err(RunnerError::InvalidArgument(
                "drop_to_nobody=false is strictly forbidden when running as root / RootAndNobody"
                    .into(),
            ));
        }

        if self.child_guard.active.is_some() {
            self.stop(false).await?;
        }

        self.broker.invalidate_route_epoch();
        self.broker.set_peer_pin(None);
        self.runtime_dir.validate_ready_to_spawn()?;
        self.runtime_dir.clear_work_dir()?;

        let drop_identity: Option<NobodyIdentity> = if options.drop_to_nobody {
            match self.runtime_dir.ownership() {
                OwnershipPolicy::RootAndNobody(nobody) => Some(nobody),
                OwnershipPolicy::CurrentUser { .. } => Some(lookup_nobody()?),
            }
        } else {
            None
        };

        let (run_uid, run_gid) = match drop_identity {
            Some(nobody) => (nobody.uid, nobody.gid),
            None => self.runtime_dir.ownership().child_identity(),
        };

        let binary_path = self.runtime_dir.mihomo_bin_path();
        let work_dir = self.runtime_dir.work_dir();
        let config_path = self.runtime_dir.config_path();

        let mut cmd = Command::new(&binary_path);
        match options.custom_args {
            Some(ref args) => {
                cmd.args(args);
            }
            None => {
                cmd.arg("-d")
                    .arg(&work_dir)
                    .arg("-f")
                    .arg(&config_path);
            }
        }
        cmd.current_dir(&work_dir)
            .env_clear()
            .env("HOME", &work_dir)
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        // SAFETY: The `pre_exec` closure runs strictly between `fork()` and `exec()`
        // and calls ONLY async-signal-safe libc syscalls with zero heap allocations
        // and zero locks. All identity values (`Copy`) were resolved prior to `fork()`.
        unsafe {
            cmd.pre_exec(move || {
                // 1. Dedicated session & process group (`pgid == child_pid`) for atomic `killpg`.
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }

                // 2. Restrictive umask so `work/core.sock` is created 0600/0700 atomically.
                libc::umask(0o077);

                // 3. Disable core dumps (`RLIMIT_CORE = 0`) so credentials never hit disk.
                let zero_rlim = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &zero_rlim) != 0 {
                    return Err(io::Error::last_os_error());
                }

                // 4. Irreversible privilege drop to `nobody` (clearing macOS supplementary groups).
                if let Some(nobody) = drop_identity {
                    let groups: [libc::gid_t; 1] = [nobody.gid];
                    if libc::setgroups(1, groups.as_ptr()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::setgid(nobody.gid) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::setuid(nobody.uid) != 0 {
                        return Err(io::Error::last_os_error());
                    }

                    // 6-ID self-check: real/effective UID/GID + supplementary groups +
                    // async-signal-safe saved-ID irreversibility probes (`set*id(0)` must fail).
                    if libc::getuid() != nobody.uid
                        || libc::geteuid() != nobody.uid
                        || libc::getgid() != nobody.gid
                        || libc::getegid() != nobody.gid
                    {
                        return Err(io::Error::from_raw_os_error(libc::EPERM));
                    }
                    let mut observed: [libc::gid_t; 8] = [0; 8];
                    let n = libc::getgroups(
                        observed.len() as libc::c_int,
                        observed.as_mut_ptr(),
                    );
                    if n != 1 || observed[0] != nobody.gid {
                        return Err(io::Error::from_raw_os_error(libc::EPERM));
                    }
                    if libc::setuid(0) == 0
                        || libc::seteuid(0) == 0
                        || libc::setgid(0) == 0
                        || libc::setegid(0) == 0
                    {
                        return Err(io::Error::from_raw_os_error(libc::EPERM));
                    }
                }

                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| RunnerError::ProcessSpawnFailed(format!("spawn failed: {e}")))?;

        let pid = child.id().ok_or_else(|| {
            RunnerError::ProcessSpawnFailed("spawned child exited immediately without pid".into())
        })?;

        let stderr_task = child
            .stderr
            .take()
            .map(|stderr| spawn_stderr_drain(stderr, self.stderr_buffer.clone()));

        let birth_us = i32::try_from(pid)
            .ok()
            .and_then(|c_pid| ffi::process_birth(c_pid, run_uid, run_gid, binary_path.to_str()));

        let info = RunningProcessInfo {
            pid,
            birth_us,
            run_uid,
            run_gid,
            binary_path: binary_path.clone(),
        };

        if let Some(b) = birth_us {
            self.broker.set_peer_pin(Some(CorePeerPin {
                pid,
                birth_us: b,
                run_uid,
                run_gid,
                expected_path: Some(binary_path),
            }));
        }

        self.child_guard.active = Some(ActiveChild {
            child,
            info: info.clone(),
            stop_grace_timeout: options.stop_grace_timeout,
            stderr_task,
            reaped: false,
        });

        Ok(info)
    }

    /// Poll whether the child process has exited without blocking.
    ///
    /// If the direct child exited, sweeps its entire process group with `SIGKILL`
    /// BEFORE reaping the zombie so no grandchild survives and PID cannot be reused.
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, RunnerError> {
        let Some(ref mut active) = self.child_guard.active else {
            return Err(RunnerError::ProcessNotRunning);
        };
        if !active.reaped && child_exited_no_reap(active.info.pid) {
            safe_killpg(active.info.pid, libc::SIGKILL);
        }
        match active.child.try_wait() {
            Ok(Some(status)) => {
                active.reaped = true;
                self.broker.invalidate_route_epoch();
                self.broker.set_peer_pin(None);
                Ok(Some(status))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(RunnerError::Io(format!("try_wait failed: {e}"))),
        }
    }

    /// Verify via `Sources/status.c` (`cm_check_listener`, strict mode) that the
    /// running child exclusively owns TCP `127.0.0.1:<port>` with zero extra binds.
    ///
    /// Fails closed with [`ListenerResult::BirthMismatch`] if `birth_us` was never
    /// verified (never downgrading to `birth == 0`).
    pub fn verify_listener_owned(&self, port: u16) -> ListenerResult {
        let Some(ref active) = self.child_guard.active else {
            return ListenerResult::NoProc;
        };
        let Ok(c_pid) = i32::try_from(active.info.pid) else {
            return ListenerResult::Invalid;
        };
        let Some(birth_us) = active.info.birth_us else {
            return ListenerResult::BirthMismatch;
        };
        let path_str = active.info.binary_path.to_str();
        ffi::check_listener(
            c_pid,
            birth_us,
            active.info.run_uid,
            active.info.run_gid,
            path_str,
            port,
            true,
        )
    }

    /// Gracefully terminate the entire Mihomo process group via `killpg(SIGTERM)`,
    /// unconditionally sweep PGID with `killpg(SIGKILL)` before reaping so no
    /// grandchildren survive, abort/drain stderr, scrub `work/`, and optionally
    /// delete `cfg/config.json`. Cancellation-safe via [`ActiveChild::drop`].
    pub async fn stop(&mut self, remove_config: bool) -> Result<(), RunnerError> {
        self.broker.invalidate_route_epoch();
        self.broker.set_peer_pin(None);

        if let Some(mut active) = self.child_guard.active.take() {
            if !active.reaped {
                let pid = active.info.pid;
                safe_killpg(pid, libc::SIGTERM);

                // Poll `WNOWAIT` until child exits OR grace deadline expires (on CLOCK_MONOTONIC)
                // WITHOUT reaping yet, keeping PID pinned for the SIGKILL grandchild sweep.
                let grace_ns = u64::try_from(active.stop_grace_timeout.as_nanos())
                    .unwrap_or(u64::MAX);
                let deadline_ns = ffi::monotonic_now_ns().saturating_add(grace_ns);
                while !child_exited_no_reap(pid) && ffi::monotonic_now_ns() < deadline_ns {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }

                // Always sweep the entire PGID with SIGKILL BEFORE reaping direct child!
                safe_killpg(pid, libc::SIGKILL);
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    active.child.wait(),
                )
                .await;
                active.reaped = true;
            }

            if let Some(mut handle) = active.stderr_task.take() {
                if tokio::time::timeout(Duration::from_millis(250), &mut handle)
                    .await
                    .is_err()
                {
                    handle.abort();
                }
            }
        }

        let _ = self.runtime_dir.clear_work_dir();
        if remove_config {
            let _ = self.runtime_dir.remove_config()?;
            self.stderr_buffer.clear_secrets();
        }
        Ok(())
    }

    /// Stop Mihomo (if running), clear secrets, and remove the entire runtime tree.
    pub async fn shutdown_and_cleanup(mut self) -> Result<(), RunnerError> {
        self.stop(true).await?;
        self.stderr_buffer.clear_secrets();
        self.runtime_dir.cleanup()
    }
}

// ===========================================================================
// 10. Comprehensive Unprivileged Unit Tests (Zero Root, Local Mock Core)
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    use tempfile::TempDir;
    use tokio::net::UnixListener;

    #[derive(Debug)]
    struct VirtualClock {
        now_ns: AtomicU64,
    }

    impl VirtualClock {
        fn new(start_ns: MonotonicNs) -> Self {
            Self {
                now_ns: AtomicU64::new(start_ns),
            }
        }

        fn advance_ns(&self, delta_ns: MonotonicNs) {
            self.now_ns.fetch_add(delta_ns, Ordering::SeqCst);
        }
    }

    impl MonotonicClock for VirtualClock {
        fn now_ns(&self) -> MonotonicNs {
            self.now_ns.load(Ordering::SeqCst)
        }
    }

    fn temp_base_dir() -> TempDir {
        // Use `/private/tmp` so paths have no `/var` ancestor symlink AND stay
        // well under macOS's 104-byte Unix `sun_path` limit.
        tempfile::Builder::new()
            .prefix("cm-run-")
            .tempdir_in("/private/tmp")
            .expect("create temp base dir under /private/tmp")
    }

    fn open_test_runtime(base: &Path, uid: u32) -> RuntimeDir {
        let mut cfg =
            RuntimeDirConfig::for_unprivileged_tests(base, uid).expect("unprivileged config");
        cfg.reject_ancestor_symlinks = true;
        RuntimeDir::open(cfg).expect("open test runtime dir")
    }

    fn sample_stage2_config(sock_path: &Path) -> Value {
        json!({
            "mode": "global",
            "allow-lan": false,
            "bind-address": "127.0.0.1",
            "mixed-port": 0,
            "tun": { "enable": false, "auto-route": false },
            "external-controller-unix": sock_path.to_string_lossy(),
            "authentication": ["deadbeefcafebabe0011223344556677:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"],
            "proxies": [
                {
                    "name": "node-a",
                    "type": "vless",
                    "server": "198.51.100.10",
                    "port": 443,
                    "uuid": "550e8400-e29b-41d4-a716-446655440000",
                    "tls": true,
                    "servername": "node-a.example",
                    "reality-opts": {
                        "public-key": "REALITY_PUBLIC_KEY_SECRET_43_CHARS_01234567",
                        "short-id": "abcdef0123456789"
                    }
                },
                {
                    "name": "node-b",
                    "type": "trojan",
                    "server": "198.51.100.20",
                    "port": 443,
                    "password": "super-secret-trojan-password-xyz",
                    "sni": "node-b.example"
                }
            ],
            "proxy-groups": [
                {
                    "name": "Protected Entry",
                    "type": "select",
                    "proxies": ["AutoFallback", "node-a", "node-b"]
                },
                {
                    "name": "AutoFallback",
                    "type": "fallback",
                    "proxies": ["node-a", "node-b"],
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": 300
                },
                {
                    "name": "GLOBAL",
                    "type": "select",
                    "proxies": ["Protected Entry"]
                }
            ],
            "listeners": [
                {
                    "name": "protected-gateway",
                    "type": "mixed",
                    "listen": "127.0.0.1",
                    "port": 17893,
                    "proxy": "Protected Entry",
                    "udp": false,
                    "users": [
                        {
                            "username": "deadbeefcafebabe0011223344556677",
                            "password": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                        }
                    ]
                }
            ],
            "rules": []
        })
    }

    // -----------------------------------------------------------------------
    // 1. Dynamic `nobody` lookup tests
    // -----------------------------------------------------------------------

    #[test]
    fn lookup_nobody_returns_valid_unsigned_u32_not_hardcoded_65534() {
        let nobody = lookup_nobody().expect("getpwnam_r(\"nobody\") must succeed on macOS");
        assert_ne!(nobody.uid, 0, "nobody must never be root");
        assert_ne!(nobody.gid, 0, "nobody gid must never be wheel/root");
        assert_ne!(nobody.uid, u32::MAX, "nobody must not be u32::MAX sentinel");
        assert_ne!(nobody.gid, u32::MAX, "nobody gid must not be u32::MAX sentinel");
        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                nobody.uid, 4_294_967_294,
                "macOS nobody uid is unsigned 4294967294 (0xfffffffe), never 65534"
            );
            assert_eq!(
                nobody.gid, 4_294_967_294,
                "macOS nobody gid is unsigned 4294967294 (0xfffffffe), never 65534"
            );
        }
    }

    // -----------------------------------------------------------------------
    // 2. Runtime directory layout, O_NOFOLLOW/O_DIRECTORY, flock, atomic config
    // -----------------------------------------------------------------------

    #[test]
    fn runtime_dir_layout_modes_flock_and_cleanup() {
        let base = temp_base_dir();
        let rt = open_test_runtime(base.path(), 501);

        assert_eq!(rt.root_path(), base.path().join("clash-monitor-501"));
        assert_eq!(
            fs::metadata(rt.root_path()).unwrap().permissions().mode() & 0o7777,
            0o750
        );
        assert_eq!(
            fs::metadata(rt.bin_dir()).unwrap().permissions().mode() & 0o7777,
            0o750
        );
        assert_eq!(
            fs::metadata(rt.cfg_dir()).unwrap().permissions().mode() & 0o7777,
            0o750
        );
        assert_eq!(
            fs::metadata(rt.work_dir()).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            fs::metadata(rt.lock_path()).unwrap().permissions().mode() & 0o7777,
            0o600
        );

        // Second concurrent opener MUST fail closed with AlreadyLocked.
        let second_cfg =
            RuntimeDirConfig::for_unprivileged_tests(base.path(), 501).expect("cfg");
        let err = RuntimeDir::open(second_cfg).expect_err("exclusive helper.lock must block");
        assert!(matches!(err, RunnerError::AlreadyLocked(_)), "got {err:?}");

        // Cleanup removes the entire runtime tree cleanly.
        let root_path = rt.root_path().to_path_buf();
        rt.cleanup().expect("cleanup must succeed");
        assert!(!root_path.exists());
    }

    #[test]
    fn runtime_dir_rejects_symlinks_on_base_root_and_subdirs() {
        let base = temp_base_dir();
        let real_target = base.path().join("real");
        fs::create_dir(&real_target).unwrap();

        // 1. Symlink at base_dir itself.
        let base_link = base.path().join("base-link");
        symlink(&real_target, &base_link).unwrap();
        let cfg = RuntimeDirConfig::for_unprivileged_tests(&base_link, 502).unwrap();
        assert!(matches!(
            RuntimeDir::open(cfg),
            Err(RunnerError::RuntimeDirViolation(_))
        ));

        // 2. Symlink at `clash-monitor-<uid>`.
        let root_link = base.path().join("clash-monitor-503");
        symlink(&real_target, &root_link).unwrap();
        let cfg = RuntimeDirConfig::for_unprivileged_tests(base.path(), 503).unwrap();
        assert!(matches!(
            RuntimeDir::open(cfg),
            Err(RunnerError::RuntimeDirViolation(_))
        ));

        // 3. Symlink at `cfg` subdirectory.
        let root_504 = base.path().join("clash-monitor-504");
        fs::create_dir(&root_504).unwrap();
        symlink(&real_target, root_504.join("cfg")).unwrap();
        let cfg = RuntimeDirConfig::for_unprivileged_tests(base.path(), 504).unwrap();
        assert!(matches!(
            RuntimeDir::open(cfg),
            Err(RunnerError::RuntimeDirViolation(_))
        ));

        // 4. Ancestor symlink rejected when `reject_ancestor_symlinks` is enabled.
        let nested_under_link = base_link.join("nested");
        fs::create_dir_all(&nested_under_link).unwrap();
        let mut strict_cfg =
            RuntimeDirConfig::for_unprivileged_tests(&nested_under_link, 599).unwrap();
        strict_cfg.reject_ancestor_symlinks = true;
        assert!(matches!(
            RuntimeDir::open(strict_cfg),
            Err(RunnerError::RuntimeDirViolation(_))
        ));
    }

    #[test]
    fn atomic_config_write_enforces_0440_replaces_cleanly_and_rejects_symlinks_or_oversize() {
        let base = temp_base_dir();
        let rt = open_test_runtime(base.path(), 505);

        let first = br#"{"mode":"global","allow-lan":false,"tun":{"enable":false}}"#;
        let path = rt.write_config_atomic(first).expect("first atomic write");
        assert_eq!(path, rt.config_path());
        assert_eq!(fs::read(&path).unwrap(), first);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o440
        );

        // Replacing an existing 0440 read-only file succeeds atomically via temp + renameat.
        let second = br#"{"mode":"global","allow-lan":false,"tun":{"enable":false},"rules":[]}"#;
        rt.write_config_atomic(second)
            .expect("atomic overwrite over 0440 file");
        assert_eq!(fs::read(&path).unwrap(), second);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o440
        );

        // No leftover temp files in cfg/.
        let entries: Vec<_> = fs::read_dir(rt.cfg_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![OsString::from("config.json")]);

        // Reject invalid JSON (e.g. YAML) and oversized (> 512 KiB) payloads.
        assert!(matches!(
            rt.write_config_atomic(b"mode: global\n"),
            Err(RunnerError::InvalidArgument(_))
        ));
        let oversized = format!(
            "{{\"pad\":\"{}\"}}",
            "x".repeat(MAX_CONFIG_JSON_BYTES + 16)
        );
        assert!(matches!(
            rt.write_config_atomic(oversized.as_bytes()),
            Err(RunnerError::InvalidArgument(_))
        ));
        // Existing config remains untouched after rejected writes.
        assert_eq!(fs::read(&path).unwrap(), second);

        // Remove config and plant a symlink at cfg/config.json -> must refuse to overwrite.
        assert!(rt.remove_config().unwrap());
        let decoy = base.path().join("decoy.json");
        fs::write(&decoy, b"{}").unwrap();
        symlink(&decoy, rt.config_path()).unwrap();
        assert!(matches!(
            rt.write_config_atomic(first),
            Err(RunnerError::RuntimeDirViolation(_))
        ));
        assert_eq!(fs::read(&decoy).unwrap(), b"{}");

        // Clean up symlink before rt.cleanup().
        fs::remove_file(rt.config_path()).unwrap();
        rt.cleanup().unwrap();
    }

    // -----------------------------------------------------------------------
    // 3. Binary supply-chain verifier tests
    // -----------------------------------------------------------------------

    #[test]
    fn binary_verifier_requires_exact_sha256_rejects_symlinks_and_installs_0550() {
        let base = temp_base_dir();
        let rt = open_test_runtime(base.path(), 506);

        let bundle_helpers = base.path().join("App.app/Contents/Helpers");
        let bundle_macos = base.path().join("App.app/Contents/MacOS");
        fs::create_dir_all(&bundle_helpers).unwrap();
        fs::create_dir_all(&bundle_macos).unwrap();
        let fake_helper = bundle_macos.join("cm-helper");
        fs::write(&fake_helper, b"helper").unwrap();

        let candidate = bundle_helpers.join("mihomo");
        let payload = b"#!/bin/sh\necho ok\n";
        fs::write(&candidate, payload).unwrap();
        let expected_sha = sha256_hex(payload);

        // locate_bundle_mihomo resolves Contents/Helpers/mihomo cleanly.
        assert_eq!(locate_bundle_mihomo(&fake_helper).unwrap(), candidate);

        // 1. Mismatched SHA-256 MUST fail closed and NOT create bin/mihomo.
        let wrong_sha = "0".repeat(64);
        let err = rt
            .install_verified_binary(&candidate, &wrong_sha)
            .expect_err("wrong digest must be rejected");
        assert!(matches!(
            err,
            RunnerError::BinaryUntrusted { ref expected, ref actual }
                if expected == &wrong_sha && actual == &expected_sha
        ));
        assert!(!rt.mihomo_bin_path().exists());

        // 2. Non-hex / malformed digest fails closed.
        assert!(matches!(
            rt.install_verified_binary(&candidate, "not-a-sha256"),
            Err(RunnerError::InvalidArgument(_))
        ));

        // 3. Symlink candidate MUST fail closed via O_NOFOLLOW.
        let sym_candidate = base.path().join("mihomo-symlink");
        symlink(&candidate, &sym_candidate).unwrap();
        assert!(matches!(
            rt.install_verified_binary(&sym_candidate, &expected_sha),
            Err(RunnerError::BinaryVerificationFailed(_))
        ));
        assert!(!rt.mihomo_bin_path().exists());

        // 4. Empty candidate fails closed.
        let empty_candidate = base.path().join("mihomo-empty");
        fs::write(&empty_candidate, b"").unwrap();
        assert!(matches!(
            rt.install_verified_binary(&empty_candidate, &sha256_hex(b"")),
            Err(RunnerError::BinaryVerificationFailed(_))
        ));

        // 5. Exact pinned digest installs bin/mihomo atomically with mode 0550.
        let verified = rt
            .install_verified_binary(&candidate, &expected_sha)
            .expect("exact digest must install");
        assert_eq!(verified.path, rt.mihomo_bin_path());
        assert_eq!(verified.sha256, expected_sha);
        assert_eq!(verified.size_bytes, payload.len());
        assert_eq!(fs::read(&verified.path).unwrap(), payload);
        assert_eq!(
            fs::metadata(&verified.path).unwrap().permissions().mode() & 0o7777,
            0o550
        );

        rt.cleanup().unwrap();
    }

    // -----------------------------------------------------------------------
    // 4. Bounded redacted stderr ring buffer & real process lifecycle (`setsid` + `RLIMIT_CORE=0` + `killpg`)
    // -----------------------------------------------------------------------

    #[test]
    fn stderr_ring_buffer_redacts_secrets_and_enforces_bounds() {
        let ring = RedactedStderrBuffer::new(5, 512, 128);
        ring.register_secrets(&[
            "my-256bit-session-secret-token-abcdef0123456789",
            "trojan-pass-super-secret",
        ]);

        ring.push_line("auth=my-256bit-session-secret-token-abcdef0123456789 failed");
        ring.push_line("Proxy-Authorization: Basic dXNlcjpwYXNz, uuid=550e8400-e29b-41d4-a716-446655440000");
        ring.push_line("dialing https://alice:secretpw@proxy.example:443 with \"public-key\":\"ABC123SECRET\"");
        ring.push_line("password=\"trojan-pass-super-secret\" short-id=deadbeef1234");
        ring.push_line("bare session id 660e8400-e29b-41d4-a716-446655441111 disconnected");

        let joined = ring.text();
        for forbidden in [
            "my-256bit-session-secret-token-abcdef0123456789",
            "dXNlcjpwYXNz",
            "550e8400-e29b-41d4-a716-446655440000",
            "660e8400-e29b-41d4-a716-446655441111",
            "alice:secretpw",
            "ABC123SECRET",
            "trojan-pass-super-secret",
            "deadbeef1234",
        ] {
            assert!(
                !joined.contains(forbidden),
                "stderr ring buffer leaked secret {forbidden:?}: {joined}"
            );
        }
        assert!(joined.contains("[REDACTED]"));
        assert!(joined.contains("[REDACTED-UUID]"));

        // Push 10 more lines -> strictly capped at max_lines (5) and max_bytes (512).
        for i in 0..10 {
            ring.push_line(&format!("line-{i}: {}", "a".repeat(200)));
        }
        assert!(ring.lines().len() <= 5);
        assert!(ring.total_bytes() <= 512);
        assert!(ring.dropped_lines() >= 10);
        for line in ring.lines() {
            assert!(line.len() <= 128);
        }
    }

    #[tokio::test]
    async fn process_supervisor_enforces_setsid_rlimit_core_redacts_stderr_and_killpg_cleans_tree() {
        let base = temp_base_dir();
        let rt = open_test_runtime(base.path(), 507);

        // Mock executable script that verifies RLIMIT_CORE=0 & DYLD stripping, spawns a
        // grandchild sleep process, writes a secret to stderr, and traps/sleeps.
        let pid_file = rt.work_dir().join("grandchild.pid");
        let script = format!(
            "#!/bin/sh\n\
             echo \"core=$(ulimit -c) dyld=$DYLD_INSERT_LIBRARIES\" >&2\n\
             echo \"leaked_uuid=550e8400-e29b-41d4-a716-446655440000 pw=super-secret-trojan-password-xyz\" >&2\n\
             /bin/sleep 60 &\n\
             echo $! > \"{}\"\n\
             wait\n",
            pid_file.display()
        );
        let candidate = base.path().join("mock-mihomo.sh");
        fs::write(&candidate, script.as_bytes()).unwrap();
        let sha = sha256_hex(script.as_bytes());

        let mut runner = MihomoRunner::new(rt);
        runner
            .install_verified_binary(&candidate, &sha)
            .expect("install verified mock script");
        let cfg_val = sample_stage2_config(&runner.runtime_dir().core_sock_path());
        let cfg_bytes = serde_json::to_vec(&cfg_val).unwrap();
        runner
            .apply_config(&cfg_bytes, &["extra-runtime-secret-9999".to_owned()])
            .expect("apply config");

        let info = runner
            .start(SpawnOptions {
                drop_to_nobody: false,
                custom_args: Some(vec![]),
                stop_grace_timeout: Duration::from_secs(2),
            })
            .await
            .expect("spawn mock process");
        assert!(info.pid > 1);

        // Wait until grandchild PID file is written and stderr lines arrive.
        let mut grandchild_pid: Option<i32> = None;
        for _ in 0..120 {
            if let Ok(content) = fs::read_to_string(&pid_file) {
                if let Ok(p) = content.trim().parse::<i32>() {
                    if p > 1 && !runner.stderr_buffer().lines().is_empty() {
                        grandchild_pid = Some(p);
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let gc_pid = grandchild_pid.expect("mock child should record grandchild pid");

        // Verify setsid placed child in its own process group (`getpgid(pid) == pid`).
        let pgid = unsafe { libc::getpgid(info.pid as libc::pid_t) };
        assert_eq!(pgid, info.pid as libc::pid_t);

        // Verify RLIMIT_CORE=0, DYLD stripped, and secrets redacted in stderr ring buffer.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let stderr_text = runner.stderr_buffer().text();
        assert!(
            stderr_text.contains("core=0"),
            "expected RLIMIT_CORE=0 in child, stderr was: {stderr_text:?}"
        );
        assert!(
            stderr_text.contains("dyld="),
            "expected stripped DYLD env, stderr was: {stderr_text:?}"
        );
        assert!(!stderr_text.contains("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!stderr_text.contains("super-secret-trojan-password-xyz"));

        // Stop must kill BOTH child AND grandchild via killpg and delete cfg/config.json.
        runner.stop(true).await.expect("stop runner");
        assert!(!runner.runtime_dir().config_path().exists());

        // Confirm grandchild is gone (`kill(gc_pid, 0)` returns ESRCH).
        let mut gc_dead = false;
        for _ in 0..20 {
            let rc = unsafe { libc::kill(gc_pid, 0) };
            if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                gc_dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(gc_dead, "killpg must terminate grandchild pid {gc_pid}");

        runner
            .shutdown_and_cleanup()
            .await
            .expect("shutdown_and_cleanup");
    }

    #[tokio::test]
    async fn dropping_runner_terminates_sigterm_ignoring_child_via_killpg() {
        let base = temp_base_dir();
        let rt = open_test_runtime(base.path(), 508);

        let script = "#!/bin/sh\ntrap '' TERM\n/bin/sleep 60\n";
        let candidate = base.path().join("stubborn-mihomo.sh");
        fs::write(&candidate, script.as_bytes()).unwrap();
        let sha = sha256_hex(script.as_bytes());

        let mut runner = MihomoRunner::new(rt);
        runner.install_verified_binary(&candidate, &sha).unwrap();
        let cfg_bytes = serde_json::to_vec(&sample_stage2_config(
            &runner.runtime_dir().core_sock_path(),
        ))
        .unwrap();
        runner.apply_config(&cfg_bytes, &[]).unwrap();

        let info = runner
            .start(SpawnOptions {
                drop_to_nobody: false,
                custom_args: Some(vec![]),
                stop_grace_timeout: Duration::from_millis(100),
            })
            .await
            .unwrap();
        let child_pid = info.pid as libc::pid_t;
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Dropping runner without calling stop() MUST escalate SIGTERM -> SIGKILL via killpg.
        drop(runner);

        let mut dead = false;
        for _ in 0..20 {
            let rc = unsafe { libc::kill(child_pid, 0) };
            if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(dead, "Drop must killpg stubborn child {child_pid}");
    }

    // -----------------------------------------------------------------------
    // 5. Mock `work/core.sock` Unix HTTP/1.1 Server & 4 Safe Broker Operations
    // -----------------------------------------------------------------------

    #[derive(Clone)]
    struct MockCoreState {
        configs_json: Value,
        proxies_json: Value,
        delay_ms: u64,
        delay_sleep: Duration,
        delay_status: u16,
        use_chunked_proxies: bool,
        inject_smuggling_headers: bool,
        recorded_requests: Vec<(String, String, Vec<u8>)>,
    }

    impl MockCoreState {
        fn healthy_default() -> Self {
            Self {
                configs_json: json!({
                    "mode": "Global",
                    "allow-lan": false,
                    "tun": { "enable": false, "auto-route": false, "device": "utun9" },
                    "secret": "TOP_SECRET_CONTROLLER_TOKEN",
                    "authentication": ["user1234:pass5678"],
                    "external-controller": "127.0.0.1:9090",
                    "dns": { "enable": true }
                }),
                proxies_json: json!({
                    "proxies": {
                        "GLOBAL": {
                            "name": "GLOBAL",
                            "type": "Selector",
                            "now": "Protected Entry",
                            "all": ["Protected Entry"]
                        },
                        "Protected Entry": {
                            "name": "Protected Entry",
                            "type": "Selector",
                            "now": "AutoFallback",
                            "all": ["AutoFallback", "node-a", "node-b"],
                            "alive": true,
                            "history": [{ "time": "2026-12-28T00:00:00Z", "delay": 42, "extraSecret": "DROP_ME" }]
                        },
                        "AutoFallback": {
                            "name": "AutoFallback",
                            "type": "Fallback",
                            "now": "node-a",
                            "all": ["node-a", "node-b"],
                            "alive": true
                        },
                        "node-a": {
                            "name": "node-a",
                            "type": "Vless",
                            "alive": true,
                            "server": "198.51.100.10",
                            "port": 443,
                            "uuid": "550e8400-e29b-41d4-a716-446655440000",
                            "reality-opts": { "public-key": "SECRET_REALITY_KEY", "short-id": "cafebabe" },
                            "history": [{ "time": "2026-12-28T00:00:01Z", "delay": 88 }]
                        },
                        "node-b": {
                            "name": "node-b",
                            "type": "Trojan",
                            "alive": true,
                            "server": "198.51.100.20",
                            "port": 443,
                            "password": "SECRET_TROJAN_PASSWORD",
                            "history": []
                        }
                    }
                }),
                delay_ms: 137,
                delay_sleep: Duration::ZERO,
                delay_status: 200,
                use_chunked_proxies: false,
                inject_smuggling_headers: false,
                recorded_requests: Vec::new(),
            }
        }
    }

    fn spawn_mock_core_server(
        sock_path: PathBuf,
        state: Arc<Mutex<MockCoreState>>,
    ) -> JoinHandle<()> {
        let listener = UnixListener::bind(&sock_path).expect("bind mock core.sock");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let sep = loop {
                        if let Some(pos) = find_header_end(&buf) {
                            break pos;
                        }
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..sep]).into_owned();
                    let mut lines = head.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split(' ');
                    let method = parts.next().unwrap_or("").to_owned();
                    let target = parts.next().unwrap_or("").to_owned();
                    let mut cl = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                cl = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = buf.split_off(sep + 4);
                    while body.len() < cl {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => body.extend_from_slice(&tmp[..n]),
                        }
                    }
                    body.truncate(cl);

                    let delay_sleep = {
                        let mut guard = st.lock().unwrap();
                        guard
                            .recorded_requests
                            .push((method.clone(), target.clone(), body.clone()));
                        if method == "GET" && target.contains("/delay?") {
                            guard.delay_sleep
                        } else {
                            Duration::ZERO
                        }
                    };
                    if !delay_sleep.is_zero() {
                        tokio::time::sleep(delay_sleep).await;
                    }

                    let response_bytes = {
                        let mut guard = st.lock().unwrap();
                        if guard.inject_smuggling_headers {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec()
                        } else if method == "GET" && target == "/configs" {
                            let body = serde_json::to_vec(&guard.configs_json).unwrap();
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                                body.len()
                            )
                            .into_bytes()
                            .into_iter()
                            .chain(body)
                            .collect()
                        } else if method == "GET" && target == "/proxies" {
                            let body = serde_json::to_vec(&guard.proxies_json).unwrap();
                            if guard.use_chunked_proxies {
                                let mid = body.len() / 2;
                                let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
                                out.extend_from_slice(format!("{:x}\r\n", mid).as_bytes());
                                out.extend_from_slice(&body[..mid]);
                                out.extend_from_slice(b"\r\n");
                                out.extend_from_slice(format!("{:x}\r\n", body.len() - mid).as_bytes());
                                out.extend_from_slice(&body[mid..]);
                                out.extend_from_slice(b"\r\n0\r\n\r\n");
                                out
                            } else {
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                                    body.len()
                                )
                                .into_bytes()
                                .into_iter()
                                .chain(body)
                                .collect()
                            }
                        } else if method == "PUT" && target.starts_with("/proxies/") {
                            let raw_group = &target["/proxies/".len()..];
                            let group = percent_decode_test(raw_group);
                            let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                            if let Some(member) = parsed.get("name").and_then(Value::as_str) {
                                if let Some(entry) = guard
                                    .proxies_json
                                    .get_mut("proxies")
                                    .and_then(|p| p.get_mut(&group))
                                    .and_then(Value::as_object_mut)
                                {
                                    entry.insert("now".into(), Value::String(member.to_owned()));
                                }
                            }
                            b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()
                        } else if method == "GET" && target.contains("/delay?") {
                            let status = guard.delay_status;
                            let delay = guard.delay_ms;
                            let body = if status == 200 {
                                serde_json::to_vec(&json!({ "delay": delay })).unwrap()
                            } else {
                                b"{\"message\":\"timeout\"}".to_vec()
                            };
                            format!(
                                "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                                body.len()
                            )
                            .into_bytes()
                            .into_iter()
                            .chain(body)
                            .collect()
                        } else {
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
                        }
                    };

                    let _ = stream.write_all(&response_bytes).await;
                });
            }
        })
    }

    fn percent_decode_test(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let Ok(s) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(v) = u8::from_str_radix(s, 16) {
                        out.push(v);
                        i += 3;
                        continue;
                    }
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn core_broker_get_configs_and_get_proxies_redact_all_secrets() {
        let base = temp_base_dir();
        let rt = open_test_runtime(base.path(), 509);
        let sock = rt.core_sock_path();
        let state = Arc::new(Mutex::new(MockCoreState::healthy_default()));
        let server = spawn_mock_core_server(sock.clone(), Arc::clone(&state));

        let client = CoreBrokerClient::new(&sock);

        // 1. get_configs returns strictly `{mode, tun: {enable, auto-route}, allow-lan}`.
        let cfg = client.get_configs().await.expect("get_configs");
        assert_eq!(cfg.mode, "global");
        assert!(!cfg.allow_lan);
        assert!(!cfg.tun.enable);
        assert!(!cfg.tun.auto_route);
        let cfg_serialized = serde_json::to_string(&cfg).unwrap();
        assert!(!cfg_serialized.contains("TOP_SECRET_CONTROLLER_TOKEN"));
        assert!(!cfg_serialized.contains("pass5678"));
        assert!(!cfg_serialized.contains("utun9"));
        assert!(!cfg_serialized.contains("9090"));

        // 2. get_proxies (also test chunked transfer encoding!) returns ZERO secrets.
        state.lock().unwrap().use_chunked_proxies = true;
        let graph = client.get_proxies().await.expect("get_proxies chunked");
        let serialized = serde_json::to_string(&graph).unwrap();
        for secret in [
            "550e8400-e29b-41d4-a716-446655440000",
            "SECRET_REALITY_KEY",
            "cafebabe",
            "SECRET_TROJAN_PASSWORD",
            "198.51.100.10",
            "198.51.100.20",
            "DROP_ME",
        ] {
            assert!(
                !serialized.contains(secret),
                "get_proxies leaked secret {secret:?}: {serialized}"
            );
        }
        assert_eq!(graph.proxies["node-a"].proxy_type, "Vless");
        assert!(graph.proxies["node-a"].is_allowed_leaf());
        assert_eq!(graph.proxies["node-a"].history.len(), 1);
        assert_eq!(graph.proxies["node-a"].history[0].delay, 88);
        assert!(!graph.proxies["Protected Entry"].is_allowed_leaf());

        // 3. RFC 9112 smuggling defense: simultaneous Content-Length + Transfer-Encoding rejected.
        state.lock().unwrap().inject_smuggling_headers = true;
        assert!(matches!(
            client.get_configs().await,
            Err(RunnerError::HttpProtocol(_))
        ));

        server.abort();
        rt.cleanup().unwrap();
    }

    #[tokio::test]
    async fn core_broker_select_proxy_enforces_whitelist_and_post_select_dag() {
        let base = temp_base_dir();
        let rt = open_test_runtime(base.path(), 510);
        let sock = rt.core_sock_path();
        let state = Arc::new(Mutex::new(MockCoreState::healthy_default()));
        let server = spawn_mock_core_server(sock.clone(), Arc::clone(&state));

        let client = CoreBrokerClient::new(&sock);
        let wl = SelectWhitelist::from_config_json(&sample_stage2_config(&sock)).unwrap();
        client.set_whitelist(wl);

        // 1. Valid selection on whitelisted select group succeeds and computes route_epoch.
        let res = client
            .select_proxy("Protected Entry", "node-b")
            .await
            .expect("valid select_proxy");
        assert_eq!(res.group, "Protected Entry");
        assert_eq!(res.member, "node-b");
        assert_eq!(res.active_chain, vec!["Protected Entry", "node-b"]);
        assert!(is_valid_sha256_hex(&res.route_epoch));
        assert_eq!(client.current_route_epoch().as_deref(), Some(res.route_epoch.as_str()));

        // Verify URL encoding of space in group name (`Protected%20Entry`).
        {
            let guard = state.lock().unwrap();
            assert!(guard
                .recorded_requests
                .iter()
                .any(|(m, t, _)| m == "PUT" && t == "/proxies/Protected%20Entry"));
        }

        // 2. Selecting back to AutoFallback traverses 2-hop DAG `Protected Entry -> AutoFallback -> node-a`.
        let res2 = client
            .select_proxy("Protected Entry", "AutoFallback")
            .await
            .expect("select fallback group");
        assert_eq!(
            res2.active_chain,
            vec!["Protected Entry", "AutoFallback", "node-a"]
        );
        assert_ne!(res2.route_epoch, res.route_epoch);

        // 3. Forbidden selections are rejected BEFORE touching core.sock.
        let req_count_before = state.lock().unwrap().recorded_requests.len();
        assert!(matches!(
            client.select_proxy("GLOBAL", "Protected Entry").await,
            Err(RunnerError::SelectForbidden(_))
        ));
        assert!(matches!(
            client.select_proxy("global", "Protected Entry").await,
            Err(RunnerError::SelectForbidden(_))
        ));
        assert!(matches!(
            client.select_proxy("AutoFallback", "node-b").await,
            Err(RunnerError::SelectForbidden(_))
        ));
        assert!(matches!(
            client.select_proxy("Protected Entry", "DIRECT").await,
            Err(RunnerError::SelectForbidden(_))
        ));
        assert!(matches!(
            client.select_proxy("Protected Entry", "unknown-node").await,
            Err(RunnerError::SelectForbidden(_))
        ));
        assert!(matches!(
            client.select_proxy("../GLOBAL", "node-a").await,
            Err(RunnerError::InvalidArgument(_))
        ));
        assert_eq!(
            state.lock().unwrap().recorded_requests.len(),
            req_count_before,
            "forbidden selections must never issue HTTP requests to core.sock"
        );

        // 4. Post-select DAG cycle detection MUST fail closed and keep route_epoch invalidated!
        {
            let mut guard = state.lock().unwrap();
            guard.proxies_json["proxies"]["AutoFallback"]["all"] =
                json!(["Protected Entry", "node-a"]);
        }
        let err = client
            .select_proxy("Protected Entry", "node-a")
            .await
            .expect_err("post-select DAG cycle must fail closed");
        assert!(
            matches!(err, RunnerError::DagVerificationFailed(_)),
            "got {err:?}"
        );
        assert!(
            client.current_route_epoch().is_none(),
            "failed post-select DAG verification must leave route_epoch invalidated"
        );

        // 5. Post-select GLOBAL drift MUST fail closed.
        {
            let mut guard = state.lock().unwrap();
            guard.proxies_json["proxies"]["AutoFallback"]["all"] = json!(["node-a", "node-b"]);
            guard.proxies_json["proxies"]["GLOBAL"]["now"] = json!("DIRECT");
        }
        assert!(matches!(
            client.select_proxy("Protected Entry", "node-a").await,
            Err(RunnerError::DagVerificationFailed(_))
        ));
        assert!(client.current_route_epoch().is_none());

        server.abort();
        rt.cleanup().unwrap();
    }

    #[tokio::test]
    async fn core_broker_probe_leaf_delay_validates_inputs_concurrency_and_3s_cooldown() {
        let base = temp_base_dir();
        let rt = open_test_runtime(base.path(), 511);
        let sock = rt.core_sock_path();
        let state = Arc::new(Mutex::new(MockCoreState::healthy_default()));
        let server = spawn_mock_core_server(sock.clone(), Arc::clone(&state));

        let clock = Arc::new(VirtualClock::new(100 * NS_PER_SEC));
        let client = CoreBrokerClient::with_clock(&sock, clock.clone());
        client.set_whitelist(SelectWhitelist::from_config_json(&sample_stage2_config(&sock)).unwrap());

        // 1. Reject disallowed URL, bad timeout_ms, and non-leaf targets.
        assert!(matches!(
            client
                .probe_leaf_delay("node-a", "https://evil.example/generate_204", 3500)
                .await,
            Err(RunnerError::DisallowedTestUrl(_))
        ));
        assert!(matches!(
            client.probe_leaf_delay("node-a", TEST_URLS[0], 499).await,
            Err(RunnerError::InvalidTimeoutMs(499))
        ));
        assert!(matches!(
            client.probe_leaf_delay("node-a", TEST_URLS[0], 5001).await,
            Err(RunnerError::InvalidTimeoutMs(5001))
        ));
        assert!(matches!(
            client
                .probe_leaf_delay("Protected Entry", TEST_URLS[1], 3500)
                .await,
            Err(RunnerError::NotALeaf(_))
        ));
        assert!(matches!(
            client
                .probe_leaf_delay("AutoFallback", TEST_URLS[1], 3500)
                .await,
            Err(RunnerError::NotALeaf(_))
        ));
        assert!(matches!(
            client.probe_leaf_delay("GLOBAL", TEST_URLS[1], 3500).await,
            Err(RunnerError::NotALeaf(_))
        ));
        assert!(matches!(
            client.probe_leaf_delay("DIRECT", TEST_URLS[1], 3500).await,
            Err(RunnerError::NotALeaf(_))
        ));

        // 2. Valid leaf probe succeeds and sends exact expected=204 query string.
        let outcome = client
            .probe_leaf_delay("node-a", TEST_URLS[1], 3500)
            .await
            .expect("valid leaf delay probe");
        assert_eq!(outcome.leaf, "node-a");
        assert_eq!(outcome.url, TEST_URLS[1]);
        assert_eq!(outcome.delay_ms, 137);
        assert_eq!(outcome.probed_at_ns, 100 * NS_PER_SEC);
        {
            let guard = state.lock().unwrap();
            let expected_target = format!(
                "/proxies/node-a/delay?url={}&timeout=3500&expected=204",
                percent_encode_component(TEST_URLS[1])
            );
            assert!(guard
                .recorded_requests
                .iter()
                .any(|(m, t, _)| m == "GET" && t == &expected_target));
        }

        // 3. Per-node 3s cooldown on CLOCK_MONOTONIC:
        //    - At +2.999s -> ProbeRateLimited
        //    - Different leaf ("node-b") succeeds immediately!
        //    - At +3.000s -> "node-a" succeeds again!
        clock.advance_ns(2 * NS_PER_SEC + 999 * NS_PER_MS);
        let limited = client
            .probe_leaf_delay("node-a", TEST_URLS[2], 500)
            .await
            .expect_err("node-a must still be cooling down at 2.999s");
        assert!(matches!(
            limited,
            RunnerError::ProbeRateLimited { retry_after_ms: 1 }
        ));

        let other = client
            .probe_leaf_delay("node-b", TEST_URLS[2], 5000)
            .await
            .expect("independent node-b must not be blocked by node-a cooldown");
        assert_eq!(other.leaf, "node-b");

        clock.advance_ns(NS_PER_MS); // Now exactly +3.000s since node-a probe.
        let retry_ok = client
            .probe_leaf_delay("node-a", TEST_URLS[0], 1000)
            .await
            .expect("node-a must succeed at exact 3.000s boundary");
        assert_eq!(retry_ok.delay_ms, 137);

        // 4. Global concurrency = 1: slow in-flight probe rejects concurrent probe with ProbeBusy,
        //    and cancelling the in-flight probe cleanly releases the slot via RAII Drop.
        clock.advance_ns(5 * NS_PER_SEC);
        state.lock().unwrap().delay_sleep = Duration::from_millis(250);

        let c1 = client.clone();
        let handle = tokio::spawn(async move { c1.probe_leaf_delay("node-a", TEST_URLS[1], 1000).await });
        tokio::time::sleep(Duration::from_millis(40)).await;

        let busy = client
            .probe_leaf_delay("node-b", TEST_URLS[1], 1000)
            .await
            .expect_err("second concurrent probe must fail immediately with ProbeBusy");
        assert_eq!(busy, RunnerError::ProbeBusy);

        // Cancel in-flight probe -> RAII DelaySlotGuard Drop releases concurrency slot!
        handle.abort();
        let _ = handle.await;

        state.lock().unwrap().delay_sleep = Duration::ZERO;
        let after_cancel = client
            .probe_leaf_delay("node-b", TEST_URLS[1], 1000)
            .await
            .expect("cancelling first probe must release concurrency slot");
        assert_eq!(after_cancel.leaf, "node-b");

        server.abort();
        rt.cleanup().unwrap();
    }

    #[tokio::test]
    async fn core_broker_rejects_symlink_socket_and_non_leaf_even_without_static_whitelist() {
        let base = temp_base_dir();
        let rt = open_test_runtime(base.path(), 512);
        let sock = rt.core_sock_path();
        let state = Arc::new(Mutex::new(MockCoreState::healthy_default()));
        let server = spawn_mock_core_server(sock.clone(), Arc::clone(&state));

        // Broker WITHOUT static whitelist still rejects non-leaf groups via live `/proxies`.
        let client = CoreBrokerClient::new(&sock);
        assert!(matches!(
            client
                .probe_leaf_delay("Protected Entry", TEST_URLS[0], 1500)
                .await,
            Err(RunnerError::NotALeaf(_))
        ));

        // Symlink socket path MUST be rejected before connect().
        let sym_sock = base.path().join("evil-core.sock");
        symlink(&sock, &sym_sock).unwrap();
        let sym_client = CoreBrokerClient::new(&sym_sock);
        assert!(matches!(
            sym_client.get_configs().await,
            Err(RunnerError::SocketInvalid(_))
        ));

        // Delay probe returning HTTP 504 or delay=0 fails closed with ProbeNoResponse.
        state.lock().unwrap().delay_status = 504;
        assert!(matches!(
            client.probe_leaf_delay("node-a", TEST_URLS[0], 1000).await,
            Err(RunnerError::ProbeNoResponse { status: 504, .. })
        ));
        state.lock().unwrap().delay_status = 200;
        state.lock().unwrap().delay_ms = 0;
        assert!(matches!(
            client.probe_leaf_delay("node-b", TEST_URLS[0], 1000).await,
            Err(RunnerError::ProbeNoResponse { status: 200, .. })
        ));

        server.abort();
        rt.cleanup().unwrap();
    }

    #[test]
    fn dag_verifier_rejects_excess_depth_dialer_provider_and_direct_escapes() {
        let base_leaf = |name: &str| RedactedProxyEntry {
            name: name.to_owned(),
            proxy_type: "Vless".to_owned(),
            now: None,
            all: vec![],
            alive: Some(true),
            history: vec![],
            dialer_proxy: None,
            provider_name: None,
        };
        let make_group = |name: &str, kind: &str, now: &str, all: Vec<&str>| RedactedProxyEntry {
            name: name.to_owned(),
            proxy_type: kind.to_owned(),
            now: Some(now.to_owned()),
            all: all.into_iter().map(ToOwned::to_owned).collect(),
            alive: Some(true),
            history: vec![],
            dialer_proxy: None,
            provider_name: None,
        };

        // 1. Depth > MAX_DAG_DEPTH (4): G0 -> G1 -> G2 -> G3 -> G4 -> leaf (depth 5).
        let mut deep = BTreeMap::new();
        deep.insert("GLOBAL".into(), make_group("GLOBAL", "Selector", "G0", vec!["G0"]));
        deep.insert("G0".into(), make_group("G0", "Selector", "G1", vec!["G1"]));
        deep.insert("G1".into(), make_group("G1", "Selector", "G2", vec!["G2"]));
        deep.insert("G2".into(), make_group("G2", "Selector", "G3", vec!["G3"]));
        deep.insert("G3".into(), make_group("G3", "Selector", "G4", vec!["G4"]));
        deep.insert("G4".into(), make_group("G4", "Fallback", "leaf", vec!["leaf"]));
        deep.insert("leaf".into(), base_leaf("leaf"));
        assert!(matches!(
            verify_proxy_dag(&RedactedProxyGraph { proxies: deep }, "G0", None),
            Err(RunnerError::DagVerificationFailed(_))
        ));

        // 2. dialer-proxy escape on a leaf.
        let mut with_dialer = BTreeMap::new();
        with_dialer.insert("GLOBAL".into(), make_group("GLOBAL", "Selector", "Entry", vec!["Entry"]));
        with_dialer.insert("Entry".into(), make_group("Entry", "Selector", "leaf", vec!["leaf"]));
        let mut bad_leaf = base_leaf("leaf");
        bad_leaf.dialer_proxy = Some("other".into());
        with_dialer.insert("leaf".into(), bad_leaf);
        assert!(matches!(
            verify_proxy_dag(&RedactedProxyGraph { proxies: with_dialer }, "Entry", None),
            Err(RunnerError::DagVerificationFailed(_))
        ));

        // 3. provider-name escape on a leaf.
        let mut with_provider = BTreeMap::new();
        with_provider.insert("GLOBAL".into(), make_group("GLOBAL", "Selector", "Entry", vec!["Entry"]));
        with_provider.insert("Entry".into(), make_group("Entry", "Selector", "leaf", vec!["leaf"]));
        let mut prov_leaf = base_leaf("leaf");
        prov_leaf.provider_name = Some("remote-sub".into());
        with_provider.insert("leaf".into(), prov_leaf);
        assert!(matches!(
            verify_proxy_dag(&RedactedProxyGraph { proxies: with_provider }, "Entry", None),
            Err(RunnerError::DagVerificationFailed(_))
        ));

        // 4. DIRECT member reachable from entry group.
        let mut with_direct = BTreeMap::new();
        with_direct.insert("GLOBAL".into(), make_group("GLOBAL", "Selector", "Entry", vec!["Entry"]));
        with_direct.insert(
            "Entry".into(),
            make_group("Entry", "Selector", "leaf", vec!["leaf", "DIRECT"]),
        );
        with_direct.insert("leaf".into(), base_leaf("leaf"));
        assert!(matches!(
            verify_proxy_dag(&RedactedProxyGraph { proxies: with_direct }, "Entry", None),
            Err(RunnerError::DagVerificationFailed(_))
        ));
    }

    #[test]
    fn production_config_and_bundle_locator_fail_closed_on_invalid_inputs() {
        assert!(matches!(
            RuntimeDirConfig::production(0),
            Err(RunnerError::InvalidArgument(_))
        ));
        assert!(matches!(
            RuntimeDirConfig::production(u32::MAX),
            Err(RunnerError::InvalidArgument(_))
        ));
        let prod = RuntimeDirConfig::production(501).expect("production config for uid 501");
        assert_eq!(
            prod.runtime_path(),
            PathBuf::from("/private/var/run/clash-monitor-501")
        );
        assert!(prod.reject_ancestor_symlinks);

        // locate_bundle_mihomo rejects relative paths, `..`, and symlinked Helpers dir.
        assert!(matches!(
            locate_bundle_mihomo(Path::new("Contents/MacOS/cm-helper")),
            Err(RunnerError::BinaryVerificationFailed(_))
        ));
        assert!(matches!(
            locate_bundle_mihomo(Path::new("/App.app/Contents/../Contents/MacOS/cm-helper")),
            Err(RunnerError::BinaryVerificationFailed(_))
        ));

        let base = temp_base_dir();
        let real_helpers = base.path().join("real-helpers");
        fs::create_dir_all(&real_helpers).unwrap();
        fs::write(real_helpers.join("mihomo"), b"bin").unwrap();
        let app_macos = base.path().join("App.app/Contents/MacOS");
        fs::create_dir_all(&app_macos).unwrap();
        let helper_path = app_macos.join("cm-helper");
        fs::write(&helper_path, b"helper").unwrap();
        symlink(&real_helpers, base.path().join("App.app/Contents/Helpers")).unwrap();
        assert!(matches!(
            locate_bundle_mihomo(&helper_path),
            Err(RunnerError::BinaryVerificationFailed(_))
        ));
    }

    #[tokio::test]
    async fn core_broker_peer_pin_fifo_work_cleanup_chunked_and_global_dag_hardening() {
        let base = temp_base_dir();
        let rt = open_test_runtime(base.path(), 515);

        // 1. FIFO planted as candidate binary fails immediately (O_NONBLOCK), never hangs.
        let fifo_path = base.path().join("evil-mihomo.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let t0 = ffi::monotonic_now_ns();
        let fifo_err = read_and_verify_binary_sha256(&fifo_path, &"a".repeat(64));
        assert!(matches!(fifo_err, Err(RunnerError::BinaryVerificationFailed(_))));
        assert!(
            ffi::monotonic_now_ns().saturating_sub(t0) < 500 * NS_PER_MS,
            "FIFO open must fail immediately without blocking"
        );

        // 2. Recursive work/ cleanup removes nested subdirs, symlinks, and directory-at-core.sock
        //    without wedging remove_core_socket() or cleanup().
        let nested = rt.work_dir().join("sub1/sub2");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("copied_cfg.json"), b"secret").unwrap();
        let outside_victim = base.path().join("outside-victim.txt");
        fs::write(&outside_victim, b"untouched").unwrap();
        symlink(&outside_victim, rt.work_dir().join("core.sock")).unwrap();
        assert_eq!(rt.remove_core_socket().unwrap(), true);
        assert!(outside_victim.exists(), "unlinkat must never follow symlink target");
        fs::create_dir(rt.work_dir().join("core.sock")).unwrap();
        fs::write(rt.work_dir().join("core.sock/nested"), b"x").unwrap();
        assert_eq!(rt.remove_core_socket().unwrap(), true);
        rt.clear_work_dir().unwrap();
        assert!(fs::read_dir(rt.work_dir()).unwrap().next().is_none());

        // 3. Peer-pin mismatch fails closed BEFORE writing a single request byte!
        let sock = rt.core_sock_path();
        let listener = UnixListener::bind(&sock).unwrap();
        let received_bytes = Arc::new(AtomicU64::new(0));
        let received_bytes_srv = Arc::clone(&received_bytes);
        let probe_srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(150), s.read(&mut buf)).await
                {
                    received_bytes_srv.fetch_add(n as u64, AtomicOrdering::SeqCst);
                }
            }
        });
        let client = CoreBrokerClient::new(&sock);
        client.set_peer_pin(Some(CorePeerPin {
            pid: 999_999, // intentionally wrong PID
            birth_us: 1,
            run_uid: 0,
            run_gid: 0,
            expected_path: Some(PathBuf::from("/nonexistent/mihomo")),
        }));
        assert!(matches!(
            client.get_configs().await,
            Err(RunnerError::SocketInvalid(_))
        ));
        let _ = probe_srv.await;
        assert_eq!(
            received_bytes.load(AtomicOrdering::SeqCst),
            0,
            "peer-pin mismatch must reject BEFORE writing any bytes to core.sock"
        );

        // 4. Chunked HTTP/1.1 rejects chunk extensions and truncated trailers (0\r\n + EOF).
        for bad_chunked in [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;ext=1\r\na\r\n0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n".as_slice(),
        ] {
            let _ = fs::remove_file(&sock);
            let l = UnixListener::bind(&sock).unwrap();
            let payload = bad_chunked.to_vec();
            let srv = tokio::spawn(async move {
                if let Ok((mut s, _)) = l.accept().await {
                    let mut req = [0u8; 512];
                    let _ = s.read(&mut req).await;
                    let _ = s.write_all(&payload).await;
                    let _ = s.shutdown().await;
                }
            });
            let c = CoreBrokerClient::new(&sock);
            assert!(
                matches!(c.get_configs().await, Err(RunnerError::HttpProtocol(_))),
                "malformed chunked response must be rejected"
            );
            let _ = srv.await;
        }

        // 5. Strict JSON rejects duplicate keys in /configs and GLOBAL.all extra members fail closed.
        let _ = fs::remove_file(&sock);
        let l = UnixListener::bind(&sock).unwrap();
        let dup_body = br#"{"mode":"global","mode":"rule","allow-lan":false,"tun":{"enable":false}}"#;
        let dup_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            dup_body.len(),
            std::str::from_utf8(dup_body).unwrap()
        );
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = l.accept().await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s.write_all(dup_resp.as_bytes()).await;
            }
        });
        let c = CoreBrokerClient::new(&sock);
        assert!(matches!(c.get_configs().await, Err(RunnerError::HttpProtocol(_))));
        let _ = srv.await;

        let mut bad_global = BTreeMap::new();
        bad_global.insert(
            "GLOBAL".into(),
            RedactedProxyEntry {
                name: "GLOBAL".into(),
                proxy_type: "Selector".into(),
                now: Some("Entry".into()),
                all: vec!["Entry".into(), "DIRECT".into()],
                alive: Some(true),
                history: Vec::new(),
                dialer_proxy: None,
                provider_name: None,
            },
        );
        bad_global.insert(
            "Entry".into(),
            RedactedProxyEntry {
                name: "Entry".into(),
                proxy_type: "Selector".into(),
                now: Some("leaf".into()),
                all: vec!["leaf".into()],
                alive: Some(true),
                history: Vec::new(),
                dialer_proxy: None,
                provider_name: None,
            },
        );
        bad_global.insert(
            "leaf".into(),
            RedactedProxyEntry {
                name: "leaf".into(),
                proxy_type: "Vless".into(),
                now: None,
                all: Vec::new(),
                alive: Some(true),
                history: Vec::new(),
                dialer_proxy: None,
                provider_name: None,
            },
        );
        assert!(matches!(
            verify_proxy_dag(&RedactedProxyGraph { proxies: bad_global }, "Entry", None),
            Err(RunnerError::DagVerificationFailed(_))
        ));

        rt.cleanup().unwrap();
    }
}

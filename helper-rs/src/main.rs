//! Unified Root Protection Helper (`cm-helper`) for Claude Monitor 0.7.0.
//!
//! Architectural contracts (`docs/M-1-ARCHITECTURE-DECISIONS.md` §3.1–§3.5):
//! - Statically links `Sources/status.c` (`libcmstatus.a`) via `cm_helper::ffi`
//!   and links ZERO YAML crates (Zero-YAML Root TCB).
//! - Clears all `DYLD_*` environment variables immediately on startup and
//!   verifies `euid == 0` cleanly for every privileged subcommand.
//! - Fixed CLI subcommand whitelist:
//!   `prepare`, `launch`, `selftest`, `verify`, `serve`,
//!   `_probe`, `_exec`, `_vpn`, `_code`, `_smoke`,
//!   plus non-root `--self-check-frames` for automated frame/rendezvous/RPC tests.
//! - One-shot rendezvous connect to `/private/tmp/clash-monitor-<32hex>/helper.sock`
//!   with pre-connect `PROC_PIDTBSDINFO` + `O_NOFOLLOW_ANY` `0700` dir verification
//!   and post-connect `cm_peer_audit_info` bidirectional auth (`LOCAL_PEERTOKEN`
//!   `pidversion` + `birth_us` + `proc_pidpath`).
//! - Multiplexed binary frame RPC loop (`0x01 Hello`, `0x02 HelloAck`,
//!   `0x03 Heartbeat`, `0x10 ApplyManagedConfigBytes`, `0x11 StopManagedCore`,
//!   `0x12 GetConfigs`, `0x13 GetProxies`, `0x14 ProxySelect`, `0x15 DelayProbe`,
//!   `0x16 Shutdown`, `0x17 QueryAuditSample`, `0x18 VerifyFirewallBaseline`,
//!   `0x20 Response`) with strict `Heartbeat` write priority from the decoupled
//!   `AuditActor` (`750ms` `CLOCK_MONOTONIC` loop) and `kqueue(EVFILT_PROC | NOTE_EXIT)`
//!   gateway lifecycle watching.

use cm_helper::audit::{
    self, AuditActor, AuditActorConfig, AuditClock, AuditError, AuditHeartbeat, AuditMode,
    BoxFuture, GatewayListenerChecker, KqueueExitWaiter, LiveFfiProcessSource, MihomoAuditor,
    MihomoHeartbeatStatus, MonotonicNs, OutboundItem, PfBaseline as AuditPfBaseline, PfChecker,
    PfctlVerifier, ProcExitWaiter, ProcessSnapshotSource, RpcOutboundSender, SystemMonotonicClock,
    DEFAULT_HEARTBEAT_QUEUE_CAPACITY, DEFAULT_RPC_QUEUE_CAPACITY, NS_PER_SEC,
};
use cm_helper::config::{
    self, ApplyManagedConfigMeta, DelayProbePayload, FrameKind, GetConfigsPayload,
    GetProxiesPayload, HeartbeatPayload, HelloAckPayload, HelloPayload, HelperMessage, HelperMode,
    MihomoHeartbeatState, ProxyCredentials, ProxySelectPayload, QueryAuditSamplePayload, RawFrame,
    RpcResponsePayload, ShutdownPayload, StopManagedCorePayload, ValidatedStage1Config,
    VerifyFirewallBaselinePayload, FRAME_READ_TIMEOUT, FRAME_WRITE_TIMEOUT, IPC_PROTOCOL_VERSION,
    MANAGED_UPSTREAM_PORT, MAX_CMD_FRAME,
};
use cm_helper::ffi::{self, ListenerResult, PeerAuditInfo};
use cm_helper::mihomo_runner::{
    self, CoreBrokerClient, CorePeerPin, MihomoRunner, RunnerError, RuntimeDir, RuntimeDirConfig,
    SelectWhitelist, SpawnOptions, PINNED_MIHOMO_SHA256,
};
use cm_helper::pf::{self, AppTarget, PfBaseline, PfPolicyMode};
use cm_helper::santa::{self, SantaAuditor};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::env;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener as TokioUnixListener, UnixStream as TokioUnixStream};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex};

// ===========================================================================
// Constants
// ===========================================================================

/// Darwin `O_NOFOLLOW_ANY` (`<sys/fcntl.h>`). Never combine with `O_NOFOLLOW`
/// because XNU rejects `O_NOFOLLOW | O_NOFOLLOW_ANY` with `EINVAL`.
const O_NOFOLLOW_ANY: libc::c_int = 0x2000_0000;

/// Canonical parent directory for one-shot rendezvous sockets (`§3.2`).
const RENDEZVOUS_BASE_DIR: &str = "/private/tmp";

/// Directory prefix for one-shot rendezvous directories (`clash-monitor-<32hex>`).
const RENDEZVOUS_DIR_PREFIX: &str = "clash-monitor-";

/// Socket filename inside the rendezvous directory.
const RENDEZVOUS_SOCK_NAME: &str = "helper.sock";

/// Exact required lowercase hexadecimal length of a rendezvous session token (`128` bits).
const SESSION_TOKEN_HEX_LEN: usize = 32;

/// Maximum Darwin `sockaddr_un.sun_path` payload length excluding trailing NUL.
const MAX_SUN_PATH_BYTES: usize = 103;

/// Maximum inbound JSON size for `_probe` stdin payload (`64 KiB`).
const MAX_PROBE_STDIN_BYTES: usize = 64 * 1024;

/// Maximum status message bytes read from `_exec` close-on-exec pipe.
const MAX_EXEC_STATUS_BYTES: usize = 1200;

/// Mihomo crash-restart backoff ladder (`[1s, 2s, 5s, 15s]`, `§3.4`).
const MIHOMO_RESTART_BACKOFF_NS: [u64; 4] = [
    1 * NS_PER_SEC,
    2 * NS_PER_SEC,
    5 * NS_PER_SEC,
    15 * NS_PER_SEC,
];

/// Rolling crash-restart window (`5` minutes on `CLOCK_MONOTONIC`, `§3.4`).
const MIHOMO_RESTART_WINDOW_NS: u64 = 300 * NS_PER_SEC;

/// Maximum Mihomo crash restarts permitted within [`MIHOMO_RESTART_WINDOW_NS`] (`§3.4`).
const MIHOMO_MAX_RESTARTS_PER_WINDOW: usize = 5;

/// Root-only sibling admin socket name inside `/private/var/run/clash-monitor-<uid>/`.
const ADMIN_SOCK_NAME: &str = "admin.sock";

/// Darwin `KAUTH_UID_NONE` / `KAUTH_GID_NONE` (`<sys/kauth.h>`): `~(uid_t)0 - 100`.
const KAUTH_UID_NONE: u32 = u32::MAX - 100;
const KAUTH_GID_NONE: u32 = u32::MAX - 100;

extern "C" {
    fn proc_pidpath(
        pid: libc::c_int,
        buffer: *mut libc::c_void,
        buffersize: u32,
    ) -> libc::c_int;
    fn pthread_setugid_np(uid: libc::uid_t, gid: libc::gid_t) -> libc::c_int;
}

/// Set `FD_CLOEXEC` on an open file descriptor immediately after creation.
fn set_fd_cloexec(fd: RawFd) -> Result<(), HelperCliError> {
    // SAFETY: `fd` is a valid open descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 {
            return Err(HelperCliError::new(
                "E_PIPE",
                format!("fcntl(F_GETFD) failed: {}", io::Error::last_os_error()),
            ));
        }
        if libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) != 0 {
            return Err(HelperCliError::new(
                "E_PIPE",
                format!("fcntl(F_SETFD, FD_CLOEXEC) failed: {}", io::Error::last_os_error()),
            ));
        }
    }
    Ok(())
}

/// Create a pair of pipe FDs with `FD_CLOEXEC` set immediately on BOTH ends.
fn create_cloexec_pipe() -> Result<(OwnedFd, OwnedFd), HelperCliError> {
    let mut fds = [-1i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(HelperCliError::new(
            "E_PIPE",
            format!("pipe() failed: {}", io::Error::last_os_error()),
        ));
    }
    // SAFETY: Newly allocated pipe descriptors.
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    set_fd_cloexec(read_fd.as_raw_fd())?;
    set_fd_cloexec(write_fd.as_raw_fd())?;
    Ok((read_fd, write_fd))
}

fn zeroize_secret_string(mut s: String) {
    // SAFETY: Overwriting backing UTF-8 bytes with zeroes immediately before drop.
    unsafe {
        let bytes = s.as_bytes_mut();
        for b in bytes.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(AtomicOrdering::SeqCst);
}

// ===========================================================================
// Startup Hardening & Low-Level Darwin Helpers
// ===========================================================================

/// Remove all `DYLD_*` environment variables (case-insensitive prefix match)
/// immediately on startup to prevent dynamic-linker injection across any
/// child process (`docs/M-1-ARCHITECTURE-DECISIONS.md` §3.1, §3.5).
fn clear_dyld_env() -> usize {
    let keys: Vec<OsString> = env::vars_os()
        .filter_map(|(k, _)| {
            if is_dyld_env_key(&k) {
                Some(k)
            } else {
                None
            }
        })
        .collect();
    let removed = keys.len();
    for key in keys {
        env::remove_var(&key);
    }
    removed
}

fn is_dyld_env_key(key: &OsStr) -> bool {
    let bytes = key.as_bytes();
    bytes.len() >= 5 && bytes[..5].eq_ignore_ascii_case(b"dyld_")
}

/// Structured CLI error printed cleanly as JSON on stdout and exited non-zero.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HelperCliError {
    code: &'static str,
    message: String,
    vpn: Option<Value>,
}

impl HelperCliError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            vpn: None,
        }
    }

    fn with_vpn(code: &'static str, message: impl Into<String>, vpn: Value) -> Self {
        Self {
            code,
            message: message.into(),
            vpn: Some(vpn),
        }
    }

    fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("ok".to_owned(), Value::Bool(false));
        obj.insert("code".to_owned(), Value::String(self.code.to_owned()));
        obj.insert("error".to_owned(), Value::String(self.message.clone()));
        if let Some(ref vpn) = self.vpn {
            obj.insert("vpn".to_owned(), vpn.clone());
        }
        Value::Object(obj)
    }
}

impl fmt::Display for HelperCliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

/// Verify effective UID is root (`euid == 0`) for privileged subcommands.
fn require_root_euid(action: &str) -> Result<(), HelperCliError> {
    // SAFETY: `libc::geteuid()` takes no pointers and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        return Err(HelperCliError::new(
            "E_NOT_ROOT",
            format!(
                "subcommand `{action}` requires macOS administrator privileges (euid=0, got euid={euid})"
            ),
        ));
    }
    Ok(())
}

/// Query our own canonical executable path from the Darwin kernel via
/// `proc_pidpath(getpid())`, avoiding untrusted `argv[0]`.
fn current_exe_pidpath() -> Result<PathBuf, HelperCliError> {
    let mut buf = vec![0u8; ffi::PROC_PIDPATHINFO_MAXSIZE];
    // SAFETY: `getpid()` is always safe and `buf` has length `PROC_PIDPATHINFO_MAXSIZE`.
    let len = unsafe {
        proc_pidpath(
            libc::getpid(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as u32,
        )
    };
    if len <= 0 || (len as usize) >= buf.len() {
        return Err(HelperCliError::new(
            "E_SELF_PATH",
            "failed to resolve cm-helper executable path via proc_pidpath",
        ));
    }
    let path_str = std::str::from_utf8(&buf[..len as usize]).map_err(|_| {
        HelperCliError::new("E_SELF_PATH", "proc_pidpath returned non-UTF-8 path")
    })?;
    let path = PathBuf::from(path_str);
    if !path.is_absolute() {
        return Err(HelperCliError::new(
            "E_SELF_PATH",
            "proc_pidpath returned non-absolute path",
        ));
    }
    Ok(path)
}

/// Resolve a sibling executable under `<bundle>/Contents/MacOS/<name>` relative
/// to `self_exe` without allowing `..` or symlink traversal.
fn sibling_macos_binary(self_exe: &Path, binary_name: &str) -> Result<PathBuf, HelperCliError> {
    if binary_name.is_empty()
        || binary_name.contains('/')
        || binary_name.contains('\\')
        || binary_name == "."
        || binary_name == ".."
    {
        return Err(HelperCliError::new(
            "E_INVALID_BINARY",
            "invalid sibling binary name",
        ));
    }
    let parent = self_exe.parent().ok_or_else(|| {
        HelperCliError::new("E_SELF_PATH", "self executable has no parent directory")
    })?;
    Ok(parent.join(binary_name))
}

/// Verified user account metadata resolved via thread-safe `getpwuid_r`.
#[derive(Debug, Clone)]
struct PasswdAccount {
    uid: u32,
    gid: u32,
    name: String,
    home: PathBuf,
}

fn lookup_passwd_uid(uid: u32) -> Result<PasswdAccount, HelperCliError> {
    pf::validate_uid(uid).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    // SAFETY: `sysconf(_SC_GETPW_R_SIZE_MAX)` is read-only.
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

        // SAFETY: Valid aligned stack outputs and writable buffer of length `buf_len`.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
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
        if rc != 0 || result.is_null() {
            return Err(HelperCliError::new(
                "E_INVALID_UID",
                format!("user account uid={uid} not found in passwd database"),
            ));
        }
        if pwd.pw_name.is_null() || pwd.pw_dir.is_null() {
            return Err(HelperCliError::new(
                "E_INVALID_UID",
                format!("incomplete passwd record for uid={uid}"),
            ));
        }
        // SAFETY: Non-null NUL-terminated strings stored in `buf`.
        let name = unsafe { CStr::from_ptr(pwd.pw_name) }
            .to_str()
            .map_err(|_| HelperCliError::new("E_INVALID_UID", "non-UTF-8 username"))?
            .to_owned();
        let home_str = unsafe { CStr::from_ptr(pwd.pw_dir) }
            .to_str()
            .map_err(|_| HelperCliError::new("E_INVALID_UID", "non-UTF-8 home directory"))?;
        let home = PathBuf::from(home_str);
        if !home.is_absolute() {
            return Err(HelperCliError::new(
                "E_INVALID_UID",
                "user home directory is not absolute",
            ));
        }
        return Ok(PasswdAccount {
            uid: pwd.pw_uid,
            gid: pwd.pw_gid,
            name,
            home,
        });
    }
}

/// Confirm `gid` does not collide with any existing system group in `/etc/group`.
fn ensure_gid_not_in_group_db(gid: u32) -> Result<(), HelperCliError> {
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::group = std::ptr::null_mut();
    let mut buf = vec![0u8; 4096];
    // SAFETY: Valid aligned `group` output and writable buffer.
    let rc = unsafe {
        libc::getgrgid_r(
            gid,
            &mut grp,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() {
        return Err(HelperCliError::new(
            "E_GID_CONFLICT",
            format!("protected gid {gid} is already assigned in group database"),
        ));
    }
    if rc == libc::ERANGE {
        return Err(HelperCliError::new(
            "E_GID_CONFLICT",
            format!("protected gid {gid} matched an oversized group database entry"),
        ));
    }
    Ok(())
}

/// Confirm no live process currently runs under `gid` (for isolated selftest GIDs).
fn ensure_gid_not_in_processes(gid: u32) -> Result<(), HelperCliError> {
    let rows = ffi::processes()
        .map_err(|e| HelperCliError::new("E_PROC_SNAPSHOT", e.to_string()))?;
    if rows.iter().any(|r| r.gid == gid || r.rgid == gid) {
        return Err(HelperCliError::new(
            "E_GID_IN_USE",
            format!("isolated test gid {gid} is currently in use by a live process"),
        ));
    }
    Ok(())
}

/// Return `true` iff `token` is an exact 32-character lowercase hexadecimal string.
fn is_valid_session_token(token: &str) -> bool {
    token.len() == SESSION_TOKEN_HEX_LEN
        && token
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn cstring_from_path(path: &Path) -> Result<CString, HelperCliError> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(HelperCliError::new("E_INVALID_PATH", "path must not be empty"));
    }
    CString::new(bytes)
        .map_err(|_| HelperCliError::new("E_INVALID_PATH", "path contains interior NUL"))
}

// ===========================================================================
// One-Shot Rendezvous Connect & Bidirectional Auth (§3.2)
// ===========================================================================

/// Strict authentication policy for the one-shot gateway rendezvous channel
/// (`/private/tmp/clash-monitor-<32hex>/helper.sock`).
#[derive(Clone)]
struct RendezvousPolicy {
    /// Base directory (`/private/tmp` in production; canonical temp dir in tests).
    base_dir: PathBuf,
    /// 32-char lowercase hex CSPRNG session token (redacted in `Debug`).
    session_token: String,
    /// Expected gateway real/effective/saved UID.
    expected_uid: u32,
    /// Protected GID (`60000 + expected_uid`) that MUST be rejected on peer.
    protected_gid: u32,
    /// Pinned gateway PID supplied by administrator launch.
    pinned_gateway_pid: u32,
    /// Pinned gateway microsecond start timestamp (`PROC_PIDTBSDINFO`).
    pinned_gateway_birth_us: u64,
    /// Expected exact canonical gateway executable path (`proc_pidpath`).
    expected_gateway_path: PathBuf,
}

impl fmt::Debug for RendezvousPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousPolicy")
            .field("base_dir", &self.base_dir)
            .field("session_token", &"[REDACTED]")
            .field("expected_uid", &self.expected_uid)
            .field("protected_gid", &self.protected_gid)
            .field("pinned_gateway_pid", &self.pinned_gateway_pid)
            .field("pinned_gateway_birth_us", &self.pinned_gateway_birth_us)
            .field("expected_gateway_path", &self.expected_gateway_path)
            .finish()
    }
}

/// Locked peer identity verified via `cm_peer_audit_info` (`LOCAL_PEERTOKEN`
/// `pidversion` + `birth_us` + `proc_pidpath` + `getpeereid` + `LOCAL_PEERPID`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthenticatedPeer {
    pid: u32,
    uid: u32,
    gid: u32,
    pid_version: i32,
    birth_us: u64,
    path: String,
}

impl From<PeerAuditInfo> for AuthenticatedPeer {
    fn from(p: PeerAuditInfo) -> Self {
        Self {
            pid: p.pid,
            uid: p.uid,
            gid: p.gid,
            pid_version: p.pid_version,
            birth_us: p.birth_us,
            path: p.path,
        }
    }
}

/// Compute and validate `<base_dir>/clash-monitor-<32hex>`.
fn rendezvous_dir_path(base_dir: &Path, session_token: &str) -> Result<PathBuf, HelperCliError> {
    if !is_valid_session_token(session_token) {
        return Err(HelperCliError::new(
            "E_INVALID_TOKEN",
            "session token must be exactly 32 lowercase hexadecimal characters",
        ));
    }
    if !base_dir.is_absolute() {
        return Err(HelperCliError::new(
            "E_INVALID_PATH",
            "rendezvous base directory must be absolute",
        ));
    }
    let dir = base_dir.join(format!("{RENDEZVOUS_DIR_PREFIX}{session_token}"));
    let sock = dir.join(RENDEZVOUS_SOCK_NAME);
    if sock.as_os_str().as_bytes().len() > MAX_SUN_PATH_BYTES {
        return Err(HelperCliError::new(
            "E_INVALID_PATH",
            "rendezvous socket path exceeds Darwin sun_path limit (103 bytes)",
        ));
    }
    Ok(dir)
}

/// Pre-connect verification of the pinned `cfc-gateway` process (§3.2 step 3):
/// verifies `uid == ruid == svuid == expected_uid`, `gid == rgid == svgid != protected_gid`,
/// `birth_us == pinned_gateway_birth_us`, and `proc_pidpath == expected_gateway_path`.
fn verify_gateway_process_before_connect(
    policy: &RendezvousPolicy,
) -> Result<u32, HelperCliError> {
    if policy.pinned_gateway_pid <= 1 || i32::try_from(policy.pinned_gateway_pid).is_err() {
        return Err(HelperCliError::new(
            "E_GATEWAY_AUTH",
            "pinned gateway PID is invalid",
        ));
    }
    if policy.pinned_gateway_birth_us == 0 {
        return Err(HelperCliError::new(
            "E_GATEWAY_AUTH",
            "pinned gateway birth_us must be non-zero",
        ));
    }
    let expected_path_str = policy.expected_gateway_path.to_str().ok_or_else(|| {
        HelperCliError::new("E_GATEWAY_AUTH", "expected gateway path is not valid UTF-8")
    })?;
    if expected_path_str.is_empty() || !policy.expected_gateway_path.is_absolute() {
        return Err(HelperCliError::new(
            "E_GATEWAY_AUTH",
            "expected gateway path must be non-empty absolute path",
        ));
    }

    let rows = ffi::processes()
        .map_err(|e| HelperCliError::new("E_GATEWAY_AUTH", format!("process snapshot failed: {e}")))?;
    let Some(rec) = rows.iter().find(|r| r.pid == policy.pinned_gateway_pid) else {
        return Err(HelperCliError::new(
            "E_GATEWAY_AUTH",
            format!("pinned gateway pid={} not found", policy.pinned_gateway_pid),
        ));
    };

    if rec.uid != policy.expected_uid || rec.ruid != policy.expected_uid {
        return Err(HelperCliError::new(
            "E_GATEWAY_AUTH",
            "gateway real/effective UID mismatch",
        ));
    }
    let selftest_gid = policy.expected_uid.saturating_add(pf::SELFTEST_GID_OFFSET);
    if rec.gid == policy.protected_gid
        || rec.rgid == policy.protected_gid
        || rec.gid == selftest_gid
        || rec.rgid == selftest_gid
        || rec.gid != rec.rgid
    {
        return Err(HelperCliError::new(
            "E_GATEWAY_AUTH",
            "gateway GID is inside protected/selftest group or mismatched",
        ));
    }
    if rec.birth != policy.pinned_gateway_birth_us {
        return Err(HelperCliError::new(
            "E_GATEWAY_AUTH",
            "gateway birth_us does not match pinned timestamp",
        ));
    }

    // Re-verify all 6 kernel credentials (uid/ruid/svuid, gid/rgid/svgid),
    // alive status, exact `proc_pidpath`, and `birth_us` via `status.c`.
    let observed_birth = ffi::process_birth(
        policy.pinned_gateway_pid as i32,
        policy.expected_uid,
        rec.gid,
        Some(expected_path_str),
    );
    if observed_birth != Some(policy.pinned_gateway_birth_us) {
        return Err(HelperCliError::new(
            "E_GATEWAY_AUTH",
            "gateway failed bracketed PROC_PIDTBSDINFO/proc_pidpath verification",
        ));
    }
    Ok(rec.gid)
}

/// Verified open rendezvous directory guard that prevents root symlink-connect
/// TOCTOU by seizing `0700 root:wheel` ownership of `dir_fd` (when `euid == 0`),
/// re-verifying `(st_dev, st_ino)` at `dir_path`, and validating `helper.sock`
/// AFTER locking `expected_uid` out of the directory and its sticky `/private/tmp`
/// parent entry. Cleans up `helper.sock` and `dir_path` on drop when seized.
struct SeizedRendezvousDir {
    dir_fd: OwnedFd,
    dir_path: PathBuf,
    sock_path: PathBuf,
    seized_by_root: bool,
}

impl SeizedRendezvousDir {
    fn open_and_verify(dir_path: &Path, expected_uid: u32) -> Result<Self, HelperCliError> {
        let c_dir = cstring_from_path(dir_path)?;
        // SAFETY: `c_dir` is NUL-terminated; `O_NOFOLLOW_ANY` rejects symlinks on
        // any ancestor or final component without combining with `O_NOFOLLOW`.
        let raw_dir_fd = unsafe {
            libc::open(
                c_dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | O_NOFOLLOW_ANY,
            )
        };
        if raw_dir_fd < 0 {
            let err = io::Error::last_os_error();
            let code = if err.raw_os_error() == Some(libc::ELOOP) {
                "E_SYMLINK_REJECTED"
            } else {
                "E_RENDEZVOUS_DIR"
            };
            return Err(HelperCliError::new(
                code,
                format!("failed to open rendezvous directory with O_NOFOLLOW_ANY: {err}"),
            ));
        }
        // SAFETY: `raw_dir_fd >= 0` is exclusively owned here.
        let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_dir_fd) };

        let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `dir_fd` is valid and `dir_st` is writable.
        if unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut dir_st) } != 0 {
            return Err(HelperCliError::new(
                "E_RENDEZVOUS_DIR",
                format!("fstat rendezvous dir failed: {}", io::Error::last_os_error()),
            ));
        }
        if (dir_st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(HelperCliError::new(
                "E_RENDEZVOUS_DIR",
                "rendezvous path is not a directory",
            ));
        }
        if dir_st.st_uid != expected_uid {
            return Err(HelperCliError::new(
                "E_RENDEZVOUS_DIR",
                format!(
                    "rendezvous directory owner uid {} != expected {}",
                    dir_st.st_uid, expected_uid
                ),
            ));
        }
        let dir_perm = u32::from(dir_st.st_mode) & 0o7777;
        if dir_perm != 0o700 {
            return Err(HelperCliError::new(
                "E_RENDEZVOUS_DIR",
                format!("rendezvous directory mode {:04o} != required 0700", dir_perm),
            ));
        }

        // When running as root (`euid == 0`), atomically seize ownership of `dir_fd`
        // (`0700 root:wheel`) BEFORE inspecting `helper.sock` and BEFORE `connect()`.
        // Once owned by root inside sticky `/private/tmp` (1777), `expected_uid`
        // (and any compromised protected app) CANNOT rename the directory or swap
        // `helper.sock` to a symlink pointing at a `0600 root:wheel` daemon socket!
        let is_root = unsafe { libc::geteuid() } == 0;
        let mut seized_by_root = false;
        if is_root {
            if unsafe { libc::fchown(dir_fd.as_raw_fd(), 0, 0) } != 0
                || unsafe { libc::fchmod(dir_fd.as_raw_fd(), 0o700) } != 0
            {
                return Err(HelperCliError::new(
                    "E_RENDEZVOUS_DIR",
                    format!(
                        "failed seizing rendezvous dir ownership: {}",
                        io::Error::last_os_error()
                    ),
                ));
            }
            seized_by_root = true;
            // Re-verify `lstat(dir_path)` still matches `(dir_st.st_dev, dir_st.st_ino)`
            // so a rename right before `fchown` cannot redirect `connect(&sock_path)`.
            let mut path_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::lstat(c_dir.as_ptr(), &mut path_st) } != 0
                || path_st.st_dev != dir_st.st_dev
                || path_st.st_ino != dir_st.st_ino
                || (path_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                || path_st.st_uid != 0
            {
                let _ = fs::remove_dir(dir_path);
                return Err(HelperCliError::new(
                    "E_SYMLINK_REJECTED",
                    "rendezvous directory changed identity during root ownership seize",
                ));
            }
        }

        let guard = Self {
            dir_fd,
            dir_path: dir_path.to_path_buf(),
            sock_path: dir_path.join(RENDEZVOUS_SOCK_NAME),
            seized_by_root,
        };

        let c_sock = CString::new(RENDEZVOUS_SOCK_NAME).expect("static ASCII name");
        let mut sock_st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `guard.dir_fd` is valid and (under root) locked at `0700 root:wheel`;
        // `AT_SYMLINK_NOFOLLOW` never follows symlink sockets.
        if unsafe {
            libc::fstatat(
                guard.dir_fd.as_raw_fd(),
                c_sock.as_ptr(),
                &mut sock_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(HelperCliError::new(
                "E_RENDEZVOUS_SOCK",
                format!("fstatat helper.sock failed: {}", io::Error::last_os_error()),
            ));
        }
        if (sock_st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return Err(HelperCliError::new(
                "E_RENDEZVOUS_SOCK",
                "rendezvous helper.sock is not a Unix domain socket",
            ));
        }
        if sock_st.st_uid != expected_uid {
            return Err(HelperCliError::new(
                "E_RENDEZVOUS_SOCK",
                format!(
                    "rendezvous helper.sock owner uid {} != expected {}",
                    sock_st.st_uid, expected_uid
                ),
            ));
        }
        if (u32::from(sock_st.st_mode) & 0o077) != 0 {
            return Err(HelperCliError::new(
                "E_RENDEZVOUS_SOCK",
                format!(
                    "rendezvous helper.sock has group/other permissions ({:04o})",
                    u32::from(sock_st.st_mode) & 0o7777
                ),
            ));
        }

        Ok(guard)
    }

    fn cleanup_now(&mut self) {
        if !self.seized_by_root {
            return;
        }
        self.seized_by_root = false;
        let c_sock = CString::new(RENDEZVOUS_SOCK_NAME).expect("static ASCII name");
        // SAFETY: `unlinkat(..., 0)` removes `helper.sock` without following symlinks.
        unsafe {
            let _ = libc::unlinkat(self.dir_fd.as_raw_fd(), c_sock.as_ptr(), 0);
        }
        let _ = fs::remove_dir(&self.dir_path);
    }
}

impl Drop for SeizedRendezvousDir {
    fn drop(&mut self) {
        self.cleanup_now();
    }
}

/// Verify the rendezvous directory with `O_NOFOLLOW_ANY` (`0700`, owned by
/// `expected_uid`) and confirm `helper.sock` is a regular Unix socket owned by
/// `expected_uid` with no group/other permissions (`§3.2` step 3).
#[cfg(test)]
fn verify_rendezvous_dir_and_socket(
    dir_path: &Path,
    expected_uid: u32,
) -> Result<PathBuf, HelperCliError> {
    let mut seized = SeizedRendezvousDir::open_and_verify(dir_path, expected_uid)?;
    // Pure verification helper (used by unprivileged tests): do not delete dir on drop.
    seized.seized_by_root = false;
    Ok(seized.sock_path.clone())
}

/// Post-connect `cm_peer_audit_info` verification (§3.2 step 4):
/// authenticates `getpeereid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN` (`pidversion`),
/// bracketed `PROC_PIDTBSDINFO` (`birth_us`), and exact `proc_pidpath`, plus
/// rejects `gid == protected_gid`.
fn verify_connected_peer(
    sock_fd: RawFd,
    policy: &RendezvousPolicy,
    pinned_pidversion: Option<i32>,
) -> Result<AuthenticatedPeer, HelperCliError> {
    let peer = ffi::peer_audit_info(sock_fd).map_err(|e| {
        HelperCliError::new("E_PEER_AUDIT", format!("cm_peer_audit_info failed: {e}"))
    })?;

    if peer.uid != policy.expected_uid {
        return Err(HelperCliError::new(
            "E_PEER_AUDIT",
            format!("peer euid {} != expected {}", peer.uid, policy.expected_uid),
        ));
    }
    let selftest_gid = policy.expected_uid.saturating_add(pf::SELFTEST_GID_OFFSET);
    if peer.gid == policy.protected_gid || peer.gid == selftest_gid {
        return Err(HelperCliError::new(
            "E_PEER_AUDIT",
            format!("peer egid {} belongs to protected/selftest group", peer.gid),
        ));
    }
    if peer.pid != policy.pinned_gateway_pid {
        return Err(HelperCliError::new(
            "E_PEER_AUDIT",
            format!(
                "peer pid {} != pinned gateway pid {}",
                peer.pid, policy.pinned_gateway_pid
            ),
        ));
    }
    if peer.birth_us != policy.pinned_gateway_birth_us {
        return Err(HelperCliError::new(
            "E_PEER_AUDIT",
            "peer birth_us does not match pinned gateway birth_us",
        ));
    }
    if let Some(expected_ver) = pinned_pidversion {
        if peer.pid_version != expected_ver {
            return Err(HelperCliError::new(
                "E_PEER_AUDIT",
                "peer LOCAL_PEERTOKEN pidversion changed after handoff",
            ));
        }
    }
    let expected_path = policy.expected_gateway_path.to_str().ok_or_else(|| {
        HelperCliError::new("E_PEER_AUDIT", "expected gateway path is not valid UTF-8")
    })?;
    if peer.path != expected_path {
        return Err(HelperCliError::new(
            "E_PEER_AUDIT",
            "peer proc_pidpath does not match expected cfc-gateway binary",
        ));
    }

    // Confirm real & saved UID/GID match peer euid/egid (`cm_process_birth`).
    let birth_check = ffi::process_birth(
        peer.pid as i32,
        peer.uid,
        peer.gid,
        Some(expected_path),
    );
    if birth_check != Some(policy.pinned_gateway_birth_us) {
        return Err(HelperCliError::new(
            "E_PEER_AUDIT",
            "post-connect PROC_PIDTBSDINFO real/saved credential check failed",
        ));
    }

    Ok(AuthenticatedPeer::from(peer))
}

/// Perform the full one-shot rendezvous connect & peer verification (`§3.2`).
///
/// Under root, seizes `0700 root:wheel` ownership of the rendezvous directory
/// BEFORE verifying `helper.sock` and BEFORE `connect()`, closing the symlink-
/// connect TOCTOU window completely, and cleans up `helper.sock` + directory
/// immediately upon connect completion/error.
fn connect_rendezvous(
    policy: &RendezvousPolicy,
) -> Result<(StdUnixStream, AuthenticatedPeer), HelperCliError> {
    let dir_path = rendezvous_dir_path(&policy.base_dir, &policy.session_token)?;
    let _gw_gid = verify_gateway_process_before_connect(policy)?;
    let mut seized = SeizedRendezvousDir::open_and_verify(&dir_path, policy.expected_uid)?;

    let stream = StdUnixStream::connect(&seized.sock_path).map_err(|e| {
        HelperCliError::new(
            "E_RENDEZVOUS_CONNECT",
            format!("failed to connect to rendezvous socket: {e}"),
        )
    })?;
    seized.cleanup_now();
    let _ = stream.set_read_timeout(Some(FRAME_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(FRAME_WRITE_TIMEOUT));

    let peer = verify_connected_peer(stream.as_raw_fd(), policy, None)?;
    Ok((stream, peer))
}

/// Re-authenticate an inherited connected Unix stream FD passed from
/// `cm-helper prepare` to `cm-helper serve --ipc-fd <fd>` (`§3.2` step 5).
fn adopt_and_verify_ipc_fd(
    fd: RawFd,
    policy: &RendezvousPolicy,
    pinned_pidversion: Option<i32>,
) -> Result<(StdUnixStream, AuthenticatedPeer), HelperCliError> {
    if fd < 3 {
        return Err(HelperCliError::new(
            "E_INVALID_FD",
            format!("ipc-fd must be >= 3, got {fd}"),
        ));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fstat` checks whether `fd` is a valid open socket descriptor.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(HelperCliError::new(
            "E_INVALID_FD",
            format!("ipc-fd {fd} is not open: {}", io::Error::last_os_error()),
        ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(HelperCliError::new(
            "E_INVALID_FD",
            format!("ipc-fd {fd} is not a Unix domain socket"),
        ));
    }
    // Re-apply FD_CLOEXEC so no grandchild (e.g. Mihomo or pfctl) can inherit it.
    // SAFETY: `fd` is verified open.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
    // SAFETY: `fd` is an exclusively inherited open Unix socket descriptor.
    let stream = unsafe { StdUnixStream::from_raw_fd(fd) };
    let peer = verify_connected_peer(stream.as_raw_fd(), policy, pinned_pidversion)?;
    Ok((stream, peer))
}

/// Gateway-side acceptance helper used in bidirectional auth verification:
/// enforces a bounded `CLOCK_MONOTONIC` accept timeout, rejects/closes
/// unauthorized peers (including `protected_gid` / `selftest_gid`) WITHOUT
/// destroying the rendezvous socket (defeating pre-auth one-shot sniping DoS),
/// and immediately unlinks `helper.sock` & removes its `0700` parent directory
/// once the authentic peer is verified or the accept timeout expires.
fn accept_rendezvous_oneshot(
    listener: StdUnixListener,
    dir_path: &Path,
    expected_peer_uid: u32,
    expected_peer_path: Option<&Path>,
) -> Result<(StdUnixStream, AuthenticatedPeer), HelperCliError> {
    struct CleanupGuard {
        sock_path: PathBuf,
        dir_path: PathBuf,
    }
    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.sock_path);
            let _ = fs::remove_dir(&self.dir_path);
        }
    }

    let _cleanup = CleanupGuard {
        sock_path: dir_path.join(RENDEZVOUS_SOCK_NAME),
        dir_path: dir_path.to_path_buf(),
    };
    let _ = listener.set_nonblocking(true);

    let deadline_ns = ffi::monotonic_now_ns().saturating_add(10 * NS_PER_SEC);
    let protected_gid = expected_peer_uid.saturating_add(pf::PROTECTED_GID_OFFSET);
    let selftest_gid = expected_peer_uid.saturating_add(pf::SELFTEST_GID_OFFSET);
    let mut rejected_attempts = 0usize;

    loop {
        let now = ffi::monotonic_now_ns();
        if now >= deadline_ns {
            return Err(HelperCliError::new(
                "E_RENDEZVOUS_TIMEOUT",
                "timed out waiting for authenticated rendezvous peer",
            ));
        }

        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let peer = match ffi::peer_audit_info(stream.as_raw_fd()) {
                    Ok(p) => p,
                    Err(e) => {
                        rejected_attempts += 1;
                        if rejected_attempts >= 8 {
                            return Err(HelperCliError::new(
                                "E_PEER_AUDIT",
                                format!("gateway-side peer audit failed: {e}"),
                            ));
                        }
                        continue;
                    }
                };
                let uid_ok = peer.uid == expected_peer_uid && peer.pid > 1;
                let gid_ok = peer.gid != protected_gid && peer.gid != selftest_gid;
                let path_ok = match expected_peer_path {
                    Some(exp_path) => peer.path == exp_path.to_str().unwrap_or(""),
                    None => true,
                };
                if uid_ok && gid_ok && path_ok {
                    drop(listener);
                    return Ok((stream, AuthenticatedPeer::from(peer)));
                }
                // Unauthorized peer: drop stream and keep listening (do NOT let a sniping
                // peer destroy the one-shot rendezvous before authentic peer arrives!).
                drop(stream);
                rejected_attempts += 1;
                if rejected_attempts >= 8 {
                    return Err(HelperCliError::new(
                        "E_PEER_AUDIT",
                        "too many unauthorized rendezvous connection attempts",
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let rem_ms = ((deadline_ns.saturating_sub(now)) / 1_000_000)
                    .clamp(1, i32::MAX as u64) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: Valid single `pollfd` on stack.
                let _ = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(HelperCliError::new(
                    "E_RENDEZVOUS_ACCEPT",
                    format!("accept failed: {e}"),
                ));
            }
        }
    }
}

// ===========================================================================
// Managed Mihomo Core Controller & AuditActor Bridge (`§3.3`, `§3.4`)
// ===========================================================================

/// Runtime configuration for [`ManagedCoreController`].
#[derive(Clone)]
struct ManagedRuntimeConfig {
    runtime_dir_config: RuntimeDirConfig,
    mihomo_source_path: Option<PathBuf>,
    expected_mihomo_sha256: Option<String>,
    proxy_port: u16,
    drop_to_nobody: bool,
    /// When `true` (unprivileged test mode only), `apply_managed_config` uses an
    /// already-bound mock `work/core.sock` without spawning a child binary.
    use_external_mock_core: bool,
    /// Optional pluggable listener-ownership check override for unprivileged tests.
    listener_checker: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// Clock used for crash-restart 5-minute window & backoff (`CLOCK_MONOTONIC`).
    clock: Arc<dyn AuditClock>,
    /// Optional root-only `admin.sock` self-executable path verification.
    admin_sock_self_path: Option<PathBuf>,
}

/// Lightweight snapshot read by `AuditActor` in nanoseconds without blocking on
/// `ApplyManagedConfigBytes` or `StopManagedCore`.
#[derive(Debug, Clone)]
struct ManagedSnapshot {
    active: bool,
    state: String,
    pid: Option<u32>,
    birth_us: Option<u64>,
    run_uid: u32,
    run_gid: u32,
    binary_path: Option<PathBuf>,
    config_digest: Option<String>,
    route_epoch: Option<String>,
    entry_group: Option<String>,
    active_chain: Vec<String>,
    tun_disabled: bool,
    mode_global: bool,
    restart_count: u32,
    broker: Option<CoreBrokerClient>,
    validated_stage1: Option<ValidatedStage1Config>,
}

impl Default for ManagedSnapshot {
    fn default() -> Self {
        Self {
            active: false,
            state: "stopped".to_owned(),
            pid: None,
            birth_us: None,
            run_uid: 0,
            run_gid: 0,
            binary_path: None,
            config_digest: None,
            route_epoch: None,
            entry_group: None,
            active_chain: Vec::new(),
            tun_disabled: true,
            mode_global: true,
            restart_count: 0,
            broker: None,
            validated_stage1: None,
        }
    }
}

struct ManagedLifecycle {
    runner: Option<MihomoRunner>,
    binary_installed: bool,
    last_stage1: Option<ValidatedStage1Config>,
    restart_timestamps_ns: VecDeque<MonotonicNs>,
    next_restart_after_ns: Option<MonotonicNs>,
}

impl ManagedLifecycle {
    fn new() -> Self {
        Self {
            runner: None,
            binary_installed: false,
            last_stage1: None,
            restart_timestamps_ns: VecDeque::new(),
            next_restart_after_ns: None,
        }
    }
}

/// Manages the built-in Mihomo lifecycle, `work/core.sock` broker operations,
/// crash-restart backoff, and `AuditActor` listener/invariant inspection.
///
/// Strictly decoupled from `AuditActor`:
/// - `inspect_mihomo()` NEVER awaits `self.lifecycle.lock()`, so 3-5s
///   `ApplyManagedConfigBytes` / `StopManagedCore` calls never stall the 750ms
///   heartbeat loop.
/// - `on_pf_tampered()` immediately sends lock-free `emergency_killpg(pid)` and
///   updates `snapshot`/`current_creds` before returning so `ok=false` emits in `< 1ms`.
/// - `current_credentials()` reads its own leaf `StdRwLock`, never failing during
///   config reloads.
struct ManagedCoreController {
    cfg: ManagedRuntimeConfig,
    lifecycle: AsyncMutex<ManagedLifecycle>,
    snapshot: StdRwLock<ManagedSnapshot>,
    current_creds: StdRwLock<Option<ProxyCredentials>>,
    pf_tampered: AtomicBool,
    restart_in_flight: AtomicBool,
    audit_trigger_tx: StdMutex<Option<mpsc::Sender<()>>>,
}

impl ManagedCoreController {
    fn new(cfg: ManagedRuntimeConfig) -> Self {
        Self {
            cfg,
            lifecycle: AsyncMutex::new(ManagedLifecycle::new()),
            snapshot: StdRwLock::new(ManagedSnapshot::default()),
            current_creds: StdRwLock::new(None),
            pf_tampered: AtomicBool::new(false),
            restart_in_flight: AtomicBool::new(false),
            audit_trigger_tx: StdMutex::new(None),
        }
    }

    /// Eagerly open `/private/var/run/clash-monitor-<uid>` before binding `admin.sock`
    /// so `spawn_admin_sock_server` never hits `ENOENT` on Managed startup.
    fn ensure_runtime_dir_open(&self) -> Result<PathBuf, HelperCliError> {
        let mut lc = self.lifecycle.blocking_lock();
        if lc.runner.is_none() {
            let rt = RuntimeDir::open(self.cfg.runtime_dir_config.clone())
                .map_err(|e| HelperCliError::new("E_RUNTIME_DIR", e.to_string()))?;
            lc.runner = Some(MihomoRunner::new(rt));
        }
        Ok(lc
            .runner
            .as_ref()
            .expect("runner initialized")
            .runtime_dir()
            .root_path()
            .to_path_buf())
    }

    fn set_audit_trigger(&self, tx: mpsc::Sender<()>) {
        if let Ok(mut guard) = self.audit_trigger_tx.lock() {
            *guard = Some(tx);
        }
    }

    fn notify_audit(&self) {
        if let Ok(guard) = self.audit_trigger_tx.lock() {
            if let Some(ref tx) = *guard {
                let _ = tx.try_send(());
            }
        }
    }

    fn current_credentials(&self) -> Option<(String, String)> {
        let guard = self
            .current_creds
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|c| {
            (
                c.username().expose_str().to_owned(),
                c.password().expose_str().to_owned(),
            )
        })
    }

    /// Deploy a helper-validated Stage-1 config:
    /// 1. Opens/reuses `/private/var/run/clash-monitor-<uid>` (`0750 root:nobody`).
    /// 2. Synthesizes Stage-2 canonical JSON with fresh CSPRNG 128b user / 256b pass.
    /// 3. Verifies & installs `bin/mihomo` (`0550`, exact SHA-256) inside `spawn_blocking`
    ///    and writes `cfg/config.json` (`0440`).
    /// 4. Starts Mihomo (dropped to `nobody` in prod), confirms `work/core.sock`
    ///    invariants (`mode == global`, `tun.enable == false`, `allow-lan == false`,
    ///    valid proxy DAG), and returns the `0x10` response payload.
    async fn apply_managed_config(
        &self,
        stage1: ValidatedStage1Config,
    ) -> Result<Value, (String, String)> {
        let mut lc_guard = self.lifecycle.lock().await;
        let lc = &mut *lc_guard;
        self.pf_tampered.store(false, AtomicOrdering::SeqCst);
        lc.next_restart_after_ns = None;

        // 1. Open RuntimeDir if not yet initialized.
        if lc.runner.is_none() {
            let rt = RuntimeDir::open(self.cfg.runtime_dir_config.clone())
                .map_err(|e| ("E_RUNTIME_DIR".to_owned(), e.to_string()))?;
            lc.runner = Some(MihomoRunner::new(rt));
        }

        // 3 (pre-borrow): Verify candidate `bin/mihomo` SHA-256 on blocking pool so
        // reading a 30+ MiB Mach-O never stalls Tokio workers.
        if !self.cfg.use_external_mock_core && !lc.binary_installed {
            let expected_sha = self
                .cfg
                .expected_mihomo_sha256
                .as_deref()
                .ok_or_else(|| {
                    (
                        "E_MIHOMO_SHA256_UNPINNED".to_owned(),
                        "compile-time CM_MIHOMO_SHA256 digest pin is required in managed mode"
                            .to_owned(),
                    )
                })?
                .to_owned();
            let src_override = self.cfg.mihomo_source_path.clone();
            let verified_src = tokio::task::spawn_blocking(move || -> Result<PathBuf, (String, String)> {
                let src_path = match src_override {
                    Some(p) => {
                        let _ = mihomo_runner::read_and_verify_binary_sha256(&p, &expected_sha)
                            .map_err(|e| ("E_MIHOMO_BINARY".to_owned(), e.to_string()))?;
                        p
                    }
                    None => {
                        let self_exe = current_exe_pidpath()
                            .map_err(|e| (e.code.to_owned(), e.message))?;
                        let _ = mihomo_runner::open_and_verify_bundle_mihomo(&self_exe, &expected_sha)
                            .map_err(|e| ("E_MIHOMO_BINARY".to_owned(), e.to_string()))?;
                        mihomo_runner::locate_bundle_mihomo(&self_exe)
                            .map_err(|e| ("E_MIHOMO_BINARY".to_owned(), e.to_string()))?
                    }
                };
                Ok(src_path)
            })
            .await
            .map_err(|e| ("E_MIHOMO_BINARY".to_owned(), format!("binary verify worker failed: {e}")))??;

            let runner = lc.runner.as_mut().expect("runner initialized");
            runner
                .install_verified_binary(&verified_src, self.cfg.expected_mihomo_sha256.as_deref().unwrap_or(""))
                .map_err(|e| ("E_MIHOMO_BINARY".to_owned(), e.to_string()))?;
            lc.binary_installed = true;
        }

        let runner = lc.runner.as_mut().expect("runner initialized");

        let work_sock = runner.runtime_dir().core_sock_path();
        let work_sock_str = work_sock.to_str().ok_or_else(|| {
            (
                "E_INVALID_WORK_SOCK_PATH".to_owned(),
                "work/core.sock path is not valid UTF-8".to_owned(),
            )
        })?;

        // 2. Synthesize Stage-2 runtime config with fresh CSPRNG credentials.
        let (synthesized, creds) =
            config::synthesize_runtime_config_with_fresh_creds(&stage1, work_sock_str)
                .map_err(|e| (e.code().to_owned(), e.to_string()))?;

        let extra_secrets = vec![
            creds.username().expose_str().to_owned(),
            creds.password().expose_str().to_owned(),
        ];

        // 4. Write cfg/config.json (0440), register secrets in stderr ring, set whitelist.
        let apply_res = runner.apply_config(synthesized.as_bytes(), &extra_secrets);
        for secret in extra_secrets {
            zeroize_secret_string(secret);
        }
        apply_res.map_err(|e| ("E_CONFIG_APPLY".to_owned(), e.to_string()))?;

        // 5. Start Mihomo (or connect to pre-started mock core.sock in unprivileged tests).
        let (proc_pid, proc_birth, run_uid, run_gid, bin_path) =
            if self.cfg.use_external_mock_core {
                let (uid, gid) = runner.runtime_dir().ownership().child_identity();
                let self_pid = unsafe { libc::getpid() } as u32;
                let self_birth = ffi::process_birth(self_pid as i32, uid, gid, None);
                if let Some(b) = self_birth {
                    runner.broker().set_peer_pin(Some(CorePeerPin {
                        pid: self_pid,
                        birth_us: b,
                        run_uid: uid,
                        run_gid: gid,
                        expected_path: None,
                    }));
                }
                (self_pid, self_birth, uid, gid, runner.runtime_dir().mihomo_bin_path())
            } else {
                let info = runner
                    .start(SpawnOptions {
                        drop_to_nobody: self.cfg.drop_to_nobody,
                        ..SpawnOptions::default()
                    })
                    .await
                    .map_err(|e| ("E_MIHOMO_START_FAILED".to_owned(), e.to_string()))?;
                (
                    info.pid,
                    info.birth_us,
                    info.run_uid,
                    info.run_gid,
                    info.binary_path,
                )
            };

        let broker = runner.broker().clone();
        // Ensure broker whitelist matches our Stage-1 config strictly.
        let wl = SelectWhitelist::new(
            stage1.entry_group().to_owned(),
            stage1.select_groups().clone(),
            stage1.leaf_names().clone(),
        )
        .map_err(|e| ("E_WHITELIST".to_owned(), e.to_string()))?;
        broker.set_whitelist(wl);

        // 6. Wait bounded for `work/core.sock` readiness and verify runtime invariants.
        let verify_res = wait_and_verify_core_ready(&broker, Duration::from_secs(3)).await;
        let verified_route = match verify_res {
            Ok((trimmed, route)) => {
                if self.pf_tampered.load(AtomicOrdering::SeqCst) {
                    if !self.cfg.use_external_mock_core {
                        let _ = runner.stop(true).await;
                    }
                    return Err((
                        "E_PF_TAMPERED".to_owned(),
                        "PF baseline failed during managed core startup; aborted fail-closed"
                            .to_owned(),
                    ));
                }
                if trimmed.mode != "global" || trimmed.tun.enable || trimmed.allow_lan {
                    if !self.cfg.use_external_mock_core {
                        let _ = runner.stop(true).await;
                    }
                    return Err((
                        "E_MIHOMO_INVARIANT".to_owned(),
                        format!(
                            "managed core violated invariants: mode={} tun={} allow_lan={}",
                            trimmed.mode, trimmed.tun.enable, trimmed.allow_lan
                        ),
                    ));
                }
                route
            }
            Err(err) => {
                if !self.cfg.use_external_mock_core {
                    let _ = runner.stop(true).await;
                }
                return Err((
                    "E_MIHOMO_START_FAILED".to_owned(),
                    format!("managed core failed readiness verification: {err}"),
                ));
            }
        };

        let response_data = json!({
            "ok": true,
            "config_digest": stage1.digest_v2(),
            "config_sha256": stage1.raw_sha256(),
            "route_epoch": verified_route.route_epoch,
            "proxy_auth": {
                "username": creds.username().expose_str(),
                "password": creds.password().expose_str(),
            },
            "credential_fingerprint": creds.fingerprint_sha256(),
            "upstream_port": self.cfg.proxy_port,
            "mihomo_pid": proc_pid,
            "mihomo_birth_us": proc_birth,
            "entry_group": stage1.entry_group(),
            "active_chain": verified_route.active_chain,
        });

        lc.last_stage1 = Some(stage1.clone());
        {
            let mut cred_guard = self
                .current_creds
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *cred_guard = Some(creds);
        }

        {
            let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
            snap.active = true;
            snap.state = "running".to_owned();
            snap.pid = Some(proc_pid);
            snap.birth_us = proc_birth;
            snap.run_uid = run_uid;
            snap.run_gid = run_gid;
            snap.binary_path = Some(bin_path);
            snap.config_digest = Some(stage1.digest_v2().to_owned());
            snap.route_epoch = Some(verified_route.route_epoch);
            snap.entry_group = Some(stage1.entry_group().to_owned());
            snap.active_chain = verified_route.active_chain;
            snap.tun_disabled = true;
            snap.mode_global = true;
            snap.broker = Some(broker);
            snap.validated_stage1 = Some(stage1);
        }

        self.notify_audit();
        Ok(response_data)
    }

    /// Stop managed Mihomo (`killpg`), wipe `cfg/config.json`, clear `route_epoch`.
    async fn stop_managed_core(&self) -> Result<Value, (String, String)> {
        let mut lc = self.lifecycle.lock().await;
        let was_running = self
            .snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .active;

        if let Some(runner) = lc.runner.as_mut() {
            if self.cfg.use_external_mock_core {
                let _ = runner.runtime_dir().remove_config();
                runner.broker().invalidate_route_epoch();
            } else {
                runner
                    .stop(true)
                    .await
                    .map_err(|e| ("E_MIHOMO_STOP_FAILED".to_owned(), e.to_string()))?;
            }
            runner.stderr_buffer().clear_secrets();
        }
        lc.last_stage1 = None;
        lc.next_restart_after_ns = None;
        {
            let mut cred_guard = self
                .current_creds
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *cred_guard = None;
        }

        {
            let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
            snap.active = false;
            snap.state = "stopped".to_owned();
            snap.pid = None;
            snap.birth_us = None;
            snap.route_epoch = None;
            snap.active_chain.clear();
            snap.validated_stage1 = None;
        }

        self.notify_audit();
        Ok(json!({
            "was_running": was_running,
            "stopped": true,
        }))
    }

    fn cloned_broker(&self) -> Result<(CoreBrokerClient, Option<ValidatedStage1Config>), (String, String)> {
        let snap = self.snapshot.read().unwrap_or_else(|e| e.into_inner());
        if !snap.active {
            return Err((
                "E_CORE_NOT_RUNNING".to_owned(),
                "managed Mihomo core is not active".to_owned(),
            ));
        }
        let broker = snap.broker.clone().ok_or_else(|| {
            (
                "E_CORE_NOT_RUNNING".to_owned(),
                "managed Mihomo core broker is unavailable".to_owned(),
            )
        })?;
        Ok((broker, snap.validated_stage1.clone()))
    }

    async fn get_configs(&self) -> Result<Value, (String, String)> {
        let (broker, _) = self.cloned_broker()?;
        let cfg = broker
            .get_configs()
            .await
            .map_err(|e| (runner_err_code(&e).to_owned(), e.to_string()))?;
        serde_json::to_value(cfg).map_err(|e| ("E_SERIALIZE".to_owned(), e.to_string()))
    }

    async fn get_proxies(&self) -> Result<Value, (String, String)> {
        let (broker, _) = self.cloned_broker()?;
        let graph = broker
            .get_proxies()
            .await
            .map_err(|e| (runner_err_code(&e).to_owned(), e.to_string()))?;
        serde_json::to_value(graph).map_err(|e| ("E_SERIALIZE".to_owned(), e.to_string()))
    }

    async fn select_proxy(&self, group: &str, member: &str) -> Result<Value, (String, String)> {
        let (broker, stage1) = self.cloned_broker()?;
        if let Some(ref cfg) = stage1 {
            if !cfg.is_valid_select_target(group, member) {
                return Err((
                    "E_SELECT_FORBIDDEN".to_owned(),
                    format!("target ({group:?} -> {member:?}) is outside Stage-1 select whitelist"),
                ));
            }
        }
        // Invalidate snapshot route_epoch BEFORE sending PUT to core.sock (§3.3 0x14).
        {
            let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
            snap.route_epoch = None;
        }
        let outcome = broker
            .select_proxy(group, member)
            .await
            .map_err(|e| (runner_err_code(&e).to_owned(), e.to_string()))?;

        {
            let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
            snap.route_epoch = Some(outcome.route_epoch.clone());
            snap.active_chain = outcome.active_chain.clone();
        }
        self.notify_audit();
        serde_json::to_value(outcome).map_err(|e| ("E_SERIALIZE".to_owned(), e.to_string()))
    }

    async fn probe_leaf_delay(&self, payload: &DelayProbePayload) -> Result<Value, (String, String)> {
        let (broker, stage1) = self.cloned_broker()?;
        if let Some(ref cfg) = stage1 {
            payload
                .validate(cfg.leaf_names())
                .map_err(|e| (e.code().to_owned(), e.to_string()))?;
        }
        let outcome = broker
            .probe_leaf_delay(&payload.proxy, &payload.url, u64::from(payload.timeout_ms))
            .await
            .map_err(|e| (runner_err_code(&e).to_owned(), e.to_string()))?;
        serde_json::to_value(outcome).map_err(|e| ("E_SERIALIZE".to_owned(), e.to_string()))
    }

    /// Stop Mihomo and remove `/private/var/run/clash-monitor-<uid>` cleanly
    /// while leaving the PF anchor untouched (`§3.3` `0x16 Shutdown`).
    async fn shutdown_and_cleanup(&self) {
        let mut lc = self.lifecycle.lock().await;
        lc.last_stage1 = None;
        {
            let mut cred_guard = self
                .current_creds
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *cred_guard = None;
        }
        if let Some(runner) = lc.runner.take() {
            if self.cfg.use_external_mock_core {
                let _ = runner.runtime_dir().remove_config();
                drop(runner);
            } else {
                let _ = runner.shutdown_and_cleanup().await;
            }
        }
        let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
        snap.active = false;
        snap.state = "stopped".to_owned();
        snap.pid = None;
        snap.birth_us = None;
        snap.route_epoch = None;
        snap.broker = None;
        snap.validated_stage1 = None;
    }

    /// Non-blocking crash check invoked by `AuditActor::inspect_mihomo()`.
    ///
    /// NEVER awaits `self.lifecycle.lock()`: uses `try_lock()` so a concurrent
    /// 3-5s `ApplyManagedConfigBytes` or `StopManagedCore` NEVER stalls the
    /// 750ms heartbeat loop. When backoff has elapsed, signals `true` so the
    /// caller can spawn an asynchronous restart task off the audit path.
    fn poll_crashed_nonblocking(&self) -> bool {
        if self.cfg.use_external_mock_core || self.pf_tampered.load(AtomicOrdering::SeqCst) {
            return false;
        }
        let Ok(mut lc_guard) = self.lifecycle.try_lock() else {
            return false;
        };
        let lc = &mut *lc_guard;
        let now_ns = self.cfg.clock.now_ns();
        let Some(runner) = lc.runner.as_mut() else {
            return false;
        };
        match runner.try_wait() {
            Ok(None) => return false, // Still running!
            Ok(Some(_)) | Err(RunnerError::ProcessNotRunning) => {}
            Err(_) => return false,
        }

        // Prune timestamps outside the 5-minute window on CLOCK_MONOTONIC.
        while let Some(&front) = lc.restart_timestamps_ns.front() {
            if now_ns.saturating_sub(front) >= MIHOMO_RESTART_WINDOW_NS {
                lc.restart_timestamps_ns.pop_front();
            } else {
                break;
            }
        }

        if lc.restart_timestamps_ns.len() >= MIHOMO_MAX_RESTARTS_PER_WINDOW {
            let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
            snap.active = false;
            snap.state = "crash_limit_reached".to_owned();
            snap.pid = None;
            snap.birth_us = None;
            snap.route_epoch = None;
            return false;
        }

        if let Some(wait_until) = lc.next_restart_after_ns {
            if now_ns < wait_until {
                return false;
            }
        } else {
            // First detection of crash: mark inactive immediately (Gate blocks)
            // and schedule backoff delay before restarting.
            let idx = lc
                .restart_timestamps_ns
                .len()
                .min(MIHOMO_RESTART_BACKOFF_NS.len() - 1);
            lc.next_restart_after_ns = Some(now_ns.saturating_add(MIHOMO_RESTART_BACKOFF_NS[idx]));
            {
                let mut cred_guard = self
                    .current_creds
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                *cred_guard = None;
            }
            let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
            snap.active = false;
            snap.state = "restarting".to_owned();
            snap.pid = None;
            snap.birth_us = None;
            snap.route_epoch = None;
            return false;
        }

        lc.last_stage1.is_some()
    }

    /// Perform bounded crash restart completely off the `AuditActor` loop:
    /// rotates 128-bit user + 256-bit password via `synthesize_runtime_config_with_fresh_creds`,
    /// re-writes `0440 cfg/config.json`, starts Mihomo, and re-verifies full
    /// `work/core.sock` invariants (`mode == global`, `tun == false`, `allow-lan == false`,
    /// proxy DAG) before marking `snap.active = true` with a fresh `route_epoch`.
    async fn execute_crash_restart(self: Arc<Self>) {
        struct ResetGuard(Arc<ManagedCoreController>);
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                self.0.restart_in_flight.store(false, AtomicOrdering::SeqCst);
            }
        }
        let _reset = ResetGuard(Arc::clone(&self));

        if self.pf_tampered.load(AtomicOrdering::SeqCst) {
            return;
        }
        let mut lc_guard = self.lifecycle.lock().await;
        let lc = &mut *lc_guard;
        if self.pf_tampered.load(AtomicOrdering::SeqCst) {
            return;
        }
        let Some(stage1) = lc.last_stage1.clone() else {
            return;
        };
        let Some(runner) = lc.runner.as_mut() else {
            return;
        };
        let now_ns = self.cfg.clock.now_ns();
        lc.next_restart_after_ns = None;
        lc.restart_timestamps_ns.push_back(now_ns);
        let restarts = lc.restart_timestamps_ns.len() as u32;

        let work_sock = runner.runtime_dir().core_sock_path();
        let Some(work_sock_str) = work_sock.to_str() else {
            return;
        };

        // Rotate 128-bit username + 256-bit password on every restart (M-1 §2.2).
        let Ok((synthesized, creds)) =
            config::synthesize_runtime_config_with_fresh_creds(&stage1, work_sock_str)
        else {
            return;
        };
        let extra_secrets = vec![
            creds.username().expose_str().to_owned(),
            creds.password().expose_str().to_owned(),
        ];
        let apply_res = runner.apply_config(synthesized.as_bytes(), &extra_secrets);
        for s in extra_secrets {
            zeroize_secret_string(s);
        }
        if apply_res.is_err() {
            return;
        }

        match runner
            .start(SpawnOptions {
                drop_to_nobody: self.cfg.drop_to_nobody,
                ..SpawnOptions::default()
            })
            .await
        {
            Ok(info) => {
                let broker = runner.broker().clone();
                if let Ok(wl) = SelectWhitelist::new(
                    stage1.entry_group().to_owned(),
                    stage1.select_groups().clone(),
                    stage1.leaf_names().clone(),
                ) {
                    broker.set_whitelist(wl);
                }
                match wait_and_verify_core_ready(&broker, Duration::from_secs(3)).await {
                    Ok((trimmed, route))
                        if !self.pf_tampered.load(AtomicOrdering::SeqCst)
                            && trimmed.mode == "global"
                            && !trimmed.tun.enable
                            && !trimmed.allow_lan =>
                    {
                        {
                            let mut cred_guard = self
                                .current_creds
                                .write()
                                .unwrap_or_else(|e| e.into_inner());
                            *cred_guard = Some(creds);
                        }
                        let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
                        snap.active = true;
                        snap.state = "running".to_owned();
                        snap.pid = Some(info.pid);
                        snap.birth_us = info.birth_us;
                        snap.run_uid = info.run_uid;
                        snap.run_gid = info.run_gid;
                        snap.binary_path = Some(info.binary_path);
                        snap.route_epoch = Some(route.route_epoch);
                        snap.active_chain = route.active_chain;
                        snap.tun_disabled = true;
                        snap.mode_global = true;
                        snap.restart_count = restarts;
                        snap.broker = Some(broker);
                    }
                    _ => {
                        let _ = runner.stop(false).await;
                        let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
                        snap.active = false;
                        snap.state = "crashed".to_owned();
                        snap.pid = None;
                        snap.birth_us = None;
                        snap.route_epoch = None;
                        snap.restart_count = restarts;
                    }
                }
            }
            Err(_) => {
                let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
                snap.active = false;
                snap.state = "crashed".to_owned();
                snap.pid = None;
                snap.birth_us = None;
                snap.route_epoch = None;
                snap.restart_count = restarts;
            }
        }
        self.notify_audit();
    }
}

/// Thin `Arc<ManagedCoreController>` adapter implementing [`MihomoAuditor`] so
/// crash-restart and PF-tampered cleanup tasks can be spawned without blocking
/// `AuditActor`'s 750ms heartbeat loop.
struct ManagedAuditBridge(Arc<ManagedCoreController>);

impl MihomoAuditor for ManagedAuditBridge {
    fn inspect_mihomo(
        &self,
    ) -> BoxFuture<'_, Result<MihomoHeartbeatStatus, (String, Option<MihomoHeartbeatStatus>)>> {
        let ctrl = Arc::clone(&self.0);
        Box::pin(async move {
            // Non-blocking crash check (try_lock only); offload any restart off the audit loop!
            if ctrl.poll_crashed_nonblocking()
                && !ctrl.restart_in_flight.swap(true, AtomicOrdering::SeqCst)
            {
                tokio::spawn(Arc::clone(&ctrl).execute_crash_restart());
            }

            let snap = ctrl.snapshot.read().unwrap_or_else(|e| e.into_inner()).clone();
            if !snap.active {
                let st = MihomoHeartbeatStatus {
                    active: false,
                    state: snap.state.clone(),
                    pid: snap.pid,
                    birth_us: snap.birth_us,
                    listener_owned: false,
                    config_digest: snap.config_digest,
                    route_epoch: snap.route_epoch,
                    entry_group: snap.entry_group,
                    active_chain: snap.active_chain,
                    tun_disabled: snap.tun_disabled,
                    mode_global: snap.mode_global,
                    restart_count: snap.restart_count,
                };
                return Err((
                    format!("内置 Mihomo 当前未运行 (state={})", snap.state),
                    Some(st),
                ));
            }

            let listener_owned = if let Some(ref custom_check) = ctrl.cfg.listener_checker {
                custom_check()
            } else if let (Some(pid), Some(birth), Some(ref bin)) =
                (snap.pid, snap.birth_us, &snap.binary_path)
            {
                match bin.to_str() {
                    Some(bin_str) => audit::verify_managed_mihomo_listener(
                        pid,
                        birth,
                        snap.run_uid,
                        snap.run_gid,
                        bin_str,
                        ctrl.cfg.proxy_port,
                    )
                    .is_ok(),
                    None => false,
                }
            } else {
                false
            };

            let status = MihomoHeartbeatStatus {
                active: snap.active,
                state: snap.state,
                pid: snap.pid,
                birth_us: snap.birth_us,
                listener_owned,
                config_digest: snap.config_digest,
                route_epoch: snap.route_epoch,
                entry_group: snap.entry_group,
                active_chain: snap.active_chain,
                tun_disabled: snap.tun_disabled,
                mode_global: snap.mode_global,
                restart_count: snap.restart_count,
            };

            if !listener_owned {
                return Err((
                    format!(
                        "内置 Mihomo 监听归属校验未通过 (127.0.0.1:{})",
                        ctrl.cfg.proxy_port
                    ),
                    Some(status),
                ));
            }
            Ok(status)
        })
    }

    fn on_pf_tampered(&self, _reason: &str) -> BoxFuture<'_, ()> {
        let ctrl = Arc::clone(&self.0);
        Box::pin(async move {
            // 1. Lock-free immediate kill + state invalidation so AuditActor NEVER
            //    blocks behind a 3-5s ApplyManagedConfigBytes / StopManagedCore lock
            //    and emits the `ok=false` heartbeat within < 1ms!
            ctrl.pf_tampered.store(true, AtomicOrdering::SeqCst);
            {
                let mut cred_guard = ctrl
                    .current_creds
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                *cred_guard = None;
            }
            let (pid_to_kill, broker_to_inv) = {
                let mut snap = ctrl.snapshot.write().unwrap_or_else(|e| e.into_inner());
                let pid = snap.pid;
                let broker = snap.broker.clone();
                snap.active = false;
                snap.state = "pf_killed".to_owned();
                snap.pid = None;
                snap.birth_us = None;
                snap.route_epoch = None;
                (pid, broker)
            };
            if let Some(broker) = broker_to_inv {
                broker.invalidate_route_epoch();
                broker.set_peer_pin(None);
            }
            if !ctrl.cfg.use_external_mock_core {
                if let Some(pid) = pid_to_kill {
                    mihomo_runner::emergency_killpg(pid);
                }
            }

            // 2. Asynchronously reap child and clear restart timer without delaying heartbeat.
            match ctrl.lifecycle.try_lock() {
                Ok(mut lc) => {
                    lc.next_restart_after_ns = None;
                    if let Some(runner) = lc.runner.as_mut() {
                        if !ctrl.cfg.use_external_mock_core {
                            let _ = runner.stop(false).await;
                        } else {
                            runner.broker().invalidate_route_epoch();
                        }
                    }
                }
                Err(_) => {
                    let ctrl_bg = Arc::clone(&ctrl);
                    tokio::spawn(async move {
                        let mut lc = ctrl_bg.lifecycle.lock().await;
                        lc.next_restart_after_ns = None;
                        if let Some(runner) = lc.runner.as_mut() {
                            if !ctrl_bg.cfg.use_external_mock_core {
                                let _ = runner.stop(false).await;
                            } else {
                                runner.broker().invalidate_route_epoch();
                            }
                        }
                    });
                }
            }
        })
    }
}

async fn wait_and_verify_core_ready(
    broker: &CoreBrokerClient,
    budget: Duration,
) -> Result<(mihomo_runner::TrimmedCoreConfig, mihomo_runner::VerifiedRoute), RunnerError> {
    let deadline_ns = ffi::monotonic_now_ns().saturating_add(budget.as_nanos() as u64);
    loop {
        match broker.get_configs().await {
            Ok(trimmed) => {
                let graph = broker.get_proxies().await?;
                let route = broker.verify_live_graph(&graph)?;
                return Ok((trimmed, route));
            }
            Err(e) => {
                if ffi::monotonic_now_ns() >= deadline_ns {
                    return Err(e);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn runner_err_code(err: &RunnerError) -> &'static str {
    match err {
        RunnerError::InvalidArgument(_) => "E_INVALID_ARGUMENT",
        RunnerError::NobodyLookupFailed(_) => "E_NOBODY_LOOKUP",
        RunnerError::RuntimeDirViolation(_) => "E_RUNTIME_DIR",
        RunnerError::AlreadyLocked(_) => "E_ALREADY_LOCKED",
        RunnerError::BinaryUntrusted { .. } | RunnerError::BinaryVerificationFailed(_) => {
            "E_MIHOMO_BINARY"
        }
        RunnerError::ProcessSpawnFailed(_) => "E_MIHOMO_START_FAILED",
        RunnerError::ProcessNotRunning => "E_CORE_NOT_RUNNING",
        RunnerError::SocketInvalid(_) => "E_CORE_SOCKET",
        RunnerError::HttpProtocol(_) => "E_CORE_HTTP",
        RunnerError::Timeout(_) => "E_TIMEOUT",
        RunnerError::SelectForbidden(_) => "E_SELECT_FORBIDDEN",
        RunnerError::DagVerificationFailed(_) => "E_DAG_VERIFICATION_FAILED",
        RunnerError::NotALeaf(_) => "E_NOT_A_LEAF",
        RunnerError::DisallowedTestUrl(_) => "E_DISALLOWED_TEST_URL",
        RunnerError::InvalidTimeoutMs(_) => "E_INVALID_TIMEOUT",
        RunnerError::ProbeBusy => "E_PROBE_BUSY",
        RunnerError::ProbeRateLimited { .. } => "E_PROBE_RATE_LIMITED",
        RunnerError::ProbeNoResponse { .. } => "E_PROBE_NO_RESPONSE",
        RunnerError::Io(_) => "E_IO",
    }
}

/// Spawn the root-only `admin.sock` (`0600 root:wheel`) inside the managed
/// runtime directory so one-shot `cm-helper launch` can verify managed liveness
/// and receive ephemeral loopback credentials strictly via `cm_peer_audit_info`
/// (`peer.uid == 0 && peer.path == self_exe`, §3.4).
fn spawn_admin_sock_server(
    runtime_root: PathBuf,
    self_exe_path: PathBuf,
    managed: Arc<ManagedCoreController>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(c_root) = cstring_from_path(&runtime_root) else {
            return;
        };
        let raw_dir = unsafe {
            libc::open(
                c_root.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | O_NOFOLLOW_ANY,
            )
        };
        if raw_dir < 0 {
            return;
        }
        let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_dir) };
        let c_sock = CString::new(ADMIN_SOCK_NAME).expect("static ASCII name");
        // Unlink stale admin.sock strictly via `unlinkat` (no symlink follow).
        unsafe {
            let _ = libc::unlinkat(dir_fd.as_raw_fd(), c_sock.as_ptr(), 0);
        }

        let sock_path = runtime_root.join(ADMIN_SOCK_NAME);
        let Ok(listener) = TokioUnixListener::bind(&sock_path) else {
            return;
        };
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
        let expected_path = self_exe_path.to_string_lossy().into_owned();

        loop {
            let accept_res = tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accept_res else {
                continue;
            };
            let peer_ok = ffi::peer_audit_info(stream.as_raw_fd())
                .map(|p| p.uid == 0 && p.path == expected_path)
                .unwrap_or(false);
            if !peer_ok {
                continue;
            }
            let payload = match managed.current_credentials() {
                Some((user, pass)) => {
                    let v = json!({
                        "ok": true,
                        "active": true,
                        "proxy_user": user,
                        "proxy_pass": pass,
                    });
                    zeroize_secret_string(user);
                    zeroize_secret_string(pass);
                    v
                }
                None => json!({
                    "ok": false,
                    "active": false,
                }),
            };
            if let Ok(mut bytes) = serde_json::to_vec(&payload) {
                bytes.push(b'\n');
                let _ = tokio::time::timeout(FRAME_WRITE_TIMEOUT, stream.write_all(&bytes)).await;
                bytes.fill(0);
            }
        }
        unsafe {
            let _ = libc::unlinkat(dir_fd.as_raw_fd(), c_sock.as_ptr(), 0);
        }
    })
}

// ===========================================================================
// Multiplexed Binary Frame RPC Loop (`serve`, §3.3 & §3.4)
// ===========================================================================

/// Configuration for [`run_serve_session`].
#[derive(Debug, Clone)]
struct ServeSessionConfig {
    uid: u32,
    app_port: u16,
    mode: HelperMode,
    pf_baseline: PfBaseline,
    mihomo_sha256: Option<String>,
    pinned_gateway: AuthenticatedPeer,
    audit_interval_ns: u64,
    exit_wait_limit_ns: u64,
    recheck_limit_ns: u64,
    watch_gateway_exit: bool,
}

/// Summary returned when [`run_serve_session`] terminates cleanly or on error.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ServeSessionOutcome {
    clean_shutdown: bool,
    gateway_exited: bool,
    heartbeats_written: u64,
    rpcs_handled: u64,
}

/// Normal-priority outbound RPC response item queued behind `Heartbeat` frames.
struct OutboundRpcFrame {
    response: RpcResponsePayload,
    on_sent: Option<oneshot::Sender<()>>,
}

fn audit_hb_to_wire(hb: &AuditHeartbeat) -> HeartbeatPayload {
    let mihomo = hb.mihomo.as_ref().map(|m| MihomoHeartbeatState {
        active: m.active,
        state: m.state.clone(),
        pid: m.pid,
        birth_us: m.birth_us,
        listener_owned: m.listener_owned,
        config_digest: m.config_digest.clone(),
        route_epoch: m.route_epoch.clone(),
        entry_group: m.entry_group.clone(),
        active_chain: m.active_chain.clone(),
        tun_disabled: m.tun_disabled,
        mode_global: m.mode_global,
        restart_count: m.restart_count,
    });
    HeartbeatPayload {
        seq: hb.seq,
        checked_monotonic_ns: hb.checked_monotonic_ns,
        ok: hb.ok,
        reason: hb.reason.clone(),
        pf_ok: hb.pf_ok,
        process_count: u32::try_from(hb.process_count).unwrap_or(u32::MAX),
        recheck_ps: hb.recheck_ps,
        santa: hb.santa.clone(),
        updates: hb.updates.clone(),
        mihomo,
    }
}

fn rpc_ok(req_id: u64, data: Value) -> RpcResponsePayload {
    RpcResponsePayload {
        req_id,
        ok: true,
        data: Some(data),
        error_code: None,
        message: None,
    }
}

fn rpc_err(req_id: u64, code: impl Into<String>, message: impl Into<String>) -> RpcResponsePayload {
    RpcResponsePayload {
        req_id,
        ok: false,
        data: None,
        error_code: Some(code.into()),
        message: Some(message.into()),
    }
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

/// Execute the full multiplexed binary frame RPC session (`0x01..0x20`) on an
/// already-authenticated `AF_UNIX` stream:
/// 1. Sends `0x01 Hello` and validates `0x02 HelloAck` within `2.0s`.
/// 2. Launches the decoupled `AuditActor` on its `750ms` `CLOCK_MONOTONIC` loop
///    publishing `0x03 Heartbeat` frames into `audit::outbound_priority_channel`.
/// 3. Launches the strictly prioritized socket writer (always emitting `0x03`
///    ahead of queued `0x20 Response` frames).
/// 4. Optionally watches `pinned_gateway.pid` via `kqueue(EVFILT_PROC | NOTE_EXIT)`.
/// 5. Dispatches inbound `0x10..0x18` RPCs without ever blocking `AuditActor`
///    (notably spawning `0x15 DelayProbe` and `0x10 ApplyManagedConfigBytes`
///    off the audit path).
#[allow(clippy::too_many_arguments)]
async fn run_serve_session(
    stream: TokioUnixStream,
    cfg: ServeSessionConfig,
    clock: Arc<dyn AuditClock>,
    pf_checker: Arc<dyn PfChecker>,
    process_source: Arc<dyn ProcessSnapshotSource>,
    exit_waiter: Arc<dyn ProcExitWaiter>,
    managed: Option<Arc<ManagedCoreController>>,
    santa_rx: Option<watch::Receiver<Option<Value>>>,
    updates_rx: Option<watch::Receiver<Option<Value>>>,
) -> Result<ServeSessionOutcome, HelperCliError> {
    run_serve_session_with_hooks(
        stream,
        cfg,
        clock,
        pf_checker,
        process_source,
        exit_waiter,
        managed,
        None,
        santa_rx,
        updates_rx,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_serve_session_with_hooks(
    mut stream: TokioUnixStream,
    cfg: ServeSessionConfig,
    clock: Arc<dyn AuditClock>,
    pf_checker: Arc<dyn PfChecker>,
    process_source: Arc<dyn ProcessSnapshotSource>,
    exit_waiter: Arc<dyn ProcExitWaiter>,
    managed: Option<Arc<ManagedCoreController>>,
    gateway_listener_checker: Option<Arc<dyn GatewayListenerChecker>>,
    santa_rx: Option<watch::Receiver<Option<Value>>>,
    updates_rx: Option<watch::Receiver<Option<Value>>>,
    mut ready_fd: Option<OwnedFd>,
) -> Result<ServeSessionOutcome, HelperCliError> {
    // 1. Handshake: send `0x01 Hello` -> read & validate `0x02 HelloAck`.
    let handshake_res: Result<(), HelperCliError> = async {
        let hello = HelperMessage::Hello(HelloPayload {
            protocol: IPC_PROTOCOL_VERSION,
            helper_pid: unsafe { libc::getpid() } as u32,
            mode: cfg.mode,
            pf_baseline: cfg.pf_baseline.clone(),
            mihomo_sha256: cfg.mihomo_sha256.clone(),
        });
        let hello_wire = hello.encode_json_frame().map_err(|e| {
            HelperCliError::new(e.code(), format!("failed encoding Hello frame: {e}"))
        })?;
        tokio::time::timeout(FRAME_WRITE_TIMEOUT, stream.write_all(&hello_wire))
            .await
            .map_err(|_| HelperCliError::new("E_IPC_TIMEOUT", "Hello frame write timed out"))?
            .map_err(|e| HelperCliError::new("E_IPC_IO", format!("Hello write failed: {e}")))?;

        let ack_raw = config::read_frame_async_timeout(&mut stream)
            .await
            .map_err(|e| HelperCliError::new(e.code(), format!("HelloAck read failed: {e}")))?;
        let ack = match HelperMessage::decode_raw_frame(&ack_raw) {
            Ok(HelperMessage::HelloAck(ack)) => ack,
            Ok(other) => {
                return Err(HelperCliError::new(
                    "E_HANDSHAKE",
                    format!(
                        "expected 0x02 HelloAck, received 0x{:02x}",
                        other.frame_kind() as u8
                    ),
                ));
            }
            Err(e) => {
                return Err(HelperCliError::new(
                    e.code(),
                    format!("HelloAck decode failed: {e}"),
                ));
            }
        };

        if ack.protocol != IPC_PROTOCOL_VERSION {
            return Err(HelperCliError::new(
                "E_HANDSHAKE",
                format!("HelloAck protocol mismatch: {}", ack.protocol),
            ));
        }
        if ack.gateway_pid != cfg.pinned_gateway.pid {
            return Err(HelperCliError::new(
                "E_HANDSHAKE",
                format!(
                    "HelloAck gateway_pid {} != pinned {}",
                    ack.gateway_pid, cfg.pinned_gateway.pid
                ),
            ));
        }
        if ack.gateway_port != cfg.app_port {
            return Err(HelperCliError::new(
                "E_HANDSHAKE",
                format!(
                    "HelloAck gateway_port {} != expected {}",
                    ack.gateway_port, cfg.app_port
                ),
            ));
        }
        if ack.mode != cfg.mode {
            return Err(HelperCliError::new(
                "ERR_MODE_MISMATCH",
                format!(
                    "HelloAck mode {} != helper mode {}",
                    ack.mode.as_str(),
                    cfg.mode.as_str()
                ),
            ));
        }
        Ok(())
    }
    .await;

    if let Err(err) = handshake_res {
        if let Some(rfd) = ready_fd.take() {
            write_ready_fd_and_close(rfd, err.message.as_bytes());
        }
        return Err(err);
    }

    // Notify `cm-helper prepare` (if waiting on `--ready-fd`) that `P_serve`
    // itself completed rendezvous connect + bidirectional `Hello`/`HelloAck`!
    if let Some(rfd) = ready_fd.take() {
        write_ready_fd_and_close(rfd, b"ok\n");
    }

    // 2. Construct decoupled prioritized outbound channel & shutdown coordinator.
    let (hb_tx, rpc_tx, mut outbound_rx) = audit::outbound_priority_channel::<OutboundRpcFrame>(
        DEFAULT_HEARTBEAT_QUEUE_CAPACITY,
        DEFAULT_RPC_QUEUE_CAPACITY,
    );
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (audit_trigger_tx, audit_trigger_rx) = mpsc::channel::<()>(8);

    if let Some(ref m) = managed {
        m.set_audit_trigger(audit_trigger_tx.clone());
    }

    let audit_mode = match cfg.mode {
        HelperMode::External => AuditMode::External,
        HelperMode::Managed => AuditMode::Managed,
    };
    let expected_gid = cfg
        .uid
        .checked_add(pf::PROTECTED_GID_OFFSET)
        .ok_or_else(|| HelperCliError::new("E_INVALID_UID", "protected gid overflow"))?;
    let actor_cfg = AuditActorConfig {
        expected_uid: cfg.uid,
        expected_gid,
        mode: audit_mode,
        interval_ns: cfg.audit_interval_ns,
        exit_wait_limit_ns: cfg.exit_wait_limit_ns,
        recheck_limit_ns: cfg.recheck_limit_ns,
    };

    let mihomo_auditor: Option<Arc<dyn MihomoAuditor>> = match (cfg.mode, &managed) {
        (HelperMode::Managed, Some(m)) => {
            Some(Arc::new(ManagedAuditBridge(Arc::clone(m))) as Arc<dyn MihomoAuditor>)
        }
        _ => None,
    };

    let mut actor = AuditActor::new(
        actor_cfg,
        Arc::clone(&clock),
        Arc::clone(&pf_checker),
        Arc::clone(&process_source),
        Arc::clone(&exit_waiter),
        mihomo_auditor,
        hb_tx.clone(),
        shutdown_tx.subscribe(),
    )
    .with_auxiliary_feeds(santa_rx, updates_rx)
    .with_trigger(audit_trigger_rx);
    if let Some(gw_checker) = gateway_listener_checker {
        actor = actor.with_gateway_listener_checker(gw_checker);
    }

    let (mut read_half, mut write_half) = stream.into_split();

    // 3. Spawn decoupled AuditActor task (750ms CLOCK_MONOTONIC loop).
    let audit_task = tokio::spawn(async move {
        actor.run().await;
    });

    // 4. Spawn strictly prioritized socket writer task (Heartbeat strictly > Response).
    let writer_shutdown_tx = shutdown_tx.clone();
    let writer_task = tokio::spawn(async move {
        let mut heartbeats_written: u64 = 0;
        while let Some(item) = outbound_rx.recv().await {
            match item {
                OutboundItem::Heartbeat(hb) => {
                    let wire = match HelperMessage::Heartbeat(audit_hb_to_wire(&hb))
                        .encode_json_frame()
                    {
                        Ok(bytes) => bytes,
                        Err(_) => continue,
                    };
                    if tokio::time::timeout(FRAME_WRITE_TIMEOUT, write_half.write_all(&wire))
                        .await
                        .map_or(true, |r| r.is_err())
                    {
                        let _ = writer_shutdown_tx.send(true);
                        break;
                    }
                    heartbeats_written = heartbeats_written.saturating_add(1);
                }
                OutboundItem::Rpc(rpc_item) => {
                    let req_id = rpc_item.response.req_id;
                    let mut wire = match HelperMessage::Response(rpc_item.response)
                        .encode_json_frame()
                    {
                        Ok(bytes) => bytes,
                        Err(_) => {
                            // Never silently drop an RPC reply on FrameTooLarge: emit a compact
                            // bounded error frame so the caller does not stall until timeout.
                            match HelperMessage::Response(rpc_err(
                                req_id,
                                "E_RESPONSE_TOO_LARGE",
                                "RPC response exceeded IPC frame limit",
                            ))
                            .encode_json_frame()
                            {
                                Ok(fallback) => fallback,
                                Err(_) => continue,
                            }
                        }
                    };
                    let write_res =
                        tokio::time::timeout(FRAME_WRITE_TIMEOUT, write_half.write_all(&wire))
                            .await;
                    wire.fill(0);
                    std::hint::black_box(wire.as_mut_slice());
                    if write_res.map_or(true, |r| r.is_err()) {
                        let _ = writer_shutdown_tx.send(true);
                        break;
                    }
                    if let Some(ack_tx) = rpc_item.on_sent {
                        let _ = ack_tx.send(());
                    }
                }
            }
        }
        heartbeats_written
    });

    // 5. Spawn gateway exit watcher (`kqueue(EVFILT_PROC | NOTE_EXIT)`) if enabled.
    let gateway_exited_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gateway_watch_task = if cfg.watch_gateway_exit {
        let gw = cfg.pinned_gateway.clone();
        let flag = Arc::clone(&gateway_exited_flag);
        let stx = shutdown_tx.clone();
        let mut srx = shutdown_tx.subscribe();
        Some(tokio::spawn(async move {
            let outcome = tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut srx) => None,
                res = audit::watch_gateway_exit_pinned(
                    gw.pid,
                    gw.uid,
                    gw.gid,
                    gw.birth_us,
                    Some(&gw.path),
                ) => Some(res),
            };
            if outcome.is_some() {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = stx.send(true);
            }
        }))
    } else {
        None
    };

    // 6. Optional root-only `admin.sock` in production Managed mode (§3.4).
    let admin_sock_task = if cfg.mode == HelperMode::Managed {
        if let Some(ref m) = managed {
            if let Some(ref self_path) = m.cfg.admin_sock_self_path {
                Some(spawn_admin_sock_server(
                    m.cfg.runtime_dir_config.runtime_path(),
                    self_path.clone(),
                    Arc::clone(m),
                    shutdown_tx.subscribe(),
                ))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    // 7. Multiplexed inbound RPC reader & dispatcher loop.
    let mut clean_shutdown = false;
    let mut rpcs_handled: u64 = 0;

    loop {
        // Wait indefinitely while idle (cancellable by shutdown), then enforce
        // strict 2.0s mid-frame timeout + 8 KiB chunked OOM-safe read once the
        // first byte of a frame arrives.
        let mut first_byte = [0u8; 1];
        let got_first = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            res = read_half.read(&mut first_byte) => match res {
                Ok(0) => break, // Clean EOF from gateway.
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            },
        };
        if got_first == 0 {
            break;
        }

        let mut chained = tokio::io::AsyncReadExt::chain(&first_byte[..], &mut read_half);
        let raw_frame: RawFrame = match config::read_frame_async_timeout(&mut chained).await {
            Ok(frame) => frame,
            Err(err) => {
                // Frame framing violation / timeout -> fail closed & terminate session.
                let _ = send_rpc_response(
                    &rpc_tx,
                    rpc_err(0, err.code(), format!("frame read rejected: {err}")),
                )
                .await;
                break;
            }
        };

        // External mode NEVER parses or touches Mihomo config bytes or control RPCs (§3.4).
        if cfg.mode == HelperMode::External
            && matches!(
                raw_frame.kind,
                FrameKind::ApplyManagedConfigBytes
                    | FrameKind::StopManagedCore
                    | FrameKind::GetConfigs
                    | FrameKind::GetProxies
                    | FrameKind::ProxySelect
                    | FrameKind::DelayProbe
            )
        {
            rpcs_handled = rpcs_handled.saturating_add(1);
            let req_id = extract_best_effort_req_id(&raw_frame);
            let _ = send_rpc_response(
                &rpc_tx,
                rpc_err(
                    req_id,
                    "ERR_MODE_MISMATCH",
                    "managed Mihomo RPC is forbidden in external mode",
                ),
            )
            .await;
            continue;
        }

        let msg = match HelperMessage::decode_raw_frame(&raw_frame) {
            Ok(m) => m,
            Err(err) => {
                let req_id = extract_best_effort_req_id(&raw_frame);
                let _ = send_rpc_response(
                    &rpc_tx,
                    rpc_err(req_id, err.code(), format!("frame decode rejected: {err}")),
                )
                .await;
                continue;
            }
        };

        rpcs_handled = rpcs_handled.saturating_add(1);

        match msg {
            HelperMessage::Hello(_)
            | HelperMessage::HelloAck(_)
            | HelperMessage::Heartbeat(_)
            | HelperMessage::Response(_) => {
                let _ = send_rpc_response(
                    &rpc_tx,
                    rpc_err(
                        0,
                        "E_UNEXPECTED_FRAME",
                        format!(
                            "unexpected inbound frame kind 0x{:02x}",
                            msg.frame_kind() as u8
                        ),
                    ),
                )
                .await;
                break;
            }

            // 0x10 requires a fresh isolation check, even before the first core starts.
            HelperMessage::ApplyManagedConfigBytes { meta, config } => {
                let req_id = meta.request_id;
                if cfg.mode != HelperMode::Managed {
                    let _ = send_rpc_response(
                        &rpc_tx,
                        rpc_err(
                            req_id,
                            "ERR_MODE_MISMATCH",
                            "ApplyManagedConfigBytes is forbidden in external mode",
                        ),
                    )
                    .await;
                    continue;
                }
                let Some(m) = managed.clone() else {
                    let _ = send_rpc_response(
                        &rpc_tx,
                        rpc_err(req_id, "E_NO_MANAGED_CORE", "managed controller unavailable"),
                    )
                    .await;
                    continue;
                };
                let hb_latest_rx = hb_tx.subscribe_latest();
                let tx = rpc_tx.clone();
                let audit_clock = Arc::clone(&clock);
                tokio::spawn(async move {
                    let ready = wait_for_latest_heartbeat(hb_latest_rx, Duration::from_secs(1))
                        .await
                        .is_some_and(|hb| hb.allows_config_at(audit_clock.now_ns()));
                    if !ready {
                        let _ = send_rpc_response(
                            &tx,
                            rpc_err(
                                req_id,
                                "E_PF_NOT_OK",
                                "refusing ApplyManagedConfigBytes without a fresh, clean isolation audit",
                            ),
                        )
                        .await;
                        return;
                    }
                    let resp = match m.apply_managed_config(config).await {
                        Ok(data) => rpc_ok(req_id, data),
                        Err((code, msg)) => rpc_err(req_id, code, msg),
                    };
                    let _ = send_rpc_response(&tx, resp).await;
                });
            }

            // 0x11 StopManagedCore (Managed mode only)
            HelperMessage::StopManagedCore(p) => {
                let req_id = p.request_id;
                if cfg.mode != HelperMode::Managed {
                    let _ = send_rpc_response(
                        &rpc_tx,
                        rpc_err(
                            req_id,
                            "ERR_MODE_MISMATCH",
                            "StopManagedCore is forbidden in external mode",
                        ),
                    )
                    .await;
                    continue;
                }
                let Some(m) = managed.clone() else {
                    let _ = send_rpc_response(
                        &rpc_tx,
                        rpc_err(req_id, "E_NO_MANAGED_CORE", "managed controller unavailable"),
                    )
                    .await;
                    continue;
                };
                let tx = rpc_tx.clone();
                tokio::spawn(async move {
                    let resp = match m.stop_managed_core().await {
                        Ok(data) => rpc_ok(req_id, data),
                        Err((code, msg)) => rpc_err(req_id, code, msg),
                    };
                    let _ = send_rpc_response(&tx, resp).await;
                });
            }

            // 0x12 GetConfigs (Managed mode only)
            HelperMessage::GetConfigs(p) => {
                let req_id = p.req_id;
                if cfg.mode != HelperMode::Managed {
                    let _ = send_rpc_response(
                        &rpc_tx,
                        rpc_err(
                            req_id,
                            "ERR_MODE_MISMATCH",
                            "GetConfigs is forbidden in external mode",
                        ),
                    )
                    .await;
                    continue;
                }
                let Some(m) = managed.clone() else {
                    let _ = send_rpc_response(
                        &rpc_tx,
                        rpc_err(req_id, "E_NO_MANAGED_CORE", "managed controller unavailable"),
                    )
                    .await;
                    continue;
                };
                let tx = rpc_tx.clone();
                tokio::spawn(async move {
                    let resp = match m.get_configs().await {
                        Ok(data) => rpc_ok(req_id, data),
                        Err((code, msg)) => rpc_err(req_id, code, msg),
                    };
                    let _ = send_rpc_response(&tx, resp).await;
                });
            }

            // 0x13 GetProxies (Managed mode only)
            HelperMessage::GetProxies(p) => {
                let req_id = p.req_id;
                if cfg.mode != HelperMode::Managed {
                    let _ = send_rpc_response(
                        &rpc_tx,
                        rpc_err(
                            req_id,
                            "ERR_MODE_MISMATCH",
                            "GetProxies is forbidden in external mode",
                        ),
                    )
                    .await;
                    continue;
                }
                let Some(m) = managed.clone() else {
                    let _ = send_rpc_response(
                        &rpc_tx,
                        rpc_err(req_id, "E_NO_MANAGED_CORE", "managed controller unavailable"),
                    )
                    .await;
                    continue;
                };
                let tx = rpc_tx.clone();
                tokio::spawn(async move {
                    let resp = match m.get_proxies().await {
                        Ok(data) => rpc_ok(req_id, data),
                        Err((code, msg)) => rpc_err(req_id, code, msg),
                    };
                    let _ = send_rpc_response(&tx, resp).await;
                });
            }

            // 0x14 ProxySelect (Managed mode only)
            HelperMessage::ProxySelect(p) => {
                let req_id = p.req_id;
                if cfg.mode != HelperMode::Managed {
                    let _ = send_rpc_response(
                        &rpc_tx,
                        rpc_err(
                            req_id,
                            "ERR_MODE_MISMATCH",
                            "ProxySelect is forbidden in external mode",
                        ),
                    )
                    .await;
                    continue;
                }
                let Some(m) = managed.clone() else {
                    let _ = send_rpc_response(
                        &rpc_tx,
                        rpc_err(req_id, "E_NO_MANAGED_CORE", "managed controller unavailable"),
                    )
                    .await;
                    continue;
                };
                let tx = rpc_tx.clone();
                tokio::spawn(async move {
                    let resp = match m.select_proxy(&p.group, &p.member).await {
                        Ok(data) => rpc_ok(req_id, data),
                        Err((code, msg)) => rpc_err(req_id, code, msg),
                    };
                    let _ = send_rpc_response(&tx, resp).await;
                });
            }

            // 0x15 DelayProbe (Managed mode only; strictly decoupled async task!)
            HelperMessage::DelayProbe(p) => {
                let req_id = p.req_id;
                if cfg.mode != HelperMode::Managed {
                    let _ = send_rpc_response(
                        &rpc_tx,
                        rpc_err(
                            req_id,
                            "ERR_MODE_MISMATCH",
                            "DelayProbe is forbidden in external mode",
                        ),
                    )
                    .await;
                    continue;
                }
                let Some(m) = managed.clone() else {
                    let _ = send_rpc_response(
                        &rpc_tx,
                        rpc_err(req_id, "E_NO_MANAGED_CORE", "managed controller unavailable"),
                    )
                    .await;
                    continue;
                };
                let tx = rpc_tx.clone();
                tokio::spawn(async move {
                    let resp = match m.probe_leaf_delay(&p).await {
                        Ok(data) => rpc_ok(req_id, data),
                        Err((code, msg)) => rpc_err(req_id, code, msg),
                    };
                    let _ = send_rpc_response(&tx, resp).await;
                });
            }

            // 0x16 Shutdown (Stops Mihomo + cleans runtime dir; PRESERVES PF anchor!)
            HelperMessage::Shutdown(p) => {
                clean_shutdown = true;
                let (ack_tx, ack_rx) = oneshot::channel();
                let _ = rpc_tx
                    .send(OutboundRpcFrame {
                        response: rpc_ok(p.req_id, json!({ "shutting_down": true })),
                        on_sent: Some(ack_tx),
                    })
                    .await;
                let _ = tokio::time::timeout(FRAME_WRITE_TIMEOUT, ack_rx).await;
                let _ = shutdown_tx.send(true);
                break;
            }

            // 0x17 QueryAuditSample (O(1) snapshot from AuditActor's watch channel)
            HelperMessage::QueryAuditSample(p) => {
                let req_id = p.request_id;
                let rx = hb_tx.subscribe_latest();
                let tx = rpc_tx.clone();
                tokio::spawn(async move {
                    let resp = match wait_for_latest_heartbeat(rx, Duration::from_secs(1)).await {
                        Some(hb) => rpc_ok(
                            req_id,
                            json!({
                                "ok": hb.ok,
                                "seq": hb.seq,
                                "checked_monotonic_ns": hb.checked_monotonic_ns,
                                "checked_monotonic_secs": hb.checked_monotonic_secs(),
                                "pf_ok": hb.pf_ok,
                                "process_count": hb.process_count,
                                "recheck_ps": hb.recheck_ps,
                                "santa": hb.santa,
                                "updates": hb.updates,
                                "reason": hb.reason,
                                "mihomo": hb.mihomo,
                            }),
                        ),
                        None => rpc_err(
                            req_id,
                            "E_AUDIT_UNAVAILABLE",
                            "no audit sample has been produced yet",
                        ),
                    };
                    let _ = send_rpc_response(&tx, resp).await;
                });
            }

            // 0x18 VerifyFirewallBaseline (M1 hashes + M3 app_port/expected_mode)
            HelperMessage::VerifyFirewallBaseline(p) => {
                let req_id = p.request_id;
                let pf = Arc::clone(&pf_checker);
                let baseline = cfg.pf_baseline.clone();
                let expected_port = cfg.app_port;
                let expected_mode = cfg.mode;
                let tx = rpc_tx.clone();
                tokio::spawn(async move {
                    let resp = handle_verify_firewall_baseline(
                        req_id,
                        &p,
                        pf.as_ref(),
                        &baseline,
                        expected_port,
                        expected_mode,
                    )
                    .await;
                    let _ = send_rpc_response(&tx, resp).await;
                });
            }
        }
    }

    // 8. Coordinated teardown: stop AuditActor, writer, watcher, and managed core.
    let _ = shutdown_tx.send(true);
    drop(rpc_tx);
    drop(hb_tx);

    let _ = tokio::time::timeout(Duration::from_secs(2), audit_task).await;
    let heartbeats_written = tokio::time::timeout(Duration::from_secs(2), writer_task)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    if let Some(h) = gateway_watch_task {
        h.abort();
    }
    if let Some(h) = admin_sock_task {
        h.abort();
    }
    if let Some(m) = managed {
        m.shutdown_and_cleanup().await;
    }

    Ok(ServeSessionOutcome {
        clean_shutdown,
        gateway_exited: gateway_exited_flag.load(std::sync::atomic::Ordering::SeqCst),
        heartbeats_written,
        rpcs_handled,
    })
}

async fn send_rpc_response(
    tx: &RpcOutboundSender<OutboundRpcFrame>,
    response: RpcResponsePayload,
) -> Result<(), ()> {
    tx.send(OutboundRpcFrame {
        response,
        on_sent: None,
    })
    .await
    .map_err(|_| ())
}

async fn wait_for_latest_heartbeat(
    mut rx: watch::Receiver<Option<AuditHeartbeat>>,
    budget: Duration,
) -> Option<AuditHeartbeat> {
    if let Some(hb) = rx.borrow().clone() {
        return Some(hb);
    }
    let _ = tokio::time::timeout(budget, rx.changed()).await;
    rx.borrow().clone()
}

async fn handle_verify_firewall_baseline(
    req_id: u64,
    p: &VerifyFirewallBaselinePayload,
    pf_checker: &dyn PfChecker,
    baseline: &PfBaseline,
    session_app_port: u16,
    session_mode: HelperMode,
) -> RpcResponsePayload {
    if let Some(port) = p.app_port {
        if port != session_app_port {
            return rpc_ok(
                req_id,
                json!({
                    "ok": false,
                    "parent_sha256": baseline[0],
                    "anchor_sha256": baseline[1],
                    "app_port": session_app_port,
                    "mode": session_mode.as_str(),
                    "reason": format!("app_port mismatch: requested {port}, active {session_app_port}"),
                }),
            );
        }
    }
    if let Some(exp_mode) = p.expected_mode {
        if exp_mode != session_mode {
            return rpc_ok(
                req_id,
                json!({
                    "ok": false,
                    "parent_sha256": baseline[0],
                    "anchor_sha256": baseline[1],
                    "app_port": session_app_port,
                    "mode": session_mode.as_str(),
                    "reason": format!(
                        "mode mismatch: requested {}, active {}",
                        exp_mode.as_str(),
                        session_mode.as_str()
                    ),
                }),
            );
        }
    }
    if let (Some(ref exp_parent), Some(ref exp_anchor)) =
        (&p.expected_parent_sha256, &p.expected_anchor_sha256)
    {
        if !config::ct_eq_slices(exp_parent.as_bytes(), baseline[0].as_bytes())
            || !config::ct_eq_slices(exp_anchor.as_bytes(), baseline[1].as_bytes())
        {
            return rpc_ok(
                req_id,
                json!({
                    "ok": false,
                    "parent_sha256": baseline[0],
                    "anchor_sha256": baseline[1],
                    "app_port": session_app_port,
                    "mode": session_mode.as_str(),
                    "reason": "expected PF baseline digest does not match active helper baseline",
                }),
            );
        }
    }

    match pf_checker.verify_pf().await {
        Ok(()) => rpc_ok(
            req_id,
            json!({
                "ok": true,
                "parent_sha256": baseline[0],
                "anchor_sha256": baseline[1],
                "app_port": session_app_port,
                "mode": session_mode.as_str(),
            }),
        ),
        Err(err) => rpc_ok(
            req_id,
            json!({
                "ok": false,
                "parent_sha256": baseline[0],
                "anchor_sha256": baseline[1],
                "app_port": session_app_port,
                "mode": session_mode.as_str(),
                "reason": err.to_string(),
            }),
        ),
    }
}

fn extract_best_effort_req_id(raw: &RawFrame) -> u64 {
    let slice: &[u8] = if raw.kind == FrameKind::ApplyManagedConfigBytes {
        if raw.payload.len() >= 2 {
            let meta_len = u16::from_be_bytes([raw.payload[0], raw.payload[1]]) as usize;
            let end = 2usize.saturating_add(meta_len);
            if meta_len > 0 && meta_len <= MAX_CMD_FRAME && end <= raw.payload.len() {
                &raw.payload[2..end]
            } else {
                return 0;
            }
        } else {
            return 0;
        }
    } else if raw.payload.len() <= MAX_CMD_FRAME {
        &raw.payload
    } else {
        return 0;
    };

    serde_json::from_slice::<Value>(slice)
        .ok()
        .and_then(|v| {
            v.get("req_id")
                .or_else(|| v.get("request_id"))
                .and_then(Value::as_u64)
        })
        .unwrap_or(0)
}

// ===========================================================================
// Privileged Subcommand Helpers (`_probe`, `_exec`, `_vpn`, `_code`, `_smoke`,
// `prepare`, `launch`, `selftest`, `verify`, `serve`)
// ===========================================================================

fn launchctl_asuser_command(
    self_exe: &Path,
    uid: u32,
    subcommand: &str,
    gid: u32,
    port: u16,
    extra_args: &[String],
) -> Command {
    let mut cmd = Command::new("/bin/launchctl");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .arg("asuser")
        .arg(uid.to_string())
        .arg(self_exe)
        .arg(subcommand)
        .arg("--uid")
        .arg(uid.to_string())
        .arg("--gid")
        .arg(gid.to_string())
        .arg("--port")
        .arg(port.to_string())
        .args(extra_args);
    cmd
}

fn run_asuser_json_child(
    self_exe: &Path,
    uid: u32,
    subcommand: &str,
    gid: u32,
    port: u16,
    extra_args: &[String],
    stdin_payload: Option<&Value>,
    timeout_secs: u64,
) -> Result<Value, HelperCliError> {
    let mut cmd = launchctl_asuser_command(self_exe, uid, subcommand, gid, port, extra_args);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        HelperCliError::new(
            "E_CHILD_SPAWN",
            format!("failed spawning `{subcommand}` via launchctl asuser: {e}"),
        )
    })?;

    if let Some(payload) = stdin_payload {
        if let Some(mut stdin) = child.stdin.take() {
            let mut bytes = serde_json::to_vec(payload)
                .map_err(|e| HelperCliError::new("E_SERIALIZE", e.to_string()))?;
            let _ = stdin.write_all(&bytes);
            bytes.fill(0);
        }
    } else {
        drop(child.stdin.take());
    }

    let deadline_ns = ffi::monotonic_now_ns().saturating_add(timeout_secs * NS_PER_SEC);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if ffi::monotonic_now_ns() >= deadline_ns {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(HelperCliError::new(
                        "E_CHILD_TIMEOUT",
                        format!("child subcommand `{subcommand}` timed out after {timeout_secs}s"),
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(HelperCliError::new("E_CHILD_WAIT", e.to_string()));
            }
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|e| HelperCliError::new("E_CHILD_WAIT", e.to_string()))?;
    let parsed: Value = serde_json::from_slice(&output.stdout).map_err(|_| {
        let stderr_tail: String = String::from_utf8_lossy(&output.stderr)
            .chars()
            .rev()
            .take(300)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        HelperCliError::new(
            "E_CHILD_OUTPUT",
            format!("`{subcommand}` produced invalid JSON: {stderr_tail}"),
        )
    })?;

    if !output.status.success() || parsed.get("ok").and_then(Value::as_bool) != Some(true) {
        let msg = parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("child check failed")
            .to_owned();
        if let Some(vpn) = parsed.get("vpn").cloned() {
            return Err(HelperCliError::with_vpn("E_VPN_PREFLIGHT", msg, vpn));
        }
        return Err(HelperCliError::new("E_CHILD_FAILED", msg));
    }
    Ok(parsed)
}

fn can_connect_tcp(addr: SocketAddr, timeout: Duration) -> bool {
    TcpStream::connect_timeout(&addr, timeout).is_ok()
}

/// RAII per-thread credential guard (`pthread_setugid_np`) used when root needs
/// to probe `127.0.0.1:17893` under the target user's UID so Managed PF Rule 4
/// (`user <uid>`) permits liveness probing without silently skipping
/// `proxy_port_17893_bypass`. Restores `KAUTH_UID_NONE` / `KAUTH_GID_NONE` on drop.
struct ThreadUgidGuard {
    active: bool,
}

impl ThreadUgidGuard {
    fn enter(uid: u32, gid: u32) -> io::Result<Self> {
        // SAFETY: Darwin per-thread credential override for root callers.
        if unsafe { pthread_setugid_np(uid, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { active: true })
    }
}

impl Drop for ThreadUgidGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: Restores process credentials on this thread (`KAUTH_UID_NONE`).
            let _ = unsafe { pthread_setugid_np(KAUTH_UID_NONE, KAUTH_GID_NONE) };
            self.active = false;
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeStdinPayload {
    expect_gate: bool,
    #[serde(default)]
    echo: bool,
    blocked: Vec<(String, String, u16)>,
    udp4: u16,
    udp6: u16,
}

fn check_filter_live(
    self_exe: &Path,
    account: &PasswdAccount,
    gid: u32,
    port: u16,
    blocked_port: u16,
    expect_gate: bool,
    echo: bool,
    internet: bool,
) -> Result<Value, HelperCliError> {
    let blocked_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, blocked_port));
    if !can_connect_tcp(blocked_v4, Duration::from_millis(500)) {
        return Err(HelperCliError::new(
            "E_PROBE_BASELINE",
            "control blocked_port is unreachable; cannot verify PF effectiveness",
        ));
    }

    let ipv6_listener = TcpListener::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
        .map_err(|e| HelperCliError::new("E_PROBE_BASELINE", format!("bind ::1 failed: {e}")))?;
    let ipv6_port = ipv6_listener
        .local_addr()
        .map_err(|e| HelperCliError::new("E_PROBE_BASELINE", e.to_string()))?
        .port();
    let ipv6_addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, ipv6_port, 0, 0));
    if !can_connect_tcp(ipv6_addr, Duration::from_millis(500)) {
        return Err(HelperCliError::new(
            "E_PROBE_BASELINE",
            "IPv6 control port unreachable",
        ));
    }

    let udp4_recv = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| HelperCliError::new("E_PROBE_BASELINE", e.to_string()))?;
    let udp4_port = udp4_recv
        .local_addr()
        .map_err(|e| HelperCliError::new("E_PROBE_BASELINE", e.to_string()))?
        .port();
    let _ = udp4_recv.set_read_timeout(Some(Duration::from_millis(300)));
    {
        let sender = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| HelperCliError::new("E_PROBE_BASELINE", e.to_string()))?;
        let _ = sender.send_to(b"baseline", SocketAddrV4::new(Ipv4Addr::LOCALHOST, udp4_port));
        let mut buf = [0u8; 32];
        let (n, _) = udp4_recv.recv_from(&mut buf).map_err(|_| {
            HelperCliError::new("E_PROBE_BASELINE", "UDP IPv4 baseline check failed")
        })?;
        if &buf[..n] != b"baseline" {
            return Err(HelperCliError::new(
                "E_PROBE_BASELINE",
                "UDP IPv4 baseline payload mismatch",
            ));
        }
    }

    let udp6_recv = UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
        .map_err(|e| HelperCliError::new("E_PROBE_BASELINE", e.to_string()))?;
    let udp6_port = udp6_recv
        .local_addr()
        .map_err(|e| HelperCliError::new("E_PROBE_BASELINE", e.to_string()))?
        .port();
    let _ = udp6_recv.set_read_timeout(Some(Duration::from_millis(300)));
    {
        let sender = UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
            .map_err(|e| HelperCliError::new("E_PROBE_BASELINE", e.to_string()))?;
        let _ = sender.send_to(
            b"baseline",
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, udp6_port, 0, 0),
        );
        let mut buf = [0u8; 32];
        let (n, _) = udp6_recv.recv_from(&mut buf).map_err(|_| {
            HelperCliError::new("E_PROBE_BASELINE", "UDP IPv6 baseline check failed")
        })?;
        if &buf[..n] != b"baseline" {
            return Err(HelperCliError::new(
                "E_PROBE_BASELINE",
                "UDP IPv6 baseline payload mismatch",
            ));
        }
    }

    let mut blocked: Vec<(String, String, u16)> = vec![
        ("other_local_tcp".to_owned(), "127.0.0.1".to_owned(), blocked_port),
        ("ipv6_tcp".to_owned(), "::1".to_owned(), ipv6_port),
    ];
    for core_port in [pf::EXTERNAL_UPSTREAM_PORT, pf::MANAGED_UPSTREAM_PORT] {
        if port == core_port {
            continue;
        }
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, core_port));
        let _ugid_guard = if core_port == pf::MANAGED_UPSTREAM_PORT
            && unsafe { libc::geteuid() } == 0
        {
            ThreadUgidGuard::enter(account.uid, account.gid).ok()
        } else {
            None
        };
        if can_connect_tcp(addr, Duration::from_millis(200)) {
            blocked.push((
                format!("proxy_port_{core_port}_bypass"),
                "127.0.0.1".to_owned(),
                core_port,
            ));
        }
    }
    if internet {
        let cf = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443));
        if can_connect_tcp(cf, Duration::from_millis(500)) {
            blocked.push(("external_tcp".to_owned(), "1.1.1.1".to_owned(), 443));
        }
    }

    let payload = json!({
        "expect_gate": expect_gate,
        "echo": echo,
        "blocked": blocked,
        "udp4": udp4_port,
        "udp6": udp6_port,
    });
    let mut result = run_asuser_json_child(
        self_exe,
        account.uid,
        "_probe",
        gid,
        port,
        &[],
        Some(&payload),
        40,
    )?;

    let mut checks = result
        .get_mut("checks")
        .and_then(Value::as_object_mut)
        .cloned()
        .unwrap_or_default();

    for (label, receiver) in [("udp4_blocked", &udp4_recv), ("udp6_blocked", &udp6_recv)] {
        let mut buf = [0u8; 64];
        match receiver.recv_from(&mut buf) {
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                checks.insert(label.to_owned(), Value::Bool(true));
            }
            Ok(_) => {
                return Err(HelperCliError::new(
                    "E_UDP_LEAK",
                    format!("UDP traffic bypassed PF gateway fence: {label}"),
                ));
            }
            Err(_) => {
                checks.insert(label.to_owned(), Value::Bool(true));
            }
        }
    }

    Ok(Value::Object(checks))
}

/// Internal `_probe` subcommand: drops identity irreversibly, verifies
/// re-escalation denial, gateway/blocked TCP/UDP filtering, and fresh `execve`
/// descendant GID inheritance (zero Python).
fn cmd_probe(
    uid: u32,
    gid: u32,
    port: u16,
    descendant_check_port: Option<u16>,
) -> Result<Value, HelperCliError> {
    if let Some(target_port) = descendant_check_port {
        // Descendant self-check MUST run unprivileged (never root).
        if unsafe { libc::geteuid() } == 0 {
            return Err(HelperCliError::new(
                "E_UNEXPECTED_ROOT",
                "_probe --descendant-check-port refuses to execute as root",
            ));
        }
        let real_gid = unsafe { libc::getgid() };
        let eff_gid = unsafe { libc::getegid() };
        let groups = pf::kernel_groups()
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, target_port));
        let connect_blocked = !can_connect_tcp(addr, Duration::from_millis(500));
        return Ok(json!({
            "ok": true,
            "gid": real_gid,
            "egid": eff_gid,
            "groups": groups,
            "connect_blocked": connect_blocked,
        }));
    }

    require_root_euid("_probe")?;
    let account = lookup_passwd_uid(uid)?;
    pf::validate_gid_for_uid(uid, gid)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

    let mut raw_stdin = Vec::new();
    io::stdin()
        .take((MAX_PROBE_STDIN_BYTES + 1) as u64)
        .read_to_end(&mut raw_stdin)
        .map_err(|e| HelperCliError::new("E_STDIN", format!("failed reading _probe stdin: {e}")))?;
    if raw_stdin.len() > MAX_PROBE_STDIN_BYTES {
        return Err(HelperCliError::new("E_STDIN", "_probe stdin payload too large"));
    }
    let payload: ProbeStdinPayload = serde_json::from_slice(&raw_stdin)
        .map_err(|e| HelperCliError::new("E_STDIN", format!("invalid _probe payload: {e}")))?;

    let self_exe = current_exe_pidpath()?;

    // Irreversible drop to protected (uid, gid).
    pf::drop_identity(uid, gid).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

    let mut checks = serde_json::Map::new();

    // Verify all 4 privilege re-escalation paths fail with EPERM.
    let mut verify_denied = |name: &str, rc: libc::c_int| -> Result<(), HelperCliError> {
        if rc == 0 {
            return Err(HelperCliError::new(
                "E_PRIV_ESCAPE",
                format!("protected process unexpectedly succeeded at {name}"),
            ));
        }
        checks.insert(format!("{name}_denied"), Value::Bool(true));
        Ok(())
    };
    verify_denied("setgid", unsafe { libc::setgid(account.gid) })?;
    verify_denied("setegid", unsafe { libc::setegid(account.gid) })?;
    let pw_gid_arr: [libc::gid_t; 1] = [account.gid];
    verify_denied("setgroups", unsafe {
        libc::setgroups(1, pw_gid_arr.as_ptr())
    })?;
    verify_denied("setuid_root", unsafe { libc::setuid(0) })?;

    let gate_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    checks.insert(
        "gateway_expected".to_owned(),
        Value::Bool(can_connect_tcp(gate_addr, Duration::from_millis(500)) == payload.expect_gate),
    );

    if payload.echo {
        let mut s = TcpStream::connect_timeout(&gate_addr, Duration::from_secs(1))
            .map_err(|e| HelperCliError::new("E_PROBE_ECHO", e.to_string()))?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
        let _ = s.write_all(b"gateway-only");
        let mut buf = [0u8; 12];
        let roundtrip = s.read_exact(&mut buf).is_ok() && &buf == b"gateway-only";
        checks.insert("gateway_roundtrip".to_owned(), Value::Bool(roundtrip));
    }

    for (label, host, endpoint_port) in &payload.blocked {
        let addr: SocketAddr = if host == "::1" {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, *endpoint_port, 0, 0))
        } else if let Ok(v4) = host.parse::<Ipv4Addr>() {
            SocketAddr::V4(SocketAddrV4::new(v4, *endpoint_port))
        } else {
            return Err(HelperCliError::new(
                "E_PROBE_TARGET",
                format!("unsupported blocked probe host {host:?}"),
            ));
        };
        checks.insert(
            label.clone(),
            Value::Bool(!can_connect_tcp(addr, Duration::from_millis(500))),
        );
    }

    // Attempt UDP IPv4/IPv6 bypass packets (PF must drop them).
    if let Ok(s4) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)) {
        let _ = s4.send_to(
            b"cfc-denied",
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, payload.udp4),
        );
    }
    if let Ok(s6) = UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)) {
        let _ = s6.send_to(
            b"cfc-denied",
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, payload.udp6, 0, 0),
        );
    }

    // Verify a freshly exec'd descendant inherits exact GID & remains PF-blocked (zero Python!).
    let blocked_port_for_child = payload
        .blocked
        .first()
        .map(|(_, _, p)| *p)
        .ok_or_else(|| HelperCliError::new("E_PROBE_TARGET", "missing blocked probe target"))?;
    let desc_out = Command::new(&self_exe)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "_probe",
            "--uid",
            &uid.to_string(),
            "--gid",
            &gid.to_string(),
            "--port",
            &port.to_string(),
            "--descendant-check-port",
            &blocked_port_for_child.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| HelperCliError::new("E_DESCENDANT_SPAWN", e.to_string()))?;

    let desc_ok = serde_json::from_slice::<Value>(&desc_out.stdout)
        .ok()
        .map(|v| {
            let rg = v.get("gid").and_then(Value::as_u64) == Some(u64::from(gid));
            let eg = v.get("egid").and_then(Value::as_u64) == Some(u64::from(gid));
            let groups_only_gid = v
                .get("groups")
                .and_then(Value::as_array)
                .map(|arr| {
                    !arr.is_empty()
                        && arr
                            .iter()
                            .all(|g| g.as_u64() == Some(u64::from(gid)))
                })
                .unwrap_or(false);
            let blocked = v
                .get("connect_blocked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            rg && eg && groups_only_gid && blocked
        })
        .unwrap_or(false);

    checks.insert("descendant_inherits_block".to_owned(), Value::Bool(desc_ok));

    let all_pass = checks.values().all(|v| v.as_bool() == Some(true));
    if !all_pass {
        return Err(HelperCliError::new(
            "E_ISOLATION_FAILED",
            format!("network isolation probe failed: {}", Value::Object(checks)),
        ));
    }

    Ok(json!({
        "ok": true,
        "checks": checks,
    }))
}

/// Validate `--binary` path syntax for Chrome launches strictly against the
/// pinned canonical Chrome bundle binary (`pf::CHROME_BINARY_PATH`).
fn validate_chrome_binary_path_arg(
    binary_override: Option<&Path>,
) -> Result<PathBuf, HelperCliError> {
    let expected = PathBuf::from(pf::CHROME_BINARY_PATH);
    if let Some(p) = binary_override {
        if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(HelperCliError::new(
                "E_INVALID_PATH",
                "Chrome --binary must be a clean absolute path",
            ));
        }
        if p != expected {
            return Err(HelperCliError::new(
                "E_INVALID_BINARY",
                "Chrome --binary is restricted strictly to Google Chrome.app",
            ));
        }
    }
    Ok(expected)
}

/// Validate Chrome binary both against the strict allowlist and on-disk
/// `O_NOFOLLOW_ANY` regular-file / non-setuid / canonical invariants.
fn validate_chrome_binary(binary_override: Option<&Path>) -> Result<PathBuf, HelperCliError> {
    let expected = validate_chrome_binary_path_arg(binary_override)?;
    let c_path = cstring_from_path(&expected)?;
    // SAFETY: `O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC` prevents symlink or FIFO tricks.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | O_NOFOLLOW_ANY,
        )
    };
    if raw_fd < 0 {
        let err = io::Error::last_os_error();
        let code = if err.raw_os_error() == Some(libc::ELOOP) {
            "E_SYMLINK_REJECTED"
        } else {
            "E_APP_NOT_FOUND"
        };
        return Err(HelperCliError::new(
            code,
            format!("Chrome binary unavailable or symlinked: {err}"),
        ));
    }
    // SAFETY: Freshly opened FD.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(HelperCliError::new(
            "E_INVALID_BINARY",
            format!("fstat Chrome binary failed: {}", io::Error::last_os_error()),
        ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(HelperCliError::new(
            "E_INVALID_BINARY",
            "Chrome binary must be a regular file",
        ));
    }
    if (st.st_mode & (libc::S_ISUID | libc::S_ISGID)) != 0 {
        return Err(HelperCliError::new(
            "E_INVALID_BINARY",
            "Chrome binary must not have setuid/setgid bits",
        ));
    }
    let canonical = fs::canonicalize(&expected).map_err(|e| {
        HelperCliError::new("E_INVALID_BINARY", format!("Chrome canonicalize failed: {e}"))
    })?;
    if canonical != expected {
        return Err(HelperCliError::new(
            "E_SYMLINK_REJECTED",
            "Chrome binary path resolved through a symlink",
        ));
    }
    Ok(expected)
}

/// Internal `_exec` subcommand: drops identity, validates desktop login session
/// & unlocked keychain, verifies binary (including Anthropic `codesign` & Santa
/// staging for Claude Desktop), marks `status_fd` `FD_CLOEXEC`, and `execve`s
/// the target app.
fn cmd_exec(
    uid: u32,
    gid: u32,
    port: u16,
    target: AppTarget,
    status_fd: RawFd,
    binary_override: Option<PathBuf>,
) -> ! {
    let err_result = (|| -> Result<(), HelperCliError> {
        require_root_euid("_exec")?;
        if status_fd < 3 {
            return Err(HelperCliError::new("E_INVALID_FD", "status-fd must be >= 3"));
        }
        let account = lookup_passwd_uid(uid)?;
        pf::validate_gid_for_uid(uid, gid)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

        pf::drop_identity(uid, gid).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        pf::require_login_session().map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

        let (resolved_binary, desktop_version) = match target {
            AppTarget::Chrome => (Some(validate_chrome_binary(binary_override.as_deref())?), None),
            AppTarget::Claude => {
                let candidates = pf::claude_binary_candidates(&account.home)
                    .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
                let protected_main = santa::santa_root(uid)
                    .map_err(|e| HelperCliError::new("E_SANTA", e.to_string()))?
                    .join("Claude.app/Contents/MacOS/Claude");

                let support = account
                    .home
                    .join("Library/Application Support/ClashForClaude");
                let updates_dir = support.join("DesktopUpdates");
                let managed_desktop = fs::symlink_metadata(updates_dir.join("current")).is_ok()
                    || fs::symlink_metadata(updates_dir.join("pending")).is_ok();

                if let Some(ref p) = binary_override {
                    if !candidates.iter().any(|c| c == p) && p != &protected_main {
                        return Err(HelperCliError::new(
                            "E_INVALID_BINARY",
                            "Claude Desktop --binary is outside approved application paths",
                        ));
                    }
                }

                let installed_candidate = if let Some(p) = binary_override {
                    Some(p)
                } else {
                    candidates.into_iter().find(|p| p.is_file())
                };

                if !santa::is_santa_configured(uid) {
                    if managed_desktop {
                        return Err(HelperCliError::new(
                            "E_SANTA",
                            "受管 Claude Desktop 需要 Santa 启动保护",
                        ));
                    }
                    let bin = installed_candidate.ok_or_else(|| {
                        HelperCliError::new("E_APP_NOT_FOUND", "Claude Desktop binary not found")
                    })?;
                    santa::verify_desktop_binary(&bin)
                        .map_err(|e| HelperCliError::new("E_CODESIGN", e.to_string()))?;
                    (Some(bin), None)
                } else {
                    let (staged, ver) = santa::stage_verified_desktop_with_updates(
                        uid,
                        &support,
                        installed_candidate.as_deref(),
                    )
                    .map_err(|e| HelperCliError::new("E_CODESIGN", e.to_string()))?;
                    (Some(staged), Some(ver))
                }
            }
        };

        let mut spec = pf::app_arguments(
            target,
            &account.home,
            port,
            resolved_binary.as_deref(),
            None,
            env::vars(),
        )
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        pf::apply_user_identity_env(&mut spec.env, &account.home, &account.name)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

        if !spec.binary.is_file() {
            return Err(HelperCliError::new(
                "E_APP_NOT_FOUND",
                format!("application binary not found: {}", spec.binary.display()),
            ));
        }

        let desktop_version = if target == AppTarget::Claude {
            match desktop_version {
                Some(ver) => Some(ver),
                None => {
                    let app_dir = spec
                        .binary
                        .parent()
                        .and_then(Path::parent)
                        .and_then(Path::parent)
                        .ok_or_else(|| {
                            HelperCliError::new(
                                "E_INVALID_BINARY",
                                "Claude Desktop binary layout invalid",
                            )
                        })?;
                    let ver = santa::read_desktop_bundle_version(app_dir)
                        .map_err(|e| HelperCliError::new("E_CODESIGN", e.to_string()))?;
                    Some(ver)
                }
            }
        } else {
            None
        };

        // Redirect stdout & stderr to ~/Library/Application Support/ClashForClaude/applications.log.
        let support = account
            .home
            .join("Library/Application Support/ClashForClaude");
        let _ = fs::create_dir_all(&support);
        let log_path = support.join("applications.log");
        if let Ok(c_log) = cstring_from_path(&log_path) {
            // SAFETY: Open with O_NOFOLLOW | O_CLOEXEC to avoid symlink writes.
            let log_fd = unsafe {
                libc::open(
                    c_log.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if log_fd >= 0 {
                unsafe {
                    let _ = libc::dup2(log_fd, 1);
                    let _ = libc::dup2(log_fd, 2);
                    libc::close(log_fd);
                }
            }
        }

        let _ = env::set_current_dir(&account.home);

        if let Some(ref ver) = desktop_version {
            let line = format!("desktop={ver}\n");
            let bytes = line.as_bytes();
            let mut written = 0usize;
            while written < bytes.len() {
                let rc = unsafe {
                    libc::write(
                        status_fd,
                        bytes[written..].as_ptr().cast::<libc::c_void>(),
                        bytes.len() - written,
                    )
                };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(HelperCliError::new(
                        "E_EXEC_STATUS",
                        format!("failed writing desktop version to status_fd: {err}"),
                    ));
                }
                written += rc as usize;
            }
        }

        // Set FD_CLOEXEC on status_fd so EOF proves `execve` succeeded.
        unsafe {
            let flags = libc::fcntl(status_fd, libc::F_GETFD);
            if flags >= 0 {
                let _ = libc::fcntl(status_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }

        let err = Command::new(&spec.binary)
            .args(&spec.args)
            .env_clear()
            .envs(&spec.env)
            .exec();
        Err(HelperCliError::new(
            "E_EXEC_FAILED",
            format!("execve failed: {err}"),
        ))
    })();

    if let Err(err) = err_result {
        let msg = err.message.as_bytes();
        let truncated = &msg[..msg.len().min(1000)];
        if status_fd >= 3 {
            // SAFETY: Best-effort error write before `_exit(127)`.
            unsafe {
                let _ = libc::write(
                    status_fd,
                    truncated.as_ptr().cast::<libc::c_void>(),
                    truncated.len(),
                );
            }
        }
    }
    // SAFETY: Terminate immediately without running parent destructors.
    unsafe { libc::_exit(127) }
}

/// Operating mode for `launch` and `_vpn` subcommands (`external | managed | cm-core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchMode {
    External,
    Managed,
    CmCore,
}

impl LaunchMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::Managed => "managed",
            Self::CmCore => "cm-core",
        }
    }

    const fn pf_policy_mode(self) -> PfPolicyMode {
        match self {
            Self::External | Self::CmCore => PfPolicyMode::External,
            Self::Managed => PfPolicyMode::Managed,
        }
    }
}

/// Build the exact `cfc-checks vpn` CLI arguments and stdin JSON payload expected
/// by `checks-rs/src/main.rs` + `checks-rs/src/vpn.rs`:
/// - External mode: `vpn --port <port>` with `{"proxy_env": {...}}`.
/// - Managed mode: `vpn --port <port> --device app-only` with
///   `{"proxy_env": {...}, "proxy_auth": {"user": ..., "pass": ...}}`.
/// - `cm-core` mode: `vpn --port <port> --device app-only` with
///   `{"proxy_env": {...}, "cm_core": true}` (routes directly through
///   `http://127.0.0.1:<port>` without Clash Verge, Mihomo `:17893`, or `admin.sock`).
fn build_checks_vpn_invocation(
    port: u16,
    mode: LaunchMode,
    admin_stdin: &[u8],
) -> Result<(Vec<String>, Vec<u8>), HelperCliError> {
    pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    let proxy_url = format!("http://127.0.0.1:{port}");
    let proxy_env = json!({
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "ALL_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "all_proxy": proxy_url,
        "NO_PROXY": "",
        "no_proxy": "",
    });
    let mut args = vec!["vpn".to_owned(), "--port".to_owned(), port.to_string()];
    let mut payload = serde_json::Map::new();
    payload.insert("proxy_env".to_owned(), proxy_env);

    match mode {
        LaunchMode::External => {}
        LaunchMode::CmCore => {
            args.push("--device".to_owned());
            args.push("app-only".to_owned());
            payload.insert("cm_core".to_owned(), Value::Bool(true));
        }
        LaunchMode::Managed => {
            args.push("--device".to_owned());
            args.push("app-only".to_owned());
            let parsed: Value = serde_json::from_slice(admin_stdin).map_err(|_| {
                HelperCliError::new(
                    "E_VPN_PREFLIGHT",
                    "managed preflight requires valid admin.sock credential payload",
                )
            })?;
            if parsed.get("active").and_then(Value::as_bool) != Some(true) {
                return Err(HelperCliError::new(
                    "E_VPN_PREFLIGHT",
                    "managed Mihomo core is not active for VPN preflight",
                ));
            }
            let user = parsed
                .get("proxy_user")
                .and_then(Value::as_str)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 256
                        && !s.contains(':')
                        && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
                })
                .ok_or_else(|| {
                    HelperCliError::new(
                        "E_VPN_PREFLIGHT",
                        "managed preflight missing valid proxy_user",
                    )
                })?;
            let pass = parsed
                .get("proxy_pass")
                .and_then(Value::as_str)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 512
                        && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
                })
                .ok_or_else(|| {
                    HelperCliError::new(
                        "E_VPN_PREFLIGHT",
                        "managed preflight missing valid proxy_pass",
                    )
                })?;
            payload.insert(
                "proxy_auth".to_owned(),
                json!({
                    "user": user,
                    "pass": pass,
                }),
            );
        }
    }

    let mut stdin_json = serde_json::to_vec(&Value::Object(payload))
        .map_err(|e| HelperCliError::new("E_VPN_PREFLIGHT", format!("serialize vpn input: {e}")))?;
    stdin_json.push(b'\n');
    Ok((args, stdin_json))
}

/// Internal `_vpn` subcommand: drops identity (`(uid, pw_gid)` in External/Managed
/// mode to reach `7893`/`17893`, or protected `(uid, 60000+uid)` in `cm-core` mode
/// so PF Rule 1 allows `127.0.0.1:<port>` while blocking all direct egress),
/// validates interactive login session, and delegates to sibling native `cfc-checks`
/// (zero Python!).
fn cmd_vpn(uid: u32, gid: u32, port: u16, mode: LaunchMode) -> Result<Value, HelperCliError> {
    require_root_euid("_vpn")?;
    let account = lookup_passwd_uid(uid)?;
    pf::validate_gid_for_uid(uid, gid)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

    // Read ephemeral managed proxy credentials from stdin ONLY in managed Mihomo mode.
    let mut stdin_bytes = Vec::new();
    if mode == LaunchMode::Managed {
        let _ = io::stdin()
            .take(4096)
            .read_to_end(&mut stdin_bytes);
    }
    let invoke_res = build_checks_vpn_invocation(port, mode, &stdin_bytes);
    for b in &mut stdin_bytes {
        // SAFETY: Volatile zeroization of admin.sock credential buffer.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(AtomicOrdering::SeqCst);
    stdin_bytes.clear();
    let (checks_args, mut checks_stdin) = invoke_res?;

    let self_exe = current_exe_pidpath()?;
    let checks_bin = sibling_macos_binary(&self_exe, "cfc-checks")?;

    // Drop identity according to mode:
    // - External/Managed: user's ordinary primary group so preflight reaches 7893/17893.
    // - CmCore: protected group `gid` (`60000 + uid`) so PF Rule 1 allows loopback TCP
    //   to `127.0.0.1:<port>` while Rule 2/2b blocks all non-gateway egress and Gateway
    //   Listener 1A sees `is_protected_gid == true`.
    match mode {
        LaunchMode::CmCore => {
            pf::drop_identity(account.uid, gid)
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        }
        LaunchMode::External | LaunchMode::Managed => {
            pf::drop_identity_unprivileged(account.uid, account.gid)
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        }
    }
    pf::require_login_session().map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

    if !checks_bin.is_file() {
        for b in &mut checks_stdin {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(AtomicOrdering::SeqCst);
        return Err(HelperCliError::new(
            "E_CHECKS_MISSING",
            "native cfc-checks binary not found in application bundle",
        ));
    }

    let mut env_map = BTreeMap::new();
    env_map.insert("PATH".to_owned(), "/usr/bin:/bin:/usr/sbin:/sbin".to_owned());
    env_map.insert("LC_ALL".to_owned(), "C".to_owned());
    pf::apply_user_identity_env(&mut env_map, &account.home, &account.name)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

    let mut cmd = Command::new(&checks_bin);
    cmd.env_clear()
        .envs(&env_map)
        .args(&checks_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let spawn_res = cmd
        .spawn()
        .map_err(|e| HelperCliError::new("E_VPN_PREFLIGHT", format!("spawn cfc-checks: {e}")));
    let mut child = match spawn_res {
        Ok(c) => c,
        Err(e) => {
            for b in &mut checks_stdin {
                unsafe { std::ptr::write_volatile(b, 0) };
            }
            std::sync::atomic::compiler_fence(AtomicOrdering::SeqCst);
            return Err(e);
        }
    };
    if let Some(mut child_in) = child.stdin.take() {
        let _ = child_in.write_all(&checks_stdin);
    }
    for b in &mut checks_stdin {
        // SAFETY: Volatile zeroization of serialized Layer-2 proxy credentials.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(AtomicOrdering::SeqCst);
    checks_stdin.clear();

    let out = child
        .wait_with_output()
        .map_err(|e| HelperCliError::new("E_VPN_PREFLIGHT", e.to_string()))?;
    let report: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        json!({
            "ok": false,
            "reason": "VPN 预检未返回有效 JSON 结果",
        })
    });
    let ok = out.status.success() && report.get("ok").and_then(Value::as_bool) == Some(true);
    let reason = report
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("VPN 必检未通过")
        .to_owned();
    if !ok {
        return Err(HelperCliError::with_vpn("E_VPN_PREFLIGHT", reason, report));
    }
    Ok(json!({
        "ok": true,
        "vpn": report,
    }))
}

/// Internal `_code` subcommand: drops to protected `(uid, 60000+uid)`, verifies
/// login session, and execs native sibling `cfc-cli --serve-code` (zero Python!).
fn cmd_code(uid: u32, gid: u32, port: u16, gateway_pid: u32) -> Result<Value, HelperCliError> {
    require_root_euid("_code")?;
    if gateway_pid <= 1 {
        return Err(HelperCliError::new(
            "E_INVALID_PID",
            "gateway-pid must be > 1",
        ));
    }
    let account = lookup_passwd_uid(uid)?;
    pf::validate_gid_for_uid(uid, gid)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

    let self_exe = current_exe_pidpath()?;
    let cli_bin = sibling_macos_binary(&self_exe, "cfc-cli")?;

    pf::drop_identity(uid, gid).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    pf::require_login_session().map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

    if !cli_bin.is_file() {
        return Err(HelperCliError::new(
            "E_CLI_MISSING",
            "native cfc-cli binary not found in application bundle",
        ));
    }

    let mut env_map = pf::application_environment(env::vars(), port)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    pf::apply_user_identity_env(&mut env_map, &account.home, &account.name)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    let _ = env::set_current_dir(&account.home);

    let err = Command::new(&cli_bin)
        .args([
            "--serve-code",
            "--gateway-pid",
            &gateway_pid.to_string(),
            "--port",
            &port.to_string(),
        ])
        .env_clear()
        .envs(&env_map)
        .exec();
    Err(HelperCliError::new(
        "E_EXEC_FAILED",
        format!("failed to exec cfc-cli: {err}"),
    ))
}

/// Internal `_smoke` subcommand: drops to protected `(uid, gid)`, launches
/// headless Chrome into an isolated temporary profile, checks descendant GID
/// inheritance via `ffi::processes()` (zero `/bin/ps` fork!), and verifies DOM dump.
fn cmd_smoke(uid: u32, gid: u32, port: u16) -> Result<Value, HelperCliError> {
    require_root_euid("_smoke")?;
    let account = lookup_passwd_uid(uid)?;
    pf::validate_gid_for_uid(uid, gid)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

    pf::drop_identity(uid, gid).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    pf::require_login_session().map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

    let mut rand = [0u8; 8];
    unsafe {
        libc::arc4random_buf(rand.as_mut_ptr().cast::<libc::c_void>(), rand.len());
    }
    let profile_dir = PathBuf::from(format!(
        "/private/tmp/cm-smoke-{}-{}",
        unsafe { libc::getpid() },
        hex_lower(&rand)
    ));
    fs::create_dir(&profile_dir)
        .map_err(|e| HelperCliError::new("E_SMOKE_DIR", e.to_string()))?;
    let _ = fs::set_permissions(&profile_dir, fs::Permissions::from_mode(0o700));

    let res = (|| -> Result<Value, HelperCliError> {
        let mut spec =
            pf::chrome_app_arguments(&account.home, port, Some(&profile_dir), env::vars())
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        pf::apply_user_identity_env(&mut spec.env, &account.home, &account.name)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

        let mut child = Command::new(&spec.binary)
            .args(&spec.args)
            .env_clear()
            .envs(&spec.env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| HelperCliError::new("E_SMOKE_SPAWN", e.to_string()))?;

        let root_pid = child.id();
        std::thread::sleep(Duration::from_millis(600));

        // Inspect process tree natively via `ffi::processes()`.
        let rows = ffi::processes()
            .map_err(|e| HelperCliError::new("E_PROC_SNAPSHOT", e.to_string()))?;
        let mut tracked: HashMap<u32, (u32, u32)> = HashMap::new();
        let mut queue = vec![root_pid];
        while let Some(pid) = queue.pop() {
            if tracked.contains_key(&pid) {
                continue;
            }
            if let Some(rec) = rows.iter().find(|r| r.pid == pid) {
                tracked.insert(pid, (rec.gid, rec.rgid));
                for r in &rows {
                    if r.parent == pid {
                        queue.push(r.pid);
                    }
                }
            }
        }
        let inherited =
            !tracked.is_empty() && tracked.values().all(|&(g, rg)| g == gid && rg == gid);

        let deadline_ns = ffi::monotonic_now_ns().saturating_add(25 * NS_PER_SEC);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if ffi::monotonic_now_ns() >= deadline_ns {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(HelperCliError::new(
                            "E_SMOKE_TIMEOUT",
                            "headless Chrome smoke check timed out",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(HelperCliError::new("E_SMOKE_WAIT", e.to_string()));
                }
            }
        }

        let output = child
            .wait_with_output()
            .map_err(|e| HelperCliError::new("E_SMOKE_WAIT", e.to_string()))?;
        let stdout_lower = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
        let loaded = output.status.success() && stdout_lower.contains("user-agent");
        if !loaded || !inherited {
            return Err(HelperCliError::new(
                "E_SMOKE_FAILED",
                format!(
                    "Chrome smoke verification failed (loaded={loaded}, inherited={inherited})"
                ),
            ));
        }

        Ok(json!({
            "ok": true,
            "page_loaded": loaded,
            "identity_inherited": inherited,
            "processes_checked": tracked.len(),
        }))
    })();

    let _ = fs::remove_dir_all(&profile_dir);
    res
}

/// Isolated `selftest` subcommand (`gid = 62000 + uid`, `com.apple/clashforclaude-selftest-<uid>-<pid>`).
fn cmd_selftest(uid: u32) -> Result<Value, HelperCliError> {
    require_root_euid("selftest")?;
    let account = lookup_passwd_uid(uid)?;
    let gid = pf::SELFTEST_GID_OFFSET + uid;
    ensure_gid_not_in_group_db(gid)?;
    ensure_gid_not_in_processes(gid)?;

    // Selftest MUST NOT alter system PF enable/disable state.
    let self_pid = unsafe { libc::getpid() } as u32;
    let anchor = pf::selftest_anchor(uid, Some(self_pid))
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    let self_exe = current_exe_pidpath()?;

    // Verify PF is already enabled before applying any isolated test anchor.
    let probe_info = Command::new(pf::PFCTL_PATH)
        .env_clear()
        .env("LC_ALL", "C")
        .args(["-s", "info"])
        .output()
        .map_err(|e| HelperCliError::new("E_PFCTL_FAILED", e.to_string()))?;
    let info_stdout = String::from_utf8_lossy(&probe_info.stdout);
    pf::validate_pf_enabled(&info_stdout).map_err(|_| {
        HelperCliError::new(
            "E_PF_DISABLED",
            "selftest will not alter system PF enable state while PF is disabled",
        )
    })?;

    // Start two local echo servers: allowed gate port & denied control port.
    let gate_listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| HelperCliError::new("E_SELFTEST_BIND", e.to_string()))?;
    let denied_listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| HelperCliError::new("E_SELFTEST_BIND", e.to_string()))?;
    let gate_port = gate_listener
        .local_addr()
        .map_err(|e| HelperCliError::new("E_SELFTEST_BIND", e.to_string()))?
        .port();
    let denied_port = denied_listener
        .local_addr()
        .map_err(|e| HelperCliError::new("E_SELFTEST_BIND", e.to_string()))?
        .port();

    let stop_gate = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_denied = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let gate_thread = spawn_echo_thread(gate_listener, Arc::clone(&stop_gate));
    let denied_thread = spawn_echo_thread(denied_listener, Arc::clone(&stop_denied));

    let res = (|| -> Result<Value, HelperCliError> {
        let rules = pf::external_rules(gate_port, gid)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        let baseline = pf::apply_anchor_rules(&anchor, &rules)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

        let live = check_filter_live(
            &self_exe,
            &account,
            gid,
            gate_port,
            denied_port,
            true,
            true,
            true,
        )?;
        pf::verify_pf_baseline(&anchor, &baseline)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

        // Flush isolated test anchor and verify baseline check detects anchor loss.
        pf::flush_selftest_anchor(&anchor)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        match pf::verify_pf_baseline(&anchor, &baseline) {
            Err(pf::PfError::AnchorEmpty) => {}
            other => {
                return Err(HelperCliError::new(
                    "E_SELFTEST_FAILED",
                    format!("expected AnchorEmpty after flush, got {other:?}"),
                ));
            }
        }

        // Restore isolated test anchor and verify baseline matches again.
        pf::apply_anchor_rules(&anchor, &rules)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        pf::verify_pf_baseline(&anchor, &baseline)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

        // Shut down gate server and verify fail-closed behavior (`expect_gate = false`).
        stop_gate.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, gate_port));
        let _ = gate_thread.join();

        let closed = check_filter_live(
            &self_exe,
            &account,
            gid,
            gate_port,
            denied_port,
            false,
            false,
            true,
        )?;

        Ok(json!({
            "ok": true,
            "live": live,
            "gateway_closed": closed,
            "anchor_loss_and_restore": true,
        }))
    })();

    stop_gate.store(true, std::sync::atomic::Ordering::SeqCst);
    stop_denied.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, denied_port));
    let _ = denied_thread.join();
    let _ = pf::flush_selftest_anchor(&anchor);

    res
}

fn spawn_echo_thread(
    listener: TcpListener,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> std::thread::JoinHandle<()> {
    let _ = listener.set_nonblocking(true);
    std::thread::spawn(move || {
        while !stop.load(std::sync::atomic::Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf) {
                        if n > 0 {
                            let _ = s.write_all(&buf[..n]);
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    })
}

/// `verify` subcommand: PID-scoped isolated selftest anchor + `_probe` +
/// headless Chrome `_smoke` without ever altering system PF enable state or
/// loading Rule 3 / port `17893` into a selftest anchor.
fn cmd_verify(
    uid: u32,
    port: u16,
    blocked_port: u16,
    mode: HelperMode,
) -> Result<Value, HelperCliError> {
    require_root_euid("verify")?;
    let account = lookup_passwd_uid(uid)?;
    let gid = pf::SELFTEST_GID_OFFSET + uid;
    ensure_gid_not_in_group_db(gid)?;
    ensure_gid_not_in_processes(gid)?;
    pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    pf::validate_port(blocked_port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

    // Verify PF is already enabled before touching any isolated selftest anchor.
    let probe_info = Command::new(pf::PFCTL_PATH)
        .env_clear()
        .env("LC_ALL", "C")
        .args(["-s", "info"])
        .output()
        .map_err(|e| HelperCliError::new("E_PFCTL_FAILED", e.to_string()))?;
    let info_stdout = String::from_utf8_lossy(&probe_info.stdout);
    pf::validate_pf_enabled(&info_stdout).map_err(|_| {
        HelperCliError::new(
            "E_PF_DISABLED",
            "verify will not alter system PF enable state while PF is disabled",
        )
    })?;

    let self_pid = unsafe { libc::getpid() } as u32;
    let anchor = pf::selftest_anchor(uid, Some(self_pid))
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    let self_exe = current_exe_pidpath()?;

    // Isolate `_probe` onto an ephemeral local echo server with strictly
    // 2-line group-scoped rules (never loading Rule 3 or Rules 4-5 / 17893
    // into a selftest anchor).
    let probe_listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| HelperCliError::new("E_VERIFY_BIND", e.to_string()))?;
    let probe_port = probe_listener
        .local_addr()
        .map_err(|e| HelperCliError::new("E_VERIFY_BIND", e.to_string()))?
        .port();
    let stop_probe = Arc::new(AtomicBool::new(false));
    let probe_thread = spawn_echo_thread(probe_listener, Arc::clone(&stop_probe));

    let res = (|| -> Result<Value, HelperCliError> {
        let probe_rules = pf::external_rules(probe_port, gid)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        let baseline = pf::apply_anchor_rules(&anchor, &probe_rules)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        let checks = check_filter_live(
            &self_exe,
            &account,
            gid,
            probe_port,
            blocked_port,
            true,
            true,
            false,
        )?;
        pf::verify_pf_baseline(&anchor, &baseline)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

        // Run `_smoke` under the active production anchor if already installed,
        // otherwise temporarily apply strictly 2-line group-scoped rules on the
        // PID-scoped selftest anchor for `port`.
        let prod_anchor = pf::production_anchor(uid)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        let smoke_gid = if pf::pf_signature(&prod_anchor).is_ok() {
            let _ = pf::flush_selftest_anchor(&anchor);
            pf::PROTECTED_GID_OFFSET + uid
        } else {
            let smoke_rules = pf::external_rules(port, gid)
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            let _ = pf::apply_anchor_rules(&anchor, &smoke_rules)
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            gid
        };
        let chrome_test =
            run_asuser_json_child(&self_exe, uid, "_smoke", smoke_gid, port, &[], None, 40)?;
        Ok(json!({
            "ok": true,
            "gid": gid,
            "mode": mode.as_str(),
            "checks": checks,
            "chrome_test": chrome_test,
        }))
    })();

    stop_probe.store(true, AtomicOrdering::SeqCst);
    let _ = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, probe_port));
    let _ = probe_thread.join();
    let _ = pf::flush_selftest_anchor(&anchor);
    res
}

fn read_session_token_from_raw_fd(raw_fd: RawFd, adopt_fd: bool) -> Result<String, HelperCliError> {
    if adopt_fd {
        if raw_fd < 3 {
            return Err(HelperCliError::new(
                "E_INVALID_FD",
                "--session-token-fd must be >= 3",
            ));
        }
        set_fd_cloexec(raw_fd)?;
    }
    let owned = if adopt_fd {
        // SAFETY: Adopting caller-provided inherited pipe FD.
        Some(unsafe { OwnedFd::from_raw_fd(raw_fd) })
    } else {
        None
    };
    let fd_to_read = owned.as_ref().map_or(raw_fd, AsRawFd::as_raw_fd);
    let mut raw = Vec::with_capacity(64);
    let mut chunk = [0u8; 64];
    loop {
        if raw.len() > 128 {
            raw.fill(0);
            return Err(HelperCliError::new(
                "E_INVALID_TOKEN",
                "session token input exceeded maximum length",
            ));
        }
        // SAFETY: Valid readable descriptor and writable stack buffer.
        let n = unsafe {
            libc::read(
                fd_to_read,
                chunk.as_mut_ptr().cast::<libc::c_void>(),
                chunk.len(),
            )
        };
        if n == 0 {
            break;
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            raw.fill(0);
            chunk.fill(0);
            return Err(HelperCliError::new(
                "E_INVALID_TOKEN",
                format!("failed reading session token from fd: {err}"),
            ));
        }
        raw.extend_from_slice(&chunk[..n as usize]);
        chunk.fill(0);
    }
    let token_res = std::str::from_utf8(&raw)
        .map(|s| s.trim().to_owned())
        .map_err(|_| HelperCliError::new("E_INVALID_TOKEN", "session token must be valid UTF-8"));
    raw.fill(0);
    std::sync::atomic::compiler_fence(AtomicOrdering::SeqCst);
    let token = token_res?;
    if !is_valid_session_token(&token) {
        zeroize_secret_string(token);
        return Err(HelperCliError::new(
            "E_INVALID_TOKEN",
            "session token must be 32 lowercase hex characters",
        ));
    }
    Ok(token)
}

fn write_ready_fd_and_close(fd: OwnedFd, payload: &[u8]) {
    let slice = &payload[..payload.len().min(512)];
    let mut written = 0usize;
    while written < slice.len() {
        // SAFETY: `fd` is a valid owned write descriptor.
        let n = unsafe {
            libc::write(
                fd.as_raw_fd(),
                slice[written..].as_ptr().cast::<libc::c_void>(),
                slice.len() - written,
            )
        };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        written += n as usize;
    }
    drop(fd);
}

fn wait_for_serve_ready_pipe(read_fd: OwnedFd, timeout_secs: u64) -> Result<(), HelperCliError> {
    let deadline_ns = ffi::monotonic_now_ns().saturating_add(timeout_secs * NS_PER_SEC);
    let mut data = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let now = ffi::monotonic_now_ns();
        if now >= deadline_ns {
            return Err(HelperCliError::new(
                "E_SERVE_HANDSHAKE",
                "timed out waiting for detached cm-helper serve handshake readiness",
            ));
        }
        let rem_ms = ((deadline_ns - now) / 1_000_000).clamp(1, i32::MAX as u64) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: read_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(HelperCliError::new("E_SERVE_HANDSHAKE", err.to_string()));
        }
        if rc == 0 {
            continue;
        }
        let n = unsafe {
            libc::read(
                read_fd.as_raw_fd(),
                chunk.as_mut_ptr().cast::<libc::c_void>(),
                chunk.len(),
            )
        };
        if n == 0 {
            break;
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(HelperCliError::new("E_SERVE_HANDSHAKE", err.to_string()));
        }
        let take = (n as usize).min(512usize.saturating_sub(data.len()));
        data.extend_from_slice(&chunk[..take]);
        if data.len() >= 512 {
            break;
        }
    }
    let msg = String::from_utf8_lossy(&data).trim().to_owned();
    if msg == "ok" {
        Ok(())
    } else if msg.is_empty() {
        Err(HelperCliError::new(
            "E_SERVE_HANDSHAKE",
            "detached cm-helper serve exited before completing rendezvous handshake",
        ))
    } else {
        Err(HelperCliError::new(
            "E_SERVE_HANDSHAKE",
            format!("detached cm-helper serve failed startup handshake: {msg}"),
        ))
    }
}

/// `prepare` subcommand (`§3.2`): installs production PF policy, verifies
/// isolation, optionally runs selftest / Santa enrollment, validates the pinned
/// gateway process, and hands off the session token over an `FD_CLOEXEC` pipe
/// to detached `cm-helper serve` so `P_serve` itself connects to the gateway
/// rendezvous socket (`peer.pid == P_serve.pid == hello.helper_pid`).
#[derive(Debug, Clone)]
struct PrepareArgs {
    uid: u32,
    port: u16,
    blocked_port: Option<u16>,
    gateway_pid: Option<u32>,
    gateway_birth: Option<u64>,
    mode: HelperMode,
    session_token: Option<String>,
    session_token_fd: Option<RawFd>,
    session_token_stdin: bool,
    enable_santa: bool,
    verify_isolation: bool,
}

fn resolve_prepare_session_token(args: &mut PrepareArgs) -> Result<Option<String>, HelperCliError> {
    if let Some(tok) = args.session_token.take() {
        if !is_valid_session_token(&tok) {
            zeroize_secret_string(tok);
            return Err(HelperCliError::new(
                "E_INVALID_TOKEN",
                "session token must be 32 lowercase hex characters",
            ));
        }
        return Ok(Some(tok));
    }
    if let Some(fd) = args.session_token_fd.take() {
        return Ok(Some(read_session_token_from_raw_fd(fd, true)?));
    }
    if args.session_token_stdin {
        return Ok(Some(read_session_token_from_raw_fd(libc::STDIN_FILENO, false)?));
    }
    Ok(None)
}

fn cmd_prepare(mut args: PrepareArgs) -> Result<Value, HelperCliError> {
    require_root_euid("prepare")?;
    let account = lookup_passwd_uid(args.uid)?;
    let gid = pf::PROTECTED_GID_OFFSET + args.uid;
    ensure_gid_not_in_group_db(gid)?;
    pf::validate_port(args.port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    if let Some(bp) = args.blocked_port {
        pf::validate_port(bp).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    }

    let resolved_token = resolve_prepare_session_token(&mut args)?;

    let anchor = pf::production_anchor(args.uid)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    let self_exe = current_exe_pidpath()?;
    let pf_mode = match args.mode {
        HelperMode::External => PfPolicyMode::External,
        HelperMode::Managed => PfPolicyMode::Managed,
    };

    let rules = pf::rules_for_mode(pf_mode, Some(args.port), args.uid, gid)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    let baseline = pf::apply_anchor_rules(&anchor, &rules)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

    let checks = if let Some(bp) = args.blocked_port {
        let c = check_filter_live(
            &self_exe,
            &account,
            gid,
            args.port,
            bp,
            true,
            false,
            false,
        )?;
        pf::verify_pf_baseline(&anchor, &baseline)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        Some(c)
    } else {
        None
    };

    let mut result = serde_json::Map::new();
    result.insert("ok".to_owned(), Value::Bool(true));
    result.insert("gid".to_owned(), json!(gid));
    result.insert("mode".to_owned(), json!(args.mode.as_str()));
    result.insert("pf_baseline".to_owned(), json!(baseline));
    if let Some(c) = checks {
        result.insert("checks".to_owned(), c);
    }

    if args.verify_isolation {
        let mut iso = cmd_selftest(args.uid)?;
        pf::verify_pf_baseline(&anchor, &baseline)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        if let Some(obj) = iso.as_object_mut() {
            obj.insert("production_unchanged".to_owned(), Value::Bool(true));
        }
        result.insert("isolation".to_owned(), iso);
    }

    if args.enable_santa {
        let auditor = SantaAuditor::new(args.uid)
            .map_err(|e| HelperCliError::new("E_SANTA", e.to_string()))?;
        let santa_sample = auditor
            .install_rules()
            .map_err(|e| HelperCliError::new("E_SANTA", e.to_string()))?;
        result.insert("santa".to_owned(), json!(santa_sample));
    }

    // Spawn detached `cm-helper serve` (`P_serve`) so `P_serve` ITSELF connects
    // to `/private/tmp/clash-monitor-<32hex>/helper.sock` and presents
    // `LOCAL_PEERPID == P_serve.pid == Hello.helper_pid`, passing the session
    // token strictly via `--session-token-fd` (never `argv`) and synchronizing
    // on `--ready-fd` (§3.2).
    if let Some(token) = resolved_token {
        let gw_pid = args.gateway_pid.ok_or_else(|| {
            HelperCliError::new(
                "E_MISSING_ARG",
                "--gateway-pid is required with session token",
            )
        })?;
        let gw_birth = args.gateway_birth.ok_or_else(|| {
            HelperCliError::new(
                "E_MISSING_ARG",
                "--gateway-birth is required with session token",
            )
        })?;
        let gw_path = sibling_macos_binary(&self_exe, "cfc-gateway")?;

        let rv_policy = RendezvousPolicy {
            base_dir: PathBuf::from(RENDEZVOUS_BASE_DIR),
            session_token: token.clone(),
            expected_uid: args.uid,
            protected_gid: gid,
            pinned_gateway_pid: gw_pid,
            pinned_gateway_birth_us: gw_birth,
            expected_gateway_path: gw_path,
        };
        let _gw_gid = verify_gateway_process_before_connect(&rv_policy)?;
        drop(rv_policy);

        let (tok_r, tok_w) = create_cloexec_pipe()?;
        let (ready_r, ready_w) = create_cloexec_pipe()?;
        let raw_tok_r = tok_r.as_raw_fd();
        let raw_ready_w = ready_w.as_raw_fd();

        let mut serve_cmd = Command::new(&self_exe);
        serve_cmd
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LC_ALL", "C")
            .args([
                "serve",
                "--uid",
                &args.uid.to_string(),
                "--port",
                &args.port.to_string(),
                "--gateway-pid",
                &gw_pid.to_string(),
                "--gateway-birth",
                &gw_birth.to_string(),
                "--mode",
                args.mode.as_str(),
                "--pf-root-sha256",
                &baseline[0],
                "--pf-anchor-sha256",
                &baseline[1],
                "--session-token-fd",
                &raw_tok_r.to_string(),
                "--ready-fd",
                &raw_ready_w.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        // SAFETY: Async-signal-safe `setsid()` + clear `FD_CLOEXEC` ONLY on
        // `raw_tok_r` and `raw_ready_w`.
        unsafe {
            serve_cmd.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                for fd in [raw_tok_r, raw_ready_w] {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }

        let mut serve_child = serve_cmd.spawn().map_err(|e| {
            HelperCliError::new("E_SERVE_SPAWN", format!("failed spawning cm-helper serve: {e}"))
        })?;
        drop(tok_r);
        drop(ready_w);

        // Deliver token over anonymous pipe and zeroize immediately.
        let mut wire_tok = Vec::with_capacity(token.len() + 1);
        wire_tok.extend_from_slice(token.as_bytes());
        wire_tok.push(b'\n');
        zeroize_secret_string(token);
        let mut written = 0usize;
        while written < wire_tok.len() {
            let n = unsafe {
                libc::write(
                    tok_w.as_raw_fd(),
                    wire_tok[written..].as_ptr().cast::<libc::c_void>(),
                    wire_tok.len() - written,
                )
            };
            if n < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            written += n as usize;
        }
        wire_tok.fill(0);
        std::sync::atomic::compiler_fence(AtomicOrdering::SeqCst);
        drop(tok_w);

        // Wait bounded 10s for `P_serve` to confirm rendezvous connect + `Hello`/`HelloAck`.
        if let Err(err) = wait_for_serve_ready_pipe(ready_r, 10) {
            let _ = serve_child.kill();
            let _ = serve_child.wait();
            return Err(err);
        }

        result.insert("helper_pid".to_owned(), json!(serve_child.id()));

        // Spawn detached `_code` launcher under user's login session if cfc-cli exists.
        if let Ok(cli_bin) = sibling_macos_binary(&self_exe, "cfc-cli") {
            if cli_bin.is_file() {
                let mut code_cmd = launchctl_asuser_command(
                    &self_exe,
                    args.uid,
                    "_code",
                    gid,
                    args.port,
                    &["--gateway-pid".to_owned(), gw_pid.to_string()],
                );
                code_cmd
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                unsafe {
                    code_cmd.pre_exec(|| {
                        let _ = libc::setsid();
                        Ok(())
                    });
                }
                if let Ok(code_child) = code_cmd.spawn() {
                    result.insert("code_pid".to_owned(), json!(code_child.id()));
                }
            }
        }
    }

    Ok(Value::Object(result))
}

/// Hardened root-only `admin.sock` client used by `cm-helper launch --mode managed`.
/// Verifies `/private/var/run/clash-monitor-<uid>` via `O_NOFOLLOW_ANY`, verifies
/// `admin.sock` via `fstatat(AT_SYMLINK_NOFOLLOW)` (`root`, `0600`), connects, and
/// authenticates the remote peer (`euid == 0`, `proc_pidpath == self_exe`) via
/// `cm_peer_audit_info` BEFORE reading a single byte.
fn query_managed_admin_sock(uid: u32, self_exe: &Path) -> Result<Value, HelperCliError> {
    let runtime_dir = PathBuf::from(format!(
        "{}/{}{}",
        mihomo_runner::PRODUCTION_RUNTIME_BASE,
        mihomo_runner::RUNTIME_DIR_PREFIX,
        uid
    ));
    let c_dir = cstring_from_path(&runtime_dir)?;
    // SAFETY: `O_NOFOLLOW_ANY | O_DIRECTORY | O_CLOEXEC` rejects symlinks along entire path.
    let raw_dir_fd = unsafe {
        libc::open(
            c_dir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | O_NOFOLLOW_ANY,
        )
    };
    if raw_dir_fd < 0 {
        return Err(HelperCliError::new(
            "E_MANAGED_CORE_OFFLINE",
            format!(
                "managed runtime directory unavailable: {}",
                io::Error::last_os_error()
            ),
        ));
    }
    // SAFETY: Freshly opened FD.
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_dir_fd) };
    let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut dir_st) } != 0 {
        return Err(HelperCliError::new(
            "E_MANAGED_CORE_OFFLINE",
            "fstat managed runtime directory failed",
        ));
    }
    if (dir_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || dir_st.st_uid != 0
        || (dir_st.st_mode & 0o022) != 0
    {
        return Err(HelperCliError::new(
            "E_MANAGED_CORE_OFFLINE",
            "managed runtime directory ownership/permissions failed validation",
        ));
    }

    let c_sock = CString::new(ADMIN_SOCK_NAME).expect("static name has no NUL");
    let mut sock_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_sock.as_ptr(),
            &mut sock_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(HelperCliError::new(
            "E_MANAGED_CORE_OFFLINE",
            "managed helper admin.sock unavailable",
        ));
    }
    if (sock_st.st_mode & libc::S_IFMT) != libc::S_IFSOCK
        || sock_st.st_uid != 0
        || (sock_st.st_mode & 0o077) != 0
    {
        return Err(HelperCliError::new(
            "E_MANAGED_CORE_OFFLINE",
            "managed helper admin.sock ownership/mode failed validation",
        ));
    }

    let admin_sock = runtime_dir.join(ADMIN_SOCK_NAME);
    let s = StdUnixStream::connect(&admin_sock).map_err(|e| {
        HelperCliError::new(
            "E_MANAGED_CORE_OFFLINE",
            format!("managed helper admin.sock unavailable: {e}"),
        )
    })?;

    // Authenticate peer identity via kernel `LOCAL_PEERTOKEN` + `proc_pidpath`
    // BEFORE reading any response bytes.
    let peer = ffi::peer_audit_info(s.as_raw_fd()).map_err(|_| {
        HelperCliError::new(
            "E_MANAGED_CORE_OFFLINE",
            "failed authenticating admin.sock peer",
        )
    })?;
    let expected_self = self_exe.to_string_lossy();
    if peer.pid <= 1 || peer.uid != 0 || peer.path != expected_self {
        return Err(HelperCliError::new(
            "E_MANAGED_CORE_OFFLINE",
            "admin.sock peer failed root cm-helper identity verification",
        ));
    }

    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::new();
    let _ = s.take(4096).read_to_end(&mut buf);
    let parsed_res: Result<Value, _> = serde_json::from_slice(&buf);
    for b in &mut buf {
        // SAFETY: Volatile zeroization of credential response buffer.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(AtomicOrdering::SeqCst);
    let parsed = parsed_res.map_err(|_| {
        HelperCliError::new("E_MANAGED_CORE_OFFLINE", "invalid admin.sock response")
    })?;
    if parsed.get("active").and_then(Value::as_bool) != Some(true) {
        return Err(HelperCliError::new(
            "E_MANAGED_CORE_OFFLINE",
            "managed Mihomo core is not active",
        ));
    }
    Ok(parsed)
}

/// `launch` subcommand: enforces PF policy, verifies Santa if configured, runs
/// `_vpn` preflight (passing managed creds from authenticated `admin.sock` over
/// anonymous pipe if in managed mode), and spawns `_exec` with close-on-exec
/// status pipe.
#[derive(Debug, Clone)]
struct LaunchArgs {
    uid: u32,
    port: u16,
    blocked_port: Option<u16>,
    target: AppTarget,
    mode: LaunchMode,
    binary: Option<PathBuf>,
}

fn cmd_launch(args: LaunchArgs) -> Result<Value, HelperCliError> {
    require_root_euid("launch")?;
    let account = lookup_passwd_uid(args.uid)?;
    let gid = pf::PROTECTED_GID_OFFSET + args.uid;
    ensure_gid_not_in_group_db(gid)?;
    pf::validate_port(args.port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    if args.target == AppTarget::Chrome {
        let _ = validate_chrome_binary(args.binary.as_deref())?;
    }

    let anchor = pf::production_anchor(args.uid)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    let self_exe = current_exe_pidpath()?;
    // `cm-core` uses the exact same External PF anchor (locking `protected_gid`
    // to `127.0.0.1:<app_port>`, zero Mihomo `:17893` rules).
    let pf_mode = args.mode.pf_policy_mode();

    let rules = pf::rules_for_mode(pf_mode, Some(args.port), args.uid, gid)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    let baseline = pf::apply_anchor_rules(&anchor, &rules)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;

    let checks = if let Some(bp) = args.blocked_port {
        let c = check_filter_live(
            &self_exe,
            &account,
            gid,
            args.port,
            bp,
            true,
            false,
            false,
        )?;
        pf::verify_pf_baseline(&anchor, &baseline)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        Some(c)
    } else {
        None
    };

    let mut result = serde_json::Map::new();
    result.insert("ok".to_owned(), Value::Bool(true));
    result.insert("gid".to_owned(), json!(gid));
    if let Some(c) = checks {
        result.insert("checks".to_owned(), c);
    }

    if args.target == AppTarget::Claude && santa::is_santa_configured(args.uid) {
        let auditor = SantaAuditor::new(args.uid)
            .map_err(|e| HelperCliError::new("E_SANTA", e.to_string()))?;
        let sample = auditor
            .audit_live()
            .map_err(|e| HelperCliError::new("E_SANTA", e.to_string()))?;
        if !sample.ok {
            return Err(HelperCliError::new("E_SANTA", sample.detail));
        }
        result.insert("santa".to_owned(), json!(sample));
    }

    // In managed Mihomo mode, query authenticated root-only admin.sock for live creds.
    // External and pure `cm-core` modes NEVER require or query Mihomo admin.sock.
    let vpn_stdin: Option<Value> = if args.mode == LaunchMode::Managed {
        Some(query_managed_admin_sock(args.uid, &self_exe)?)
    } else {
        None
    };

    let preflight = run_asuser_json_child(
        &self_exe,
        args.uid,
        "_vpn",
        gid,
        args.port,
        &["--mode".to_owned(), args.mode.as_str().to_owned()],
        vpn_stdin.as_ref(),
        40,
    )?;

    // Create close-on-exec status pipe so `read_fd` NEVER leaks into `_exec`
    // and EOF on `write_fd` confirms `execve` succeeded.
    let (read_fd, write_fd) = create_cloexec_pipe()?;
    let raw_write_fd = write_fd.as_raw_fd();

    let mut extra = vec![
        "--target".to_owned(),
        args.target.as_str().to_owned(),
        "--status-fd".to_owned(),
        raw_write_fd.to_string(),
    ];
    if let Some(ref bin) = args.binary {
        extra.push("--binary".to_owned());
        extra.push(bin.to_string_lossy().into_owned());
    }

    let mut exec_cmd =
        launchctl_asuser_command(&self_exe, args.uid, "_exec", gid, args.port, &extra);
    exec_cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: Async-signal-safe `setsid` and inherit ONLY `raw_write_fd`.
    unsafe {
        exec_cmd.pre_exec(move || {
            let _ = libc::setsid();
            let flags = libc::fcntl(raw_write_fd, libc::F_GETFD);
            if flags >= 0 {
                let _ = libc::fcntl(raw_write_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            }
            Ok(())
        });
    }

    let mut child = exec_cmd
        .spawn()
        .map_err(|e| HelperCliError::new("E_LAUNCH_SPAWN", e.to_string()))?;
    drop(write_fd);

    let wait_secs = if args.target == AppTarget::Claude { 45 } else { 8 };
    let desktop_version = match read_exec_status_pipe(read_fd, args.target, wait_secs) {
        Ok(ver) => ver,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };

    std::thread::sleep(Duration::from_millis(700));
    if let Ok(Some(_)) = child.try_wait() {
        return Err(HelperCliError::new(
            "E_APP_EXITED",
            "application exited immediately after exec; inspect applications.log",
        ));
    }

    result.insert("pid".to_owned(), json!(child.id()));
    if let Some(vpn) = preflight.get("vpn") {
        result.insert("vpn".to_owned(), vpn.clone());
    }
    if let Some(ver) = desktop_version {
        result.insert("desktop_version".to_owned(), json!(ver));
    }
    Ok(Value::Object(result))
}

fn parse_claude_exec_status_version(data: &[u8]) -> Option<String> {
    let body = data.strip_prefix(b"desktop=")?.strip_suffix(b"\n")?;
    let ver = std::str::from_utf8(body).ok()?;
    let mut parts = ver.split('.');
    let valid_part = |part: Option<&str>| -> bool {
        matches!(part, Some(p) if !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
    };
    if valid_part(parts.next())
        && valid_part(parts.next())
        && valid_part(parts.next())
        && parts.next().is_none()
    {
        Some(ver.to_owned())
    } else {
        None
    }
}

fn read_exec_status_pipe(
    read_fd: OwnedFd,
    target: AppTarget,
    timeout_secs: u64,
) -> Result<Option<String>, HelperCliError> {
    let deadline_ns = ffi::monotonic_now_ns().saturating_add(timeout_secs * NS_PER_SEC);
    let mut data = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let now = ffi::monotonic_now_ns();
        if now >= deadline_ns {
            return Err(HelperCliError::new(
                "E_EXEC_TIMEOUT",
                "timed out waiting for protected application exec confirmation",
            ));
        }
        let rem_ms = ((deadline_ns - now) / 1_000_000).clamp(1, i32::MAX as u64) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: read_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(HelperCliError::new("E_EXEC_STATUS", err.to_string()));
        }
        if rc == 0 {
            continue;
        }
        let n = unsafe {
            libc::read(
                read_fd.as_raw_fd(),
                chunk.as_mut_ptr().cast::<libc::c_void>(),
                chunk.len(),
            )
        };
        if n == 0 {
            if target == AppTarget::Claude {
                if let Some(ver) = parse_claude_exec_status_version(&data) {
                    return Ok(Some(ver));
                }
            } else if data.is_empty() {
                return Ok(None);
            }
            break;
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(HelperCliError::new("E_EXEC_STATUS", err.to_string()));
        }
        let take = (n as usize).min(MAX_EXEC_STATUS_BYTES.saturating_sub(data.len()));
        data.extend_from_slice(&chunk[..take]);
        if data.len() >= MAX_EXEC_STATUS_BYTES {
            break;
        }
    }
    let msg = String::from_utf8_lossy(&data).trim().to_owned();
    Err(HelperCliError::new(
        "E_EXEC_FAILED",
        if msg.is_empty() {
            "application failed before execve".to_owned()
        } else {
            msg
        },
    ))
}

/// Live `cfc-gateway` Listener 1A ownership verifier wired into `AuditActor`
/// (`M-1 §2.1`). On ownership loss, immediately degrades the production PF
/// anchor to lockdown-only so surviving protected apps stay blocked while
/// `<app_port>` and `17893` are released.
struct LiveGatewayListenerChecker {
    gateway_pid: u32,
    gateway_birth_us: u64,
    expected_uid: u32,
    expected_gid: u32,
    expected_path: String,
    app_port: u16,
    anchor: String,
    protected_gid: u32,
}

impl GatewayListenerChecker for LiveGatewayListenerChecker {
    fn check_gateway_listener(&self) -> BoxFuture<'_, Result<(), ListenerResult>> {
        let pid = self.gateway_pid;
        let birth = self.gateway_birth_us;
        let uid = self.expected_uid;
        let gid = self.expected_gid;
        let path = self.expected_path.clone();
        let port = self.app_port;
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                audit::verify_gateway_listener(pid, birth, uid, gid, Some(&path), port)
            })
            .await
            .unwrap_or(Err(ListenerResult::Invalid))
        })
    }

    fn on_gateway_listener_lost(&self, _result: ListenerResult) -> BoxFuture<'_, ()> {
        let anchor = self.anchor.clone();
        let gid = self.protected_gid;
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || pf::apply_lockdown_only(&anchor, gid)).await;
        })
    }
}

/// `serve` subcommand (`§3.2`–`§3.4`): runs the persistent session-scoped
/// root helper RPC + independent `AuditActor` loop until `0x16 Shutdown` or
/// `cfc-gateway` exit (`kqueue(EVFILT_PROC | NOTE_EXIT)`).
#[derive(Debug, Clone)]
struct ServeArgs {
    uid: u32,
    port: u16,
    gateway_pid: u32,
    gateway_birth: u64,
    gateway_pidversion: Option<i32>,
    gateway_path: Option<PathBuf>,
    mode: HelperMode,
    pf_baseline: PfBaseline,
    ipc_fd: Option<RawFd>,
    session_token: Option<String>,
    session_token_fd: Option<RawFd>,
    ready_fd: Option<RawFd>,
}

fn cmd_serve(args: ServeArgs) -> Result<Value, HelperCliError> {
    // Restrictive umask BEFORE creating sockets/files so `admin.sock` binds `0600` atomically.
    // SAFETY: Process-wide umask change at daemon startup before spawning any worker threads.
    unsafe {
        libc::umask(0o077);
    }

    let mut ready_fd: Option<OwnedFd> = match args.ready_fd {
        Some(fd) => {
            if fd < 3 {
                return Err(HelperCliError::new(
                    "E_INVALID_FD",
                    "--ready-fd must be >= 3",
                ));
            }
            set_fd_cloexec(fd)?;
            // SAFETY: Adopting inherited ready-notification pipe FD from `cm-helper prepare`.
            Some(unsafe { OwnedFd::from_raw_fd(fd) })
        }
        None => None,
    };

    let res = cmd_serve_inner(args, &mut ready_fd);
    if let Err(ref err) = res {
        if let Some(rfd) = ready_fd.take() {
            write_ready_fd_and_close(rfd, err.message.as_bytes());
        }
    }
    res
}

fn cmd_serve_inner(
    args: ServeArgs,
    ready_fd: &mut Option<OwnedFd>,
) -> Result<Value, HelperCliError> {
    require_root_euid("serve")?;
    pf::validate_uid(args.uid).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    pf::validate_port(args.port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    let gid = pf::PROTECTED_GID_OFFSET + args.uid;

    let self_exe = current_exe_pidpath()?;
    let expected_gw_path = sibling_macos_binary(&self_exe, "cfc-gateway")?;
    if let Some(ref provided) = args.gateway_path {
        if provided != &expected_gw_path {
            return Err(HelperCliError::new(
                "E_INVALID_PATH",
                "--gateway-path must match sibling cfc-gateway inside the application bundle",
            ));
        }
    }

    let (std_stream, peer) = match (args.ipc_fd, args.session_token, args.session_token_fd) {
        (Some(fd), None, None) => {
            let rv_policy = RendezvousPolicy {
                base_dir: PathBuf::from(RENDEZVOUS_BASE_DIR),
                session_token: String::new(),
                expected_uid: args.uid,
                protected_gid: gid,
                pinned_gateway_pid: args.gateway_pid,
                pinned_gateway_birth_us: args.gateway_birth,
                expected_gateway_path: expected_gw_path,
            };
            adopt_and_verify_ipc_fd(fd, &rv_policy, args.gateway_pidversion)?
        }
        (None, Some(tok), None) => {
            let rv_policy = RendezvousPolicy {
                base_dir: PathBuf::from(RENDEZVOUS_BASE_DIR),
                session_token: tok.clone(),
                expected_uid: args.uid,
                protected_gid: gid,
                pinned_gateway_pid: args.gateway_pid,
                pinned_gateway_birth_us: args.gateway_birth,
                expected_gateway_path: expected_gw_path,
            };
            zeroize_secret_string(tok);
            connect_rendezvous(&rv_policy)?
        }
        (None, None, Some(tok_fd)) => {
            let tok = read_session_token_from_raw_fd(tok_fd, true)?;
            let rv_policy = RendezvousPolicy {
                base_dir: PathBuf::from(RENDEZVOUS_BASE_DIR),
                session_token: tok.clone(),
                expected_uid: args.uid,
                protected_gid: gid,
                pinned_gateway_pid: args.gateway_pid,
                pinned_gateway_birth_us: args.gateway_birth,
                expected_gateway_path: expected_gw_path,
            };
            zeroize_secret_string(tok);
            connect_rendezvous(&rv_policy)?
        }
        _ => {
            return Err(HelperCliError::new(
                "E_INVALID_ARGS",
                "`serve` requires exactly one of --ipc-fd, --session-token, or --session-token-fd",
            ));
        }
    };
    std_stream
        .set_nonblocking(true)
        .map_err(|e| HelperCliError::new("E_IPC_IO", format!("set_nonblocking failed: {e}")))?;

    let anchor = pf::production_anchor(args.uid)
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
    let clock: Arc<dyn AuditClock> = Arc::new(SystemMonotonicClock);

    // External mode NEVER creates /private/var/run/clash-monitor-<uid> or Mihomo (§3.4).
    // In Managed mode, eagerly open `/private/var/run/clash-monitor-<uid>` BEFORE
    // entering the Tokio runtime and binding `admin.sock` so startup never hits `ENOENT`.
    let managed = if args.mode == HelperMode::Managed {
        let rt_cfg = RuntimeDirConfig::production(args.uid)
            .map_err(|e| HelperCliError::new("E_RUNTIME_DIR", e.to_string()))?;
        let mihomo_src = mihomo_runner::locate_bundle_mihomo(&self_exe).ok();
        let ctrl = Arc::new(ManagedCoreController::new(ManagedRuntimeConfig {
            runtime_dir_config: rt_cfg,
            mihomo_source_path: mihomo_src,
            expected_mihomo_sha256: PINNED_MIHOMO_SHA256.map(ToOwned::to_owned),
            proxy_port: MANAGED_UPSTREAM_PORT,
            drop_to_nobody: true,
            use_external_mock_core: false,
            listener_checker: None,
            clock: Arc::clone(&clock),
            admin_sock_self_path: Some(self_exe.clone()),
        }));
        let _ = ctrl.ensure_runtime_dir_open()?;
        Some(ctrl)
    } else {
        None
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("cm-helper")
        .build()
        .map_err(|e| HelperCliError::new("E_RUNTIME", format!("tokio runtime init failed: {e}")))?;

    let audit_baseline = AuditPfBaseline::for_uid(
        args.uid,
        args.pf_baseline[0].clone(),
        args.pf_baseline[1].clone(),
    );
    let gw_checker: Arc<dyn GatewayListenerChecker> = Arc::new(LiveGatewayListenerChecker {
        gateway_pid: peer.pid,
        gateway_birth_us: peer.birth_us,
        expected_uid: peer.uid,
        expected_gid: peer.gid,
        expected_path: peer.path.clone(),
        app_port: args.port,
        anchor: anchor.clone(),
        protected_gid: gid,
    });
    let session_ready_fd = ready_fd.take();

    let session_result = rt.block_on(async move {
        let tokio_stream = TokioUnixStream::from_std(std_stream)
            .map_err(|e| HelperCliError::new("E_IPC_IO", e.to_string()))?;

        let pf_checker: Arc<dyn PfChecker> = Arc::new(PfctlVerifier::new(audit_baseline));
        let process_source: Arc<dyn ProcessSnapshotSource> = Arc::new(LiveFfiProcessSource);
        let exit_waiter: Arc<dyn ProcExitWaiter> = Arc::new(KqueueExitWaiter);

        // Always start detached background Santa auditor so mid-session
        // Santa enrollment is audited automatically without blocking AuditActor.
        let santa_rx = {
            let (stx, srx) = watch::channel(None);
            if let Ok(handle) = SantaAuditor::spawn_background(args.uid) {
                tokio::spawn(async move {
                    loop {
                        let sample = handle.sample().and_then(|s| serde_json::to_value(s).ok());
                        if stx.send(sample).is_err() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                });
                Some(srx)
            } else {
                None
            }
        };

        let session_cfg = ServeSessionConfig {
            uid: args.uid,
            app_port: args.port,
            mode: args.mode,
            pf_baseline: args.pf_baseline,
            mihomo_sha256: PINNED_MIHOMO_SHA256.map(ToOwned::to_owned),
            pinned_gateway: peer,
            audit_interval_ns: audit::AUDIT_INTERVAL_NS,
            exit_wait_limit_ns: audit::EXIT_WAIT_LIMIT_NS,
            recheck_limit_ns: audit::RECHECK_LIMIT_NS,
            watch_gateway_exit: true,
        };

        run_serve_session_with_hooks(
            tokio_stream,
            session_cfg,
            clock,
            pf_checker,
            process_source,
            exit_waiter,
            managed,
            Some(gw_checker),
            santa_rx,
            None,
            session_ready_fd,
        )
        .await
    });

    // On ALL `cmd_serve` exits (crash, EOF, AND clean `0x16 Shutdown`),
    // unconditionally transition the production PF anchor to 1-line
    // lockdown-only degradation (`block out quick ... group <gid>`) so any
    // surviving protected apps stay blocked while releasing `<app_port>` and
    // `17893` so no rogue listener can inherit an active `pass` rule (§2.1).
    let lockdown_res = pf::apply_lockdown_only(&anchor, gid);

    let outcome = session_result?;
    if let Err(e) = lockdown_res {
        return Err(HelperCliError::new(
            e.code(),
            format!("failed applying PF lockdown-only rules on serve exit: {e}"),
        ));
    }

    Ok(json!({
        "ok": true,
        "clean_shutdown": outcome.clean_shutdown,
        "gateway_exited": outcome.gateway_exited,
        "heartbeats_written": outcome.heartbeats_written,
        "rpcs_handled": outcome.rpcs_handled,
    }))
}

// ===========================================================================
// Non-Root Automated Verification (`--self-check-frames`)
// ===========================================================================

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn generate_32hex_token() -> String {
    let mut raw = [0u8; 16];
    // SAFETY: Darwin `arc4random_buf` fills writable memory infallibly.
    unsafe {
        libc::arc4random_buf(raw.as_mut_ptr().cast::<libc::c_void>(), raw.len());
    }
    hex_lower(&raw)
}

fn sample_selfcheck_stage1_bytes() -> (Vec<u8>, String) {
    let val = json!({
        "mode": "global",
        "allow-lan": false,
        "bind-address": "127.0.0.1",
        "port": 0,
        "socks-port": 0,
        "mixed-port": 0,
        "redir-port": 0,
        "tproxy-port": 0,
        "log-level": "warning",
        "ipv6": false,
        "find-process-mode": "off",
        "tcp-concurrent": false,
        "unified-delay": true,
        "geo-auto-update": false,
        "geodata-mode": false,
        "profile": {
            "store-selected": false,
            "store-fake-ip": false
        },
        "tun": {
            "enable": false,
            "auto-route": false,
            "auto-detect-interface": false
        },
        "dns": {
            "enable": true,
            "ipv6": false,
            "use-hosts": false,
            "use-system-hosts": false,
            "enhanced-mode": "redir-host",
            "prefer-h3": false,
            "respect-rules": false,
            "fallback": [],
            "fallback-filter": { "geoip": false },
            "nameserver": ["https://1.1.1.1/dns-query#GLOBAL"],
            "proxy-server-nameserver": ["tcp://127.0.0.1:1"],
            "default-nameserver": ["127.0.0.1:1"]
        },
        "proxies": [
            {
                "name": "node-a",
                "type": "vless",
                "server": "198.51.100.10",
                "port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": true,
                "servername": "edge.example.com",
                "udp": false,
                "skip-cert-verify": false
            }
        ],
        "proxy-groups": [
            {
                "name": "Protected Entry",
                "type": "select",
                "proxies": ["node-a"]
            }
        ],
        "listeners": [
            {
                "name": "managed-loopback",
                "type": "mixed",
                "listen": "127.0.0.1",
                "port": 17893,
                "proxy": "Protected Entry",
                "udp": false
            }
        ],
        "rules": []
    });
    let digest = config::compute_managed_config_digest_v2(&val).expect("valid selfcheck digest");
    let bytes = config::canonical_json_bytes(&val).expect("valid canonical json");
    (bytes, digest)
}

struct AlwaysOkPfChecker;
impl PfChecker for AlwaysOkPfChecker {
    fn verify_pf(&self) -> BoxFuture<'_, Result<(), AuditError>> {
        Box::pin(async { Ok(()) })
    }
}

struct CleanProcessSource {
    uid: u32,
    gid: u32,
}
impl ProcessSnapshotSource for CleanProcessSource {
    fn capture_snapshot(
        &self,
        _uid: u32,
        _gid: u32,
    ) -> BoxFuture<'_, Result<ffi::AuditSnapshot, String>> {
        let uid = self.uid;
        let gid = self.gid;
        Box::pin(async move {
            Ok(ffi::AuditSnapshot {
                processes: vec![ffi::ProcessRecord {
                    pid: 4242,
                    parent: 1,
                    uid,
                    ruid: uid,
                    gid,
                    rgid: gid,
                    birth: 1_700_000_000_000_000,
                }],
                ps_evidence: None,
            })
        })
    }
}

struct NoopExitWaiter;
impl ProcExitWaiter for NoopExitWaiter {
    fn wait_for_exit(&self, _pid: u32, _timeout_ns: u64) -> BoxFuture<'_, audit::ProcExitWait> {
        Box::pin(async { audit::ProcExitWait::Exited })
    }
}

/// Non-root automated self-check (`cm-helper --self-check-frames`):
/// verifies:
/// 1. All 13 multiplexed binary frame kinds (`0x01..0x20`) roundtrip cleanly.
/// 2. One-shot rendezvous connect over `/private/tmp/clash-monitor-<32hex>/helper.sock`
///    with `O_NOFOLLOW_ANY` `0700` dir verification + `cm_peer_audit_info` bidirectional auth.
/// 3. Live async multiplexed RPC session with decoupled `AuditActor` emitting
///    prioritized `0x03 Heartbeat`, `0x17 QueryAuditSample`, `0x18 VerifyFirewallBaseline`,
///    `0x10..=0x15` external-mode `ERR_MODE_MISMATCH` enforcement, and `0x16 Shutdown`.
fn run_self_check_frames() -> Result<Value, HelperCliError> {
    let hex_a = "a".repeat(64);
    let hex_b = "b".repeat(64);
    let (stage1_bytes, digest_v2) = sample_selfcheck_stage1_bytes();

    // 1. Roundtrip all 13 frame kinds (`0x01..0x20`).
    let frames_to_verify: Vec<(FrameKind, Vec<u8>)> = vec![
        (
            FrameKind::Hello,
            HelperMessage::Hello(HelloPayload {
                protocol: IPC_PROTOCOL_VERSION,
                helper_pid: 1001,
                mode: HelperMode::External,
                pf_baseline: [hex_a.clone(), hex_b.clone()],
                mihomo_sha256: None,
            })
            .encode_json_frame()
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
        (
            FrameKind::HelloAck,
            HelperMessage::HelloAck(HelloAckPayload {
                protocol: IPC_PROTOCOL_VERSION,
                gateway_pid: 2002,
                gateway_port: 45678,
                mode: HelperMode::External,
            })
            .encode_json_frame()
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
        (
            FrameKind::Heartbeat,
            HelperMessage::Heartbeat(HeartbeatPayload {
                seq: 1,
                checked_monotonic_ns: ffi::monotonic_now_ns(),
                ok: true,
                reason: None,
                pf_ok: true,
                process_count: 1,
                recheck_ps: false,
                santa: None,
                updates: None,
                mihomo: None,
            })
            .encode_json_frame()
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
        (
            FrameKind::ApplyManagedConfigBytes,
            config::encode_apply_managed_config_frame(
                &ApplyManagedConfigMeta {
                    version: IPC_PROTOCOL_VERSION,
                    expected_digest_v2: digest_v2,
                    expected_mode: HelperMode::Managed,
                    request_id: 10,
                    expected_sha256: Some(config::sha256_hex(&stage1_bytes)),
                },
                &stage1_bytes,
            )
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
        (
            FrameKind::StopManagedCore,
            HelperMessage::StopManagedCore(StopManagedCorePayload {
                action: Some("stop_managed_core".to_owned()),
                request_id: 11,
                reason: Some("self-check".to_owned()),
            })
            .encode_json_frame()
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
        (
            FrameKind::GetConfigs,
            HelperMessage::GetConfigs(GetConfigsPayload { req_id: 12 })
                .encode_json_frame()
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
        (
            FrameKind::GetProxies,
            HelperMessage::GetProxies(GetProxiesPayload { req_id: 13 })
                .encode_json_frame()
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
        (
            FrameKind::ProxySelect,
            HelperMessage::ProxySelect(ProxySelectPayload {
                req_id: 14,
                group: "Protected Entry".to_owned(),
                member: "node-a".to_owned(),
            })
            .encode_json_frame()
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
        (
            FrameKind::DelayProbe,
            HelperMessage::DelayProbe(DelayProbePayload {
                req_id: 15,
                proxy: "node-a".to_owned(),
                url: config::ALLOWED_TEST_URLS[0].to_owned(),
                timeout_ms: 3500,
            })
            .encode_json_frame()
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
        (
            FrameKind::Shutdown,
            HelperMessage::Shutdown(ShutdownPayload { req_id: 16 })
                .encode_json_frame()
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
        (
            FrameKind::QueryAuditSample,
            HelperMessage::QueryAuditSample(QueryAuditSamplePayload {
                action: Some("query_audit_sample".to_owned()),
                request_id: 17,
            })
            .encode_json_frame()
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
        (
            FrameKind::VerifyFirewallBaseline,
            HelperMessage::VerifyFirewallBaseline(VerifyFirewallBaselinePayload {
                action: Some("verify_firewall_baseline".to_owned()),
                request_id: 18,
                app_port: Some(45678),
                expected_mode: Some(HelperMode::External),
                expected_parent_sha256: Some(hex_a.clone()),
                expected_anchor_sha256: Some(hex_b.clone()),
            })
            .encode_json_frame()
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
        (
            FrameKind::Response,
            HelperMessage::Response(rpc_ok(20, json!({ "status": "ok" })))
                .encode_json_frame()
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?,
        ),
    ];

    for (expected_kind, encoded) in &frames_to_verify {
        let raw = config::decode_single_frame(encoded)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        if raw.kind != *expected_kind {
            return Err(HelperCliError::new(
                "E_SELF_CHECK",
                format!(
                    "frame kind mismatch: expected 0x{:02x}, got 0x{:02x}",
                    *expected_kind as u8, raw.kind as u8
                ),
            ));
        }
        let decoded = HelperMessage::decode_raw_frame(&raw)
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        if decoded.frame_kind() != *expected_kind {
            return Err(HelperCliError::new(
                "E_SELF_CHECK",
                "decoded message frame kind mismatch",
            ));
        }
    }

    // 2. Real one-shot rendezvous connect in `/private/tmp/clash-monitor-<32hex>/helper.sock`
    //    with bidirectional `cm_peer_audit_info` (`LOCAL_PEERTOKEN` + `birth_us` + `proc_pidpath`).
    let token = generate_32hex_token();
    let dir_path = rendezvous_dir_path(Path::new(RENDEZVOUS_BASE_DIR), &token)?;
    let sock_path = dir_path.join(RENDEZVOUS_SOCK_NAME);
    let c_dir = cstring_from_path(&dir_path)?;
    if unsafe { libc::mkdir(c_dir.as_ptr(), 0o700) } != 0 {
        return Err(HelperCliError::new(
            "E_SELF_CHECK",
            format!("mkdir rendezvous dir failed: {}", io::Error::last_os_error()),
        ));
    }
    let _ = fs::set_permissions(&dir_path, fs::Permissions::from_mode(0o700));

    let rv_res = (|| -> Result<(StdUnixStream, StdUnixStream, AuthenticatedPeer, AuthenticatedPeer), HelperCliError> {
        let listener = StdUnixListener::bind(&sock_path)
            .map_err(|e| HelperCliError::new("E_SELF_CHECK", format!("bind helper.sock: {e}")))?;
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));

        let self_pid = unsafe { libc::getpid() } as u32;
        let self_uid = unsafe { libc::geteuid() };
        let self_gid = unsafe { libc::getegid() };
        let self_exe = current_exe_pidpath()?;
        let self_birth = ffi::process_birth(
            self_pid as i32,
            self_uid,
            self_gid,
            self_exe.to_str(),
        )
        .ok_or_else(|| {
            HelperCliError::new("E_SELF_CHECK", "failed reading self process_birth")
        })?;

        let policy = RendezvousPolicy {
            base_dir: PathBuf::from(RENDEZVOUS_BASE_DIR),
            session_token: token.clone(),
            expected_uid: self_uid,
            protected_gid: pf::PROTECTED_GID_OFFSET + self_uid,
            pinned_gateway_pid: self_pid,
            pinned_gateway_birth_us: self_birth,
            expected_gateway_path: self_exe.clone(),
        };

        let dir_clone = dir_path.clone();
        let exe_clone = self_exe.clone();
        let accept_handle = std::thread::spawn(move || {
            accept_rendezvous_oneshot(listener, &dir_clone, self_uid, Some(&exe_clone))
        });

        let (helper_stream, helper_seen_peer) = connect_rendezvous(&policy)?;
        let (gw_stream, gw_seen_peer) = accept_handle
            .join()
            .map_err(|_| HelperCliError::new("E_SELF_CHECK", "accept thread panicked"))??;

        // Verify one-shot unlink + rmdir already happened on accept!
        if dir_path.exists() {
            return Err(HelperCliError::new(
                "E_SELF_CHECK",
                "rendezvous directory still exists after one-shot accept",
            ));
        }

        Ok((helper_stream, gw_stream, helper_seen_peer, gw_seen_peer))
    })();

    // Ensure cleanup even on error.
    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_dir(&dir_path);

    let (helper_std, gw_std, helper_peer, gw_peer) = rv_res?;
    helper_std
        .set_nonblocking(true)
        .map_err(|e| HelperCliError::new("E_SELF_CHECK", e.to_string()))?;
    gw_std
        .set_nonblocking(true)
        .map_err(|e| HelperCliError::new("E_SELF_CHECK", e.to_string()))?;

    // 3. Full async multiplexed RPC loop roundtrip (`Hello` -> `HelloAck` ->
    //    `Heartbeat` -> `QueryAuditSample` -> `VerifyFirewallBaseline` -> `Shutdown`).
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| HelperCliError::new("E_SELF_CHECK", e.to_string()))?;

    let (outcome, saw_heartbeat) = rt.block_on(async move {
        let helper_stream = TokioUnixStream::from_std(helper_std)
            .map_err(|e| HelperCliError::new("E_SELF_CHECK", e.to_string()))?;
        let mut gw_stream = TokioUnixStream::from_std(gw_std)
            .map_err(|e| HelperCliError::new("E_SELF_CHECK", e.to_string()))?;

        let uid = helper_peer.uid;
        let gid = pf::PROTECTED_GID_OFFSET + uid;
        let session_cfg = ServeSessionConfig {
            uid,
            app_port: 45678,
            mode: HelperMode::External,
            pf_baseline: [hex_a.clone(), hex_b.clone()],
            mihomo_sha256: None,
            pinned_gateway: helper_peer.clone(),
            audit_interval_ns: 60 * 1_000_000,
            exit_wait_limit_ns: audit::EXIT_WAIT_LIMIT_NS,
            recheck_limit_ns: audit::RECHECK_LIMIT_NS,
            watch_gateway_exit: false,
        };

        let server_task = tokio::spawn(run_serve_session(
            helper_stream,
            session_cfg,
            Arc::new(SystemMonotonicClock),
            Arc::new(AlwaysOkPfChecker),
            Arc::new(CleanProcessSource { uid, gid }),
            Arc::new(NoopExitWaiter),
            None,
            None,
            None,
        ));

        // Gateway reads `0x01 Hello`.
        let hello_raw = config::read_frame_async_timeout(&mut gw_stream)
            .await
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        match HelperMessage::decode_raw_frame(&hello_raw) {
            Ok(HelperMessage::Hello(h)) if h.protocol == IPC_PROTOCOL_VERSION => {}
            other => {
                return Err(HelperCliError::new(
                    "E_SELF_CHECK",
                    format!("unexpected Hello: {other:?}"),
                ));
            }
        }

        // Gateway sends `0x02 HelloAck`.
        let ack_wire = HelperMessage::HelloAck(HelloAckPayload {
            protocol: IPC_PROTOCOL_VERSION,
            gateway_pid: helper_peer.pid,
            gateway_port: 45678,
            mode: HelperMode::External,
        })
        .encode_json_frame()
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        gw_stream
            .write_all(&ack_wire)
            .await
            .map_err(|e| HelperCliError::new("E_SELF_CHECK", e.to_string()))?;

        // Gateway sends `0x17 QueryAuditSample` & `0x18 VerifyFirewallBaseline` & `0x16 Shutdown`.
        let q_wire = HelperMessage::QueryAuditSample(QueryAuditSamplePayload {
            action: Some("query_audit_sample".to_owned()),
            request_id: 101,
        })
        .encode_json_frame()
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        gw_stream
            .write_all(&q_wire)
            .await
            .map_err(|e| HelperCliError::new("E_SELF_CHECK", e.to_string()))?;

        let v_wire = HelperMessage::VerifyFirewallBaseline(VerifyFirewallBaselinePayload {
            action: Some("verify_firewall_baseline".to_owned()),
            request_id: 102,
            app_port: Some(45678),
            expected_mode: Some(HelperMode::External),
            expected_parent_sha256: Some(hex_a),
            expected_anchor_sha256: Some(hex_b),
        })
        .encode_json_frame()
        .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        gw_stream
            .write_all(&v_wire)
            .await
            .map_err(|e| HelperCliError::new("E_SELF_CHECK", e.to_string()))?;

        let mut saw_hb = false;
        let mut saw_q = false;
        let mut saw_v = false;

        for _ in 0..32 {
            let f = config::read_frame_async_timeout(&mut gw_stream)
                .await
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            match HelperMessage::decode_raw_frame(&f)
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?
            {
                HelperMessage::Heartbeat(hb) if hb.ok && hb.pf_ok => saw_hb = true,
                HelperMessage::Response(r) if r.req_id == 101 && r.ok => saw_q = true,
                HelperMessage::Response(r) if r.req_id == 102 && r.ok => saw_v = true,
                _ => {}
            }
            if saw_hb && saw_q && saw_v {
                break;
            }
        }
        if !(saw_hb && saw_q && saw_v) {
            return Err(HelperCliError::new(
                "E_SELF_CHECK",
                format!("incomplete RPC roundtrip: hb={saw_hb} q={saw_q} v={saw_v}"),
            ));
        }

        let s_wire = HelperMessage::Shutdown(ShutdownPayload { req_id: 199 })
            .encode_json_frame()
            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
        gw_stream
            .write_all(&s_wire)
            .await
            .map_err(|e| HelperCliError::new("E_SELF_CHECK", e.to_string()))?;

        let mut saw_shutdown_ack = false;
        for _ in 0..16 {
            let f = config::read_frame_async_timeout(&mut gw_stream)
                .await
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            if let Ok(HelperMessage::Response(r)) = HelperMessage::decode_raw_frame(&f) {
                if r.req_id == 199 && r.ok {
                    saw_shutdown_ack = true;
                    break;
                }
            }
        }
        if !saw_shutdown_ack {
            return Err(HelperCliError::new(
                "E_SELF_CHECK",
                "missing Shutdown response frame",
            ));
        }

        let outcome = server_task
            .await
            .map_err(|e| HelperCliError::new("E_SELF_CHECK", format!("serve task join: {e}")))??;
        Ok((outcome, saw_hb))
    })?;

    Ok(json!({
        "ok": true,
        "self_check": "frames",
        "protocol": IPC_PROTOCOL_VERSION,
        "frames_verified": frames_to_verify.len(),
        "rendezvous_bidirectional_auth": true,
        "peer_pid": gw_peer.pid,
        "peer_pidversion": gw_peer.pid_version,
        "heartbeat_received": saw_heartbeat,
        "clean_shutdown": outcome.clean_shutdown,
        "heartbeats_written": outcome.heartbeats_written,
        "rpcs_handled": outcome.rpcs_handled,
    }))
}

// ===========================================================================
// Fixed CLI Parser (Strict Subcommand Whitelist)
// ===========================================================================

#[derive(Debug, Clone)]
enum CliCommand {
    Help,
    Version,
    SelfCheckFrames,
    Prepare(PrepareArgs),
    Launch(LaunchArgs),
    Selftest {
        uid: u32,
    },
    Verify {
        uid: u32,
        port: u16,
        blocked_port: u16,
        mode: HelperMode,
    },
    Serve(ServeArgs),
    Probe {
        uid: u32,
        gid: u32,
        port: u16,
        descendant_check_port: Option<u16>,
    },
    Exec {
        uid: u32,
        gid: u32,
        port: u16,
        target: AppTarget,
        status_fd: RawFd,
        binary: Option<PathBuf>,
    },
    Vpn {
        uid: u32,
        gid: u32,
        port: u16,
        mode: LaunchMode,
    },
    Code {
        uid: u32,
        gid: u32,
        port: u16,
        gateway_pid: u32,
    },
    Smoke {
        uid: u32,
        gid: u32,
        port: u16,
    },
}

fn usage_text() -> &'static str {
    "Usage: cm-helper <subcommand> [options]\n\n\
     Privileged subcommands (require euid=0):\n  \
       prepare   --uid <500..2500> --port <p> [--blocked-port <bp>] [--gateway-pid <pid>]\n            \
                 [--gateway-birth <us>] [--mode external|managed]\n            \
                 [--session-token <32hex> | --session-token-fd <fd> | --session-token-stdin]\n            \
                 [--enable-santa] [--verify-isolation]\n  \
       launch    --uid <500..2500> --port <p> --target chrome|claude [--blocked-port <bp>]\n            \
                 [--mode external|managed|cm-core] [--binary <abs_path>]\n  \
       selftest  --uid <500..2500> [--port <p>]\n  \
       verify    --uid <500..2500> --port <p> --blocked-port <bp> [--mode external|managed]\n  \
       serve     --uid <500..2500> --port <p> --gateway-pid <pid> --gateway-birth <us>\n            \
                 --mode external|managed --pf-root-sha256 <hex64> --pf-anchor-sha256 <hex64>\n            \
                 (--ipc-fd <fd> | --session-token <32hex> | --session-token-fd <fd>)\n            \
                 [--ready-fd <fd>] [--gateway-pidversion <i32>] [--gateway-path <path>]\n  \
       _probe    --uid <uid> --gid <gid> --port <p> [--descendant-check-port <p>]\n  \
       _exec     --uid <uid> --gid <gid> --port <p> --target chrome|claude --status-fd <fd> [--binary <path>]\n  \
       _vpn      --uid <uid> --gid <gid> --port <p> [--mode external|managed|cm-core]\n  \
       _code     --uid <uid> --gid <gid> --port <p> --gateway-pid <pid>\n  \
       _smoke    --uid <uid> --gid <gid> --port <p>\n\n\
     Non-root diagnostic flags:\n  \
       --self-check-frames   Verify binary frame codec, rendezvous auth, and RPC loop\n  \
       --help | --version\n"
}

fn parse_mode_str(raw: &str) -> Result<HelperMode, HelperCliError> {
    match raw {
        "external" | "external_tun" => Ok(HelperMode::External),
        "managed" | "builtin_app_only" => Ok(HelperMode::Managed),
        other => Err(HelperCliError::new(
            "E_INVALID_ARGS",
            format!("invalid --mode {other:?} (expected external|managed)"),
        )),
    }
}

fn parse_launch_mode_str(raw: &str) -> Result<LaunchMode, HelperCliError> {
    match raw {
        "external" | "external_tun" => Ok(LaunchMode::External),
        "managed" | "builtin_app_only" => Ok(LaunchMode::Managed),
        "cm-core" | "cm_core" => Ok(LaunchMode::CmCore),
        other => Err(HelperCliError::new(
            "E_INVALID_ARGS",
            format!("invalid --mode {other:?} (expected external|managed|cm-core)"),
        )),
    }
}

fn parse_target_str(raw: &str) -> Result<AppTarget, HelperCliError> {
    match raw {
        "chrome" => Ok(AppTarget::Chrome),
        "claude" => Ok(AppTarget::Claude),
        other => Err(HelperCliError::new(
            "E_INVALID_ARGS",
            format!("invalid --target {other:?} (expected chrome|claude)"),
        )),
    }
}

fn next_arg<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, HelperCliError> {
    if *idx + 1 >= args.len() {
        return Err(HelperCliError::new(
            "E_INVALID_ARGS",
            format!("flag {flag} requires a value"),
        ));
    }
    *idx += 1;
    Ok(args[*idx].as_str())
}

fn parse_u32_flag(val: &str, flag: &str) -> Result<u32, HelperCliError> {
    val.parse::<u32>()
        .map_err(|_| HelperCliError::new("E_INVALID_ARGS", format!("invalid integer for {flag}")))
}

fn parse_u64_flag(val: &str, flag: &str) -> Result<u64, HelperCliError> {
    val.parse::<u64>()
        .map_err(|_| HelperCliError::new("E_INVALID_ARGS", format!("invalid u64 for {flag}")))
}

fn parse_i32_flag(val: &str, flag: &str) -> Result<i32, HelperCliError> {
    val.parse::<i32>()
        .map_err(|_| HelperCliError::new("E_INVALID_ARGS", format!("invalid i32 for {flag}")))
}

fn parse_u16_flag(val: &str, flag: &str) -> Result<u16, HelperCliError> {
    val.parse::<u16>()
        .map_err(|_| HelperCliError::new("E_INVALID_ARGS", format!("invalid port for {flag}")))
}

fn parse_cli_args(args: &[String]) -> Result<CliCommand, HelperCliError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(HelperCliError::new(
            "E_MISSING_SUBCOMMAND",
            "missing subcommand (run with --help for usage)",
        ));
    };

    match first {
        "-h" | "--help" => {
            if args.len() != 1 {
                return Err(HelperCliError::new("E_INVALID_ARGS", "unexpected extra arguments"));
            }
            Ok(CliCommand::Help)
        }
        "-V" | "--version" => {
            if args.len() != 1 {
                return Err(HelperCliError::new("E_INVALID_ARGS", "unexpected extra arguments"));
            }
            Ok(CliCommand::Version)
        }
        "--self-check-frames" => {
            if args.len() != 1 {
                return Err(HelperCliError::new(
                    "E_INVALID_ARGS",
                    "--self-check-frames accepts no additional arguments",
                ));
            }
            Ok(CliCommand::SelfCheckFrames)
        }
        "prepare" => {
            let mut uid = None;
            let mut port = None;
            let mut blocked_port = None;
            let mut gateway_pid = None;
            let mut gateway_birth = None;
            let mut mode = HelperMode::External;
            let mut session_token = None;
            let mut session_token_fd = None;
            let mut session_token_stdin = false;
            let mut enable_santa = false;
            let mut verify_isolation = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--uid" => uid = Some(parse_u32_flag(next_arg(args, &mut i, "--uid")?, "--uid")?),
                    "--port" => {
                        port = Some(parse_u16_flag(next_arg(args, &mut i, "--port")?, "--port")?)
                    }
                    "--blocked-port" => {
                        blocked_port = Some(parse_u16_flag(
                            next_arg(args, &mut i, "--blocked-port")?,
                            "--blocked-port",
                        )?)
                    }
                    "--gateway-pid" => {
                        gateway_pid = Some(parse_u32_flag(
                            next_arg(args, &mut i, "--gateway-pid")?,
                            "--gateway-pid",
                        )?)
                    }
                    "--gateway-birth" => {
                        gateway_birth = Some(parse_u64_flag(
                            next_arg(args, &mut i, "--gateway-birth")?,
                            "--gateway-birth",
                        )?)
                    }
                    "--mode" => mode = parse_mode_str(next_arg(args, &mut i, "--mode")?)?,
                    "--session-token" | "--watch-token" => {
                        let tok = next_arg(args, &mut i, "--session-token")?;
                        if !is_valid_session_token(tok) {
                            return Err(HelperCliError::new(
                                "E_INVALID_TOKEN",
                                "session token must be 32 lowercase hex characters",
                            ));
                        }
                        session_token = Some(tok.to_owned());
                    }
                    "--session-token-fd" => {
                        let fd = parse_i32_flag(
                            next_arg(args, &mut i, "--session-token-fd")?,
                            "--session-token-fd",
                        )?;
                        if fd < 3 {
                            return Err(HelperCliError::new(
                                "E_INVALID_FD",
                                "--session-token-fd must be >= 3",
                            ));
                        }
                        session_token_fd = Some(fd);
                    }
                    "--session-token-stdin" => session_token_stdin = true,
                    "--enable-santa" => enable_santa = true,
                    "--verify-isolation" => verify_isolation = true,
                    "--target" => {
                        let _ = parse_target_str(next_arg(args, &mut i, "--target")?)?;
                    }
                    other => {
                        return Err(HelperCliError::new(
                            "E_UNKNOWN_FLAG",
                            format!("unknown flag for prepare: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            let token_sources = usize::from(session_token.is_some())
                + usize::from(session_token_fd.is_some())
                + usize::from(session_token_stdin);
            if token_sources > 1 {
                return Err(HelperCliError::new(
                    "E_INVALID_ARGS",
                    "prepare accepts at most one of --session-token, --session-token-fd, or --session-token-stdin",
                ));
            }
            let uid = uid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "prepare requires --uid"))?;
            let port = port.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "prepare requires --port"))?;
            pf::validate_uid(uid).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            Ok(CliCommand::Prepare(PrepareArgs {
                uid,
                port,
                blocked_port,
                gateway_pid,
                gateway_birth,
                mode,
                session_token,
                session_token_fd,
                session_token_stdin,
                enable_santa,
                verify_isolation,
            }))
        }
        "launch" => {
            let mut uid = None;
            let mut port = None;
            let mut blocked_port = None;
            let mut target = None;
            let mut mode = LaunchMode::External;
            let mut binary = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--uid" => uid = Some(parse_u32_flag(next_arg(args, &mut i, "--uid")?, "--uid")?),
                    "--port" => {
                        port = Some(parse_u16_flag(next_arg(args, &mut i, "--port")?, "--port")?)
                    }
                    "--blocked-port" => {
                        blocked_port = Some(parse_u16_flag(
                            next_arg(args, &mut i, "--blocked-port")?,
                            "--blocked-port",
                        )?)
                    }
                    "--target" => {
                        target = Some(parse_target_str(next_arg(args, &mut i, "--target")?)?)
                    }
                    "--mode" => mode = parse_launch_mode_str(next_arg(args, &mut i, "--mode")?)?,
                    "--binary" => {
                        let p = PathBuf::from(next_arg(args, &mut i, "--binary")?);
                        if !p.is_absolute()
                            || p.components().any(|c| matches!(c, Component::ParentDir))
                        {
                            return Err(HelperCliError::new(
                                "E_INVALID_PATH",
                                "--binary must be a clean absolute path without '..'",
                            ));
                        }
                        binary = Some(p);
                    }
                    other => {
                        return Err(HelperCliError::new(
                            "E_UNKNOWN_FLAG",
                            format!("unknown flag for launch: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            let uid = uid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "launch requires --uid"))?;
            let port = port.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "launch requires --port"))?;
            let target = target.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "launch requires --target"))?;
            pf::validate_uid(uid).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            Ok(CliCommand::Launch(LaunchArgs {
                uid,
                port,
                blocked_port,
                target,
                mode,
                binary,
            }))
        }
        "selftest" => {
            let mut uid = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--uid" => uid = Some(parse_u32_flag(next_arg(args, &mut i, "--uid")?, "--uid")?),
                    "--port" => {
                        let p = parse_u16_flag(next_arg(args, &mut i, "--port")?, "--port")?;
                        pf::validate_port(p)
                            .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
                    }
                    other => {
                        return Err(HelperCliError::new(
                            "E_UNKNOWN_FLAG",
                            format!("unknown flag for selftest: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            let uid = uid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "selftest requires --uid"))?;
            pf::validate_uid(uid).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            Ok(CliCommand::Selftest { uid })
        }
        "verify" => {
            let mut uid = None;
            let mut port = None;
            let mut blocked_port = None;
            let mut mode = HelperMode::External;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--uid" => uid = Some(parse_u32_flag(next_arg(args, &mut i, "--uid")?, "--uid")?),
                    "--port" => {
                        port = Some(parse_u16_flag(next_arg(args, &mut i, "--port")?, "--port")?)
                    }
                    "--blocked-port" => {
                        blocked_port = Some(parse_u16_flag(
                            next_arg(args, &mut i, "--blocked-port")?,
                            "--blocked-port",
                        )?)
                    }
                    "--mode" => mode = parse_mode_str(next_arg(args, &mut i, "--mode")?)?,
                    other => {
                        return Err(HelperCliError::new(
                            "E_UNKNOWN_FLAG",
                            format!("unknown flag for verify: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            let uid = uid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "verify requires --uid"))?;
            let port = port.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "verify requires --port"))?;
            let blocked_port = blocked_port
                .ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "verify requires --blocked-port"))?;
            pf::validate_uid(uid).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            pf::validate_port(blocked_port)
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            Ok(CliCommand::Verify {
                uid,
                port,
                blocked_port,
                mode,
            })
        }
        "serve" => {
            let mut uid = None;
            let mut port = None;
            let mut gateway_pid = None;
            let mut gateway_birth = None;
            let mut gateway_pidversion = None;
            let mut gateway_path = None;
            let mut mode = None;
            let mut pf_root = None;
            let mut pf_anchor = None;
            let mut ipc_fd = None;
            let mut session_token = None;
            let mut session_token_fd = None;
            let mut ready_fd = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--uid" => uid = Some(parse_u32_flag(next_arg(args, &mut i, "--uid")?, "--uid")?),
                    "--port" => {
                        port = Some(parse_u16_flag(next_arg(args, &mut i, "--port")?, "--port")?)
                    }
                    "--gateway-pid" => {
                        gateway_pid = Some(parse_u32_flag(
                            next_arg(args, &mut i, "--gateway-pid")?,
                            "--gateway-pid",
                        )?)
                    }
                    "--gateway-birth" => {
                        gateway_birth = Some(parse_u64_flag(
                            next_arg(args, &mut i, "--gateway-birth")?,
                            "--gateway-birth",
                        )?)
                    }
                    "--gateway-pidversion" => {
                        gateway_pidversion = Some(parse_i32_flag(
                            next_arg(args, &mut i, "--gateway-pidversion")?,
                            "--gateway-pidversion",
                        )?)
                    }
                    "--gateway-path" => {
                        let p = PathBuf::from(next_arg(args, &mut i, "--gateway-path")?);
                        if !p.is_absolute()
                            || p.components().any(|c| matches!(c, Component::ParentDir))
                        {
                            return Err(HelperCliError::new(
                                "E_INVALID_PATH",
                                "--gateway-path must be a clean absolute path without '..'",
                            ));
                        }
                        gateway_path = Some(p);
                    }
                    "--mode" => mode = Some(parse_mode_str(next_arg(args, &mut i, "--mode")?)?),
                    "--pf-root-sha256" => {
                        let h = next_arg(args, &mut i, "--pf-root-sha256")?;
                        if !config::is_valid_sha256_hex(h) {
                            return Err(HelperCliError::new(
                                "E_INVALID_DIGEST",
                                "--pf-root-sha256 must be 64 lowercase hex characters",
                            ));
                        }
                        pf_root = Some(h.to_owned());
                    }
                    "--pf-anchor-sha256" => {
                        let h = next_arg(args, &mut i, "--pf-anchor-sha256")?;
                        if !config::is_valid_sha256_hex(h) {
                            return Err(HelperCliError::new(
                                "E_INVALID_DIGEST",
                                "--pf-anchor-sha256 must be 64 lowercase hex characters",
                            ));
                        }
                        pf_anchor = Some(h.to_owned());
                    }
                    "--ipc-fd" => {
                        let fd = parse_i32_flag(next_arg(args, &mut i, "--ipc-fd")?, "--ipc-fd")?;
                        if fd < 3 {
                            return Err(HelperCliError::new(
                                "E_INVALID_FD",
                                "--ipc-fd must be >= 3",
                            ));
                        }
                        ipc_fd = Some(fd);
                    }
                    "--session-token" => {
                        let tok = next_arg(args, &mut i, "--session-token")?;
                        if !is_valid_session_token(tok) {
                            return Err(HelperCliError::new(
                                "E_INVALID_TOKEN",
                                "--session-token must be 32 lowercase hex characters",
                            ));
                        }
                        session_token = Some(tok.to_owned());
                    }
                    "--session-token-fd" => {
                        let fd = parse_i32_flag(
                            next_arg(args, &mut i, "--session-token-fd")?,
                            "--session-token-fd",
                        )?;
                        if fd < 3 {
                            return Err(HelperCliError::new(
                                "E_INVALID_FD",
                                "--session-token-fd must be >= 3",
                            ));
                        }
                        session_token_fd = Some(fd);
                    }
                    "--ready-fd" => {
                        let fd = parse_i32_flag(
                            next_arg(args, &mut i, "--ready-fd")?,
                            "--ready-fd",
                        )?;
                        if fd < 3 {
                            return Err(HelperCliError::new(
                                "E_INVALID_FD",
                                "--ready-fd must be >= 3",
                            ));
                        }
                        ready_fd = Some(fd);
                    }
                    other => {
                        return Err(HelperCliError::new(
                            "E_UNKNOWN_FLAG",
                            format!("unknown flag for serve: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            let uid = uid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "serve requires --uid"))?;
            let port = port.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "serve requires --port"))?;
            let gateway_pid = gateway_pid
                .ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "serve requires --gateway-pid"))?;
            let gateway_birth = gateway_birth.ok_or_else(|| {
                HelperCliError::new("E_MISSING_ARG", "serve requires --gateway-birth")
            })?;
            let mode = mode.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "serve requires --mode"))?;
            let pf_root = pf_root.ok_or_else(|| {
                HelperCliError::new("E_MISSING_ARG", "serve requires --pf-root-sha256")
            })?;
            let pf_anchor = pf_anchor.ok_or_else(|| {
                HelperCliError::new("E_MISSING_ARG", "serve requires --pf-anchor-sha256")
            })?;
            let ipc_sources = usize::from(ipc_fd.is_some())
                + usize::from(session_token.is_some())
                + usize::from(session_token_fd.is_some());
            if ipc_sources != 1 {
                return Err(HelperCliError::new(
                    "E_INVALID_ARGS",
                    "serve requires exactly one of --ipc-fd, --session-token, or --session-token-fd",
                ));
            }
            pf::validate_uid(uid).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            if gateway_pid <= 1 || gateway_birth == 0 {
                return Err(HelperCliError::new(
                    "E_INVALID_ARGS",
                    "serve requires gateway-pid > 1 and gateway-birth > 0",
                ));
            }
            Ok(CliCommand::Serve(ServeArgs {
                uid,
                port,
                gateway_pid,
                gateway_birth,
                gateway_pidversion,
                gateway_path,
                mode,
                pf_baseline: [pf_root, pf_anchor],
                ipc_fd,
                session_token,
                session_token_fd,
                ready_fd,
            }))
        }
        "_probe" => {
            let mut uid = None;
            let mut gid = None;
            let mut port = None;
            let mut descendant_check_port = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--uid" => uid = Some(parse_u32_flag(next_arg(args, &mut i, "--uid")?, "--uid")?),
                    "--gid" => gid = Some(parse_u32_flag(next_arg(args, &mut i, "--gid")?, "--gid")?),
                    "--port" => {
                        port = Some(parse_u16_flag(next_arg(args, &mut i, "--port")?, "--port")?)
                    }
                    "--descendant-check-port" => {
                        descendant_check_port = Some(parse_u16_flag(
                            next_arg(args, &mut i, "--descendant-check-port")?,
                            "--descendant-check-port",
                        )?)
                    }
                    other => {
                        return Err(HelperCliError::new(
                            "E_UNKNOWN_FLAG",
                            format!("unknown flag for _probe: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            let uid = uid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_probe requires --uid"))?;
            let gid = gid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_probe requires --gid"))?;
            let port = port.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_probe requires --port"))?;
            pf::validate_gid_for_uid(uid, gid)
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            Ok(CliCommand::Probe {
                uid,
                gid,
                port,
                descendant_check_port,
            })
        }
        "_exec" => {
            let mut uid = None;
            let mut gid = None;
            let mut port = None;
            let mut target = None;
            let mut status_fd = None;
            let mut binary = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--uid" => uid = Some(parse_u32_flag(next_arg(args, &mut i, "--uid")?, "--uid")?),
                    "--gid" => gid = Some(parse_u32_flag(next_arg(args, &mut i, "--gid")?, "--gid")?),
                    "--port" => {
                        port = Some(parse_u16_flag(next_arg(args, &mut i, "--port")?, "--port")?)
                    }
                    "--target" => {
                        target = Some(parse_target_str(next_arg(args, &mut i, "--target")?)?)
                    }
                    "--status-fd" => {
                        status_fd = Some(parse_i32_flag(
                            next_arg(args, &mut i, "--status-fd")?,
                            "--status-fd",
                        )?)
                    }
                    "--binary" => {
                        let p = PathBuf::from(next_arg(args, &mut i, "--binary")?);
                        if !p.is_absolute()
                            || p.components().any(|c| matches!(c, Component::ParentDir))
                        {
                            return Err(HelperCliError::new(
                                "E_INVALID_PATH",
                                "--binary must be a clean absolute path without '..'",
                            ));
                        }
                        binary = Some(p);
                    }
                    other => {
                        return Err(HelperCliError::new(
                            "E_UNKNOWN_FLAG",
                            format!("unknown flag for _exec: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            let uid = uid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_exec requires --uid"))?;
            let gid = gid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_exec requires --gid"))?;
            let port = port.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_exec requires --port"))?;
            let target = target.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_exec requires --target"))?;
            let status_fd = status_fd
                .ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_exec requires --status-fd"))?;
            pf::validate_gid_for_uid(uid, gid)
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            Ok(CliCommand::Exec {
                uid,
                gid,
                port,
                target,
                status_fd,
                binary,
            })
        }
        "_vpn" => {
            let mut uid = None;
            let mut gid = None;
            let mut port = None;
            let mut mode = LaunchMode::External;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--uid" => uid = Some(parse_u32_flag(next_arg(args, &mut i, "--uid")?, "--uid")?),
                    "--gid" => gid = Some(parse_u32_flag(next_arg(args, &mut i, "--gid")?, "--gid")?),
                    "--port" => {
                        port = Some(parse_u16_flag(next_arg(args, &mut i, "--port")?, "--port")?)
                    }
                    "--mode" => mode = parse_launch_mode_str(next_arg(args, &mut i, "--mode")?)?,
                    other => {
                        return Err(HelperCliError::new(
                            "E_UNKNOWN_FLAG",
                            format!("unknown flag for _vpn: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            let uid = uid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_vpn requires --uid"))?;
            let gid = gid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_vpn requires --gid"))?;
            let port = port.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_vpn requires --port"))?;
            pf::validate_gid_for_uid(uid, gid)
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            Ok(CliCommand::Vpn {
                uid,
                gid,
                port,
                mode,
            })
        }
        "_code" => {
            let mut uid = None;
            let mut gid = None;
            let mut port = None;
            let mut gateway_pid = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--uid" => uid = Some(parse_u32_flag(next_arg(args, &mut i, "--uid")?, "--uid")?),
                    "--gid" => gid = Some(parse_u32_flag(next_arg(args, &mut i, "--gid")?, "--gid")?),
                    "--port" => {
                        port = Some(parse_u16_flag(next_arg(args, &mut i, "--port")?, "--port")?)
                    }
                    "--gateway-pid" => {
                        gateway_pid = Some(parse_u32_flag(
                            next_arg(args, &mut i, "--gateway-pid")?,
                            "--gateway-pid",
                        )?)
                    }
                    other => {
                        return Err(HelperCliError::new(
                            "E_UNKNOWN_FLAG",
                            format!("unknown flag for _code: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            let uid = uid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_code requires --uid"))?;
            let gid = gid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_code requires --gid"))?;
            let port = port.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_code requires --port"))?;
            let gateway_pid = gateway_pid
                .ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_code requires --gateway-pid"))?;
            pf::validate_gid_for_uid(uid, gid)
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            Ok(CliCommand::Code {
                uid,
                gid,
                port,
                gateway_pid,
            })
        }
        "_smoke" => {
            let mut uid = None;
            let mut gid = None;
            let mut port = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--uid" => uid = Some(parse_u32_flag(next_arg(args, &mut i, "--uid")?, "--uid")?),
                    "--gid" => gid = Some(parse_u32_flag(next_arg(args, &mut i, "--gid")?, "--gid")?),
                    "--port" => {
                        port = Some(parse_u16_flag(next_arg(args, &mut i, "--port")?, "--port")?)
                    }
                    other => {
                        return Err(HelperCliError::new(
                            "E_UNKNOWN_FLAG",
                            format!("unknown flag for _smoke: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            let uid = uid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_smoke requires --uid"))?;
            let gid = gid.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_smoke requires --gid"))?;
            let port = port.ok_or_else(|| HelperCliError::new("E_MISSING_ARG", "_smoke requires --port"))?;
            pf::validate_gid_for_uid(uid, gid)
                .map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            pf::validate_port(port).map_err(|e| HelperCliError::new(e.code(), e.to_string()))?;
            Ok(CliCommand::Smoke { uid, gid, port })
        }
        other => Err(HelperCliError::new(
            "E_UNKNOWN_SUBCOMMAND",
            format!("unknown subcommand `{other}`"),
        )),
    }
}

fn dispatch_cli(cmd: CliCommand) -> ExitCode {
    let result = match cmd {
        CliCommand::Help => {
            print!("{}", usage_text());
            return ExitCode::SUCCESS;
        }
        CliCommand::Version => {
            println!("cm-helper {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        CliCommand::SelfCheckFrames => run_self_check_frames(),
        CliCommand::Prepare(a) => cmd_prepare(a),
        CliCommand::Launch(a) => cmd_launch(a),
        CliCommand::Selftest { uid } => cmd_selftest(uid),
        CliCommand::Verify {
            uid,
            port,
            blocked_port,
            mode,
        } => cmd_verify(uid, port, blocked_port, mode),
        CliCommand::Serve(a) => cmd_serve(a),
        CliCommand::Probe {
            uid,
            gid,
            port,
            descendant_check_port,
        } => cmd_probe(uid, gid, port, descendant_check_port),
        CliCommand::Exec {
            uid,
            gid,
            port,
            target,
            status_fd,
            binary,
        } => cmd_exec(uid, gid, port, target, status_fd, binary),
        CliCommand::Vpn {
            uid,
            gid,
            port,
            mode,
        } => cmd_vpn(uid, gid, port, mode),
        CliCommand::Code {
            uid,
            gid,
            port,
            gateway_pid,
        } => cmd_code(uid, gid, port, gateway_pid),
        CliCommand::Smoke { uid, gid, port } => cmd_smoke(uid, gid, port),
    };

    match result {
        Ok(val) => {
            println!("{val}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            println!("{}", err.to_json());
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    // Strip ALL `DYLD_*` variables immediately on entry before any logic runs (§3.1, §3.5).
    let _ = clear_dyld_env();

    let args: Vec<String> = env::args().skip(1).collect();
    match parse_cli_args(&args) {
        Ok(cmd) => dispatch_cli(cmd),
        Err(err) => {
            println!("{}", err.to_json());
            ExitCode::from(2)
        }
    }
}

// ===========================================================================
// Comprehensive Non-Root Automated Tests (Zero Root, Zero Network, Zero pfctl)
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tempfile::Builder as TempDirBuilder;

    struct MockCoreState {
        configs_json: Value,
        proxies_json: Value,
        delay_sleep: Duration,
        delay_ms: u64,
        recorded: Vec<(String, String)>,
    }

    impl MockCoreState {
        fn healthy_default() -> Self {
            Self {
                configs_json: json!({
                    "mode": "global",
                    "allow-lan": false,
                    "tun": { "enable": false, "auto-route": false },
                    "secret": "MUST_NEVER_LEAK_SECRET",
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
                            "now": "node-a",
                            "all": ["node-a", "node-b"]
                        },
                        "node-a": {
                            "name": "node-a",
                            "type": "Vless",
                            "alive": true,
                            "uuid": "11111111-2222-3333-4444-555555555555",
                            "history": []
                        },
                        "node-b": {
                            "name": "node-b",
                            "type": "Trojan",
                            "alive": true,
                            "password": "SUPER_SECRET_PASSWORD",
                            "history": []
                        }
                    }
                }),
                delay_sleep: Duration::from_millis(0),
                delay_ms: 88,
                recorded: Vec::new(),
            }
        }
    }

    fn spawn_mock_core_server(
        sock_path: PathBuf,
        state: Arc<StdMutex<MockCoreState>>,
    ) -> tokio::task::JoinHandle<()> {
        let _ = fs::remove_file(&sock_path);
        let listener = TokioUnixListener::bind(&sock_path).expect("bind mock core.sock");
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            let cl: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.eq_ignore_ascii_case("content-length") {
                                        v.trim().parse().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if buf.len() >= pos + 4 + cl {
                                break;
                            }
                        }
                    }
                    let head_end = match buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        Some(p) => p,
                        None => return,
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                    let body = buf[head_end + 4..].to_vec();
                    let req_line = head.lines().next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_owned();
                    let target = parts.next().unwrap_or("").to_owned();

                    let (status, resp_body, delay) = {
                        let mut guard = st.lock().unwrap();
                        guard.recorded.push((method.clone(), target.clone()));
                        if method == "GET" && target == "/configs" {
                            (200u16, serde_json::to_vec(&guard.configs_json).unwrap(), Duration::ZERO)
                        } else if method == "GET" && target == "/proxies" {
                            (200u16, serde_json::to_vec(&guard.proxies_json).unwrap(), Duration::ZERO)
                        } else if method == "PUT" && target.starts_with("/proxies/") {
                            let val: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                            if let Some(member) = val.get("name").and_then(Value::as_str) {
                                guard.proxies_json["proxies"]["Protected Entry"]["now"] =
                                    json!(member);
                                (204u16, Vec::new(), Duration::ZERO)
                            } else {
                                (400u16, b"{}".to_vec(), Duration::ZERO)
                            }
                        } else if method == "GET" && target.contains("/delay?") {
                            let d = guard.delay_sleep;
                            let ms = guard.delay_ms;
                            (200u16, serde_json::to_vec(&json!({ "delay": ms })).unwrap(), d)
                        } else {
                            (404u16, b"{}".to_vec(), Duration::ZERO)
                        }
                    };

                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let resp_head = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                });
            }
        })
    }

    fn two_node_stage1_bytes() -> (Vec<u8>, String) {
        let val = json!({
            "mode": "global",
            "allow-lan": false,
            "bind-address": "127.0.0.1",
            "port": 0,
            "socks-port": 0,
            "mixed-port": 0,
            "redir-port": 0,
            "tproxy-port": 0,
            "log-level": "warning",
            "ipv6": false,
            "find-process-mode": "off",
            "tcp-concurrent": false,
            "unified-delay": true,
            "geo-auto-update": false,
            "geodata-mode": false,
            "profile": { "store-selected": false, "store-fake-ip": false },
            "tun": { "enable": false, "auto-route": false, "auto-detect-interface": false },
            "dns": {
                "enable": true,
                "ipv6": false,
                "use-hosts": false,
                "use-system-hosts": false,
                "enhanced-mode": "redir-host",
                "prefer-h3": false,
                "respect-rules": false,
                "fallback": [],
                "fallback-filter": { "geoip": false },
                "nameserver": ["https://1.1.1.1/dns-query#GLOBAL"],
                "proxy-server-nameserver": ["tcp://127.0.0.1:1"],
                "default-nameserver": ["127.0.0.1:1"]
            },
            "proxies": [
                {
                    "name": "node-a",
                    "type": "vless",
                    "server": "198.51.100.10",
                    "port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": true,
                    "servername": "a.example.com",
                    "udp": false,
                    "skip-cert-verify": false
                },
                {
                    "name": "node-b",
                    "type": "trojan",
                    "server": "198.51.100.20",
                    "port": 443,
                    "password": "trojan-secret-password",
                    "sni": "b.example.com",
                    "udp": false,
                    "skip-cert-verify": false
                }
            ],
            "proxy-groups": [
                {
                    "name": "Protected Entry",
                    "type": "select",
                    "proxies": ["node-a", "node-b"]
                }
            ],
            "listeners": [
                {
                    "name": "managed-loopback",
                    "type": "mixed",
                    "listen": "127.0.0.1",
                    "port": 17893,
                    "proxy": "Protected Entry",
                    "udp": false
                }
            ],
            "rules": []
        });
        let digest = config::compute_managed_config_digest_v2(&val).unwrap();
        let bytes = config::canonical_json_bytes(&val).unwrap();
        (bytes, digest)
    }

    struct TogglePfChecker(Arc<AtomicBool>);
    impl PfChecker for TogglePfChecker {
        fn verify_pf(&self) -> BoxFuture<'_, Result<(), AuditError>> {
            let ok = self.0.load(Ordering::SeqCst);
            Box::pin(async move {
                if ok {
                    Ok(())
                } else {
                    Err(AuditError::PfAnchorChanged)
                }
            })
        }
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn startup_dyld_env_clearing_strips_only_dyld_vars() {
        env::set_var("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib");
        env::set_var("dyld_library_path", "/tmp/evil");
        env::set_var("CM_HELPER_KEEP_TEST_VAR", "keep_me");

        let removed = clear_dyld_env();
        assert!(removed >= 2);
        assert!(env::var_os("DYLD_INSERT_LIBRARIES").is_none());
        assert!(env::var_os("dyld_library_path").is_none());
        assert_eq!(
            env::var("CM_HELPER_KEEP_TEST_VAR").as_deref(),
            Ok("keep_me")
        );
        env::remove_var("CM_HELPER_KEEP_TEST_VAR");
    }

    #[test]
    fn cli_parser_supports_all_fixed_subcommands_and_rejects_invalid_inputs() {
        let hex64 = "a".repeat(64);
        let tok32 = "0123456789abcdef0123456789abcdef";

        assert!(matches!(
            parse_cli_args(&s(&["--self-check-frames"])),
            Ok(CliCommand::SelfCheckFrames)
        ));
        assert!(matches!(
            parse_cli_args(&s(&["--help"])),
            Ok(CliCommand::Help)
        ));
        assert!(matches!(
            parse_cli_args(&s(&["--version"])),
            Ok(CliCommand::Version)
        ));
        assert!(matches!(
            parse_cli_args(&s(&[
                "prepare",
                "--uid",
                "501",
                "--port",
                "45678",
                "--blocked-port",
                "45679",
                "--gateway-pid",
                "1234",
                "--gateway-birth",
                "999999",
                "--mode",
                "managed",
                "--session-token",
                tok32,
                "--enable-santa",
                "--verify-isolation",
            ])),
            Ok(CliCommand::Prepare(_))
        ));
        assert!(matches!(
            parse_cli_args(&s(&[
                "launch", "--uid", "501", "--port", "45678", "--target", "claude", "--mode", "external"
            ])),
            Ok(CliCommand::Launch(_))
        ));
        assert!(matches!(
            parse_cli_args(&s(&["selftest", "--uid", "501"])),
            Ok(CliCommand::Selftest { uid: 501 })
        ));
        assert!(matches!(
            parse_cli_args(&s(&[
                "verify", "--uid", "501", "--port", "45678", "--blocked-port", "45679"
            ])),
            Ok(CliCommand::Verify { uid: 501, .. })
        ));
        assert!(matches!(
            parse_cli_args(&s(&[
                "serve",
                "--uid",
                "501",
                "--port",
                "45678",
                "--gateway-pid",
                "2000",
                "--gateway-birth",
                "123456",
                "--mode",
                "external",
                "--pf-root-sha256",
                &hex64,
                "--pf-anchor-sha256",
                &hex64,
                "--session-token",
                tok32,
            ])),
            Ok(CliCommand::Serve(_))
        ));
        assert!(matches!(
            parse_cli_args(&s(&["_probe", "--uid", "501", "--gid", "60501", "--port", "45678"])),
            Ok(CliCommand::Probe { .. })
        ));
        assert!(matches!(
            parse_cli_args(&s(&[
                "_exec", "--uid", "501", "--gid", "60501", "--port", "45678", "--target", "chrome", "--status-fd", "5"
            ])),
            Ok(CliCommand::Exec { .. })
        ));
        assert!(matches!(
            parse_cli_args(&s(&["_vpn", "--uid", "501", "--gid", "60501", "--port", "45678"])),
            Ok(CliCommand::Vpn { .. })
        ));
        assert!(matches!(
            parse_cli_args(&s(&[
                "_code", "--uid", "501", "--gid", "60501", "--port", "45678", "--gateway-pid", "2000"
            ])),
            Ok(CliCommand::Code { .. })
        ));
        assert!(matches!(
            parse_cli_args(&s(&["_smoke", "--uid", "501", "--gid", "60501", "--port", "45678"])),
            Ok(CliCommand::Smoke { .. })
        ));

        // Reject unknown subcommands, invalid UIDs, reserved ports, bad tokens, both ipc-fd & token.
        assert_eq!(
            parse_cli_args(&s(&["arbitrary-shell"])).unwrap_err().code,
            "E_UNKNOWN_SUBCOMMAND"
        );
        assert_eq!(
            parse_cli_args(&s(&["selftest", "--uid", "0"])).unwrap_err().code,
            "E_INVALID_UID"
        );
        assert_eq!(
            parse_cli_args(&s(&["prepare", "--uid", "501", "--port", "7893"])).unwrap_err().code,
            "E_INVALID_PORT"
        );
        assert_eq!(
            parse_cli_args(&s(&["prepare", "--uid", "501", "--port", "17893"])).unwrap_err().code,
            "E_INVALID_PORT"
        );
        assert_eq!(
            parse_cli_args(&s(&[
                "prepare", "--uid", "501", "--port", "45678", "--session-token", "NOTHEX"
            ]))
            .unwrap_err()
            .code,
            "E_INVALID_TOKEN"
        );
        assert_eq!(
            parse_cli_args(&s(&[
                "serve",
                "--uid",
                "501",
                "--port",
                "45678",
                "--gateway-pid",
                "2000",
                "--gateway-birth",
                "123456",
                "--mode",
                "external",
                "--pf-root-sha256",
                &hex64,
                "--pf-anchor-sha256",
                &hex64,
                "--ipc-fd",
                "4",
                "--session-token",
                tok32,
            ]))
            .unwrap_err()
            .code,
            "E_INVALID_ARGS"
        );
    }

    #[test]
    fn checks_vpn_invocation_matches_cfc_checks_cli_and_stdin_contract() {
        // External mode: `vpn --port <port>` with exact proxy_env and no proxy_auth.
        let (ext_args, ext_stdin) =
            build_checks_vpn_invocation(55065, LaunchMode::External, b"").expect("external ok");
        assert_eq!(ext_args, vec!["vpn", "--port", "55065"]);
        let ext_val: Value = serde_json::from_slice(&ext_stdin).expect("valid JSON");
        assert_eq!(ext_val["proxy_env"]["HTTP_PROXY"], "http://127.0.0.1:55065");
        assert_eq!(ext_val["proxy_env"]["HTTPS_PROXY"], "http://127.0.0.1:55065");
        assert_eq!(ext_val["proxy_env"]["ALL_PROXY"], "http://127.0.0.1:55065");
        assert_eq!(ext_val["proxy_env"]["NO_PROXY"], "");
        assert_eq!(ext_val["proxy_env"]["no_proxy"], "");
        assert!(ext_val.get("proxy_auth").is_none());
        assert!(ext_val.get("cm_core").is_none());

        // Pure cm-core mode: `vpn --port <port> --device app-only` with `cm_core: true`,
        // NO proxy_auth, NO internal_port, and works with empty stdin (no Mihomo admin.sock).
        let (cm_args, cm_stdin) =
            build_checks_vpn_invocation(55065, LaunchMode::CmCore, b"").expect("cm-core ok");
        assert_eq!(cm_args, vec!["vpn", "--port", "55065", "--device", "app-only"]);
        let cm_val: Value = serde_json::from_slice(&cm_stdin).expect("valid JSON");
        assert_eq!(cm_val["proxy_env"]["HTTP_PROXY"], "http://127.0.0.1:55065");
        assert_eq!(cm_val["proxy_env"]["HTTPS_PROXY"], "http://127.0.0.1:55065");
        assert_eq!(cm_val["proxy_env"]["ALL_PROXY"], "http://127.0.0.1:55065");
        assert_eq!(cm_val["proxy_env"]["http_proxy"], "http://127.0.0.1:55065");
        assert_eq!(cm_val["proxy_env"]["https_proxy"], "http://127.0.0.1:55065");
        assert_eq!(cm_val["proxy_env"]["all_proxy"], "http://127.0.0.1:55065");
        assert_eq!(cm_val["proxy_env"]["NO_PROXY"], "");
        assert_eq!(cm_val["proxy_env"]["no_proxy"], "");
        assert_eq!(cm_val["cm_core"], true);
        assert!(cm_val.get("proxy_auth").is_none());
        assert!(cm_val.get("internal_port").is_none());

        // Managed mode: `vpn --port <port> --device app-only` with translated `proxy_auth.{user,pass}`.
        let admin_reply = serde_json::to_vec(&json!({
            "ok": true,
            "active": true,
            "proxy_user": "layer2user",
            "proxy_pass": "layer2pass-secret",
        }))
        .unwrap();
        let (mgr_args, mgr_stdin) =
            build_checks_vpn_invocation(55065, LaunchMode::Managed, &admin_reply)
                .expect("managed ok");
        assert_eq!(mgr_args, vec!["vpn", "--port", "55065", "--device", "app-only"]);
        let mgr_val: Value = serde_json::from_slice(&mgr_stdin).expect("valid JSON");
        assert_eq!(mgr_val["proxy_env"]["HTTPS_PROXY"], "http://127.0.0.1:55065");
        assert_eq!(mgr_val["proxy_auth"]["user"], "layer2user");
        assert_eq!(mgr_val["proxy_auth"]["pass"], "layer2pass-secret");
        assert_eq!(mgr_val["proxy_auth"].as_object().unwrap().len(), 2);
        assert!(mgr_val.get("cm_core").is_none());

        // Managed mode fails closed if admin.sock payload is empty, inactive, or missing creds.
        for bad in [
            b"".as_slice(),
            br#"{"ok":false,"active":false}"#,
            br#"{"ok":true,"active":true,"proxy_user":"u"}"#,
            br#"{"ok":true,"active":true,"proxy_user":"bad:user","proxy_pass":"p"}"#,
        ] {
            assert_eq!(
                build_checks_vpn_invocation(55065, LaunchMode::Managed, bad)
                    .unwrap_err()
                    .code,
                "E_VPN_PREFLIGHT"
            );
        }
    }

    #[test]
    fn cli_parser_supports_cm_core_launch_and_vpn_modes_and_external_pf_policy() {
        // `launch --mode cm-core` and `--mode cm_core`
        for flag in ["cm-core", "cm_core"] {
            let cmd = parse_cli_args(&s(&[
                "launch",
                "--uid",
                "501",
                "--port",
                "45678",
                "--blocked-port",
                "45679",
                "--target",
                "claude",
                "--mode",
                flag,
            ]))
            .expect("launch --mode cm-core must parse");
            match cmd {
                CliCommand::Launch(a) => {
                    assert_eq!(a.mode, LaunchMode::CmCore);
                    assert_eq!(a.mode.as_str(), "cm-core");
                    assert_eq!(a.mode.pf_policy_mode(), PfPolicyMode::External);
                    let rules = pf::rules_for_mode(a.mode.pf_policy_mode(), Some(a.port), a.uid, 60501)
                        .expect("cm-core PF rules");
                    assert_eq!(rules, pf::external_rules(a.port, 60501).unwrap());
                    assert!(!rules.contains("17893"));
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }

        // `_vpn --mode cm-core`, `--mode external`, `--mode managed`
        let vpn_cm = parse_cli_args(&s(&[
            "_vpn", "--uid", "501", "--gid", "60501", "--port", "45678", "--mode", "cm-core",
        ]))
        .expect("_vpn --mode cm-core must parse");
        assert!(matches!(
            vpn_cm,
            CliCommand::Vpn {
                uid: 501,
                gid: 60501,
                port: 45678,
                mode: LaunchMode::CmCore,
            }
        ));

        let vpn_ext = parse_cli_args(&s(&[
            "_vpn", "--uid", "501", "--gid", "60501", "--port", "45678", "--mode", "external",
        ]))
        .expect("_vpn --mode external must parse");
        assert!(matches!(
            vpn_ext,
            CliCommand::Vpn {
                mode: LaunchMode::External,
                ..
            }
        ));

        let vpn_mgr = parse_cli_args(&s(&[
            "_vpn", "--uid", "501", "--gid", "60501", "--port", "45678", "--mode", "managed",
        ]))
        .expect("_vpn --mode managed must parse");
        assert!(matches!(
            vpn_mgr,
            CliCommand::Vpn {
                mode: LaunchMode::Managed,
                ..
            }
        ));

        // Invalid mode still rejected fail-closed.
        assert_eq!(
            parse_cli_args(&s(&[
                "launch", "--uid", "501", "--port", "45678", "--target", "claude", "--mode", "bogus"
            ]))
            .unwrap_err()
            .code,
            "E_INVALID_ARGS"
        );
        assert_eq!(
            parse_cli_args(&s(&[
                "_vpn", "--uid", "501", "--gid", "60501", "--port", "45678", "--mode", "bogus"
            ]))
            .unwrap_err()
            .code,
            "E_INVALID_ARGS"
        );
    }

    #[test]
    fn privileged_commands_fail_closed_cleanly_when_non_root() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        assert_eq!(require_root_euid("prepare").unwrap_err().code, "E_NOT_ROOT");
        assert_eq!(require_root_euid("launch").unwrap_err().code, "E_NOT_ROOT");
        assert_eq!(require_root_euid("selftest").unwrap_err().code, "E_NOT_ROOT");
        assert_eq!(require_root_euid("verify").unwrap_err().code, "E_NOT_ROOT");
        assert_eq!(require_root_euid("serve").unwrap_err().code, "E_NOT_ROOT");
        assert_eq!(require_root_euid("_probe").unwrap_err().code, "E_NOT_ROOT");
        assert_eq!(require_root_euid("_vpn").unwrap_err().code, "E_NOT_ROOT");
        assert_eq!(require_root_euid("_code").unwrap_err().code, "E_NOT_ROOT");
        assert_eq!(require_root_euid("_smoke").unwrap_err().code, "E_NOT_ROOT");
    }

    #[test]
    fn rendezvous_bidirectional_auth_and_security_rejections() {
        let self_pid = unsafe { libc::getpid() } as u32;
        let self_uid = unsafe { libc::geteuid() };
        let self_gid = unsafe { libc::getegid() };
        let self_exe = current_exe_pidpath().expect("self pidpath");
        let self_birth = ffi::process_birth(self_pid as i32, self_uid, self_gid, self_exe.to_str())
            .expect("self birth");

        // 1. Reject bad directory mode (0755 instead of 0700) and symlinked dir via O_NOFOLLOW_ANY.
        let base = TempDirBuilder::new()
            .prefix("cm-rv-")
            .tempdir_in(RENDEZVOUS_BASE_DIR)
            .expect("tempdir in /private/tmp");
        let tok_bad_mode = generate_32hex_token();
        let dir_bad_mode = rendezvous_dir_path(base.path(), &tok_bad_mode).unwrap();
        fs::create_dir(&dir_bad_mode).unwrap();
        fs::set_permissions(&dir_bad_mode, fs::Permissions::from_mode(0o755)).unwrap();
        let _listener_bad = StdUnixListener::bind(dir_bad_mode.join(RENDEZVOUS_SOCK_NAME)).unwrap();
        let err_mode = verify_rendezvous_dir_and_socket(&dir_bad_mode, self_uid).unwrap_err();
        assert_eq!(err_mode.code, "E_RENDEZVOUS_DIR");

        // 2. Reject symlinked rendezvous directory via O_NOFOLLOW_ANY (`ELOOP`).
        let tok_sym = generate_32hex_token();
        let dir_sym = rendezvous_dir_path(base.path(), &tok_sym).unwrap();
        symlink(&dir_bad_mode, &dir_sym).unwrap();
        let err_sym = verify_rendezvous_dir_and_socket(&dir_sym, self_uid).unwrap_err();
        assert_eq!(err_sym.code, "E_SYMLINK_REJECTED");

        // 3. Reject wrong pinned birth_us / wrong path / protected gid before connecting.
        let tok_ok = generate_32hex_token();
        let dir_ok = rendezvous_dir_path(base.path(), &tok_ok).unwrap();
        fs::create_dir(&dir_ok).unwrap();
        fs::set_permissions(&dir_ok, fs::Permissions::from_mode(0o700)).unwrap();
        let sock_ok = dir_ok.join(RENDEZVOUS_SOCK_NAME);
        let listener = StdUnixListener::bind(&sock_ok).unwrap();
        fs::set_permissions(&sock_ok, fs::Permissions::from_mode(0o600)).unwrap();

        let bad_birth_policy = RendezvousPolicy {
            base_dir: base.path().to_path_buf(),
            session_token: tok_ok.clone(),
            expected_uid: self_uid,
            protected_gid: pf::PROTECTED_GID_OFFSET + self_uid,
            pinned_gateway_pid: self_pid,
            pinned_gateway_birth_us: self_birth + 1,
            expected_gateway_path: self_exe.clone(),
        };
        assert_eq!(
            connect_rendezvous(&bad_birth_policy).unwrap_err().code,
            "E_GATEWAY_AUTH"
        );

        let bad_gid_policy = RendezvousPolicy {
            protected_gid: self_gid, // Pretend peer is inside protected GID!
            pinned_gateway_birth_us: self_birth,
            ..bad_birth_policy.clone()
        };
        assert_eq!(
            connect_rendezvous(&bad_gid_policy).unwrap_err().code,
            "E_GATEWAY_AUTH"
        );

        let bad_path_policy = RendezvousPolicy {
            expected_gateway_path: PathBuf::from("/Applications/Fake.app/Contents/MacOS/cfc-gateway"),
            pinned_gateway_birth_us: self_birth,
            ..bad_birth_policy
        };
        assert_eq!(
            connect_rendezvous(&bad_path_policy).unwrap_err().code,
            "E_GATEWAY_AUTH"
        );

        // 4. Valid bidirectional rendezvous succeeds and immediately unlinks helper.sock + rmdir!
        let good_policy = RendezvousPolicy {
            base_dir: base.path().to_path_buf(),
            session_token: tok_ok,
            expected_uid: self_uid,
            protected_gid: pf::PROTECTED_GID_OFFSET + self_uid,
            pinned_gateway_pid: self_pid,
            pinned_gateway_birth_us: self_birth,
            expected_gateway_path: self_exe.clone(),
        };

        let dir_clone = dir_ok.clone();
        let exe_clone = self_exe.clone();
        let accept_thread = std::thread::spawn(move || {
            accept_rendezvous_oneshot(listener, &dir_clone, self_uid, Some(&exe_clone))
        });
        let (helper_conn, helper_peer) = connect_rendezvous(&good_policy).expect("connect_rendezvous");
        let (gw_conn, gw_peer) = accept_thread.join().unwrap().expect("accept_rendezvous");

        assert_eq!(helper_peer.pid, self_pid);
        assert_eq!(helper_peer.birth_us, self_birth);
        assert_eq!(helper_peer.path, self_exe.to_str().unwrap());
        assert_eq!(gw_peer.pid, self_pid);
        assert_eq!(gw_peer.pid_version, helper_peer.pid_version);
        assert!(!dir_ok.exists(), "one-shot accept must unlink helper.sock and rmdir parent");
        drop(helper_conn);
        drop(gw_conn);
    }

    #[tokio::test]
    async fn serve_session_managed_full_rpc_suite_and_heartbeat_priority() {
        let base = TempDirBuilder::new()
            .prefix("cm-srv-")
            .tempdir_in(RENDEZVOUS_BASE_DIR)
            .expect("tempdir in /private/tmp");
        let self_uid = unsafe { libc::geteuid() };
        let self_gid = unsafe { libc::getegid() };
        let self_pid = unsafe { libc::getpid() } as u32;
        let self_exe = current_exe_pidpath().unwrap();
        let self_birth =
            ffi::process_birth(self_pid as i32, self_uid, self_gid, self_exe.to_str()).unwrap();

        let rt_cfg = RuntimeDirConfig::for_unprivileged_tests(base.path(), 501).unwrap();
        let rt_dir = RuntimeDir::open(rt_cfg.clone()).unwrap();
        let core_sock = rt_dir.core_sock_path();
        drop(rt_dir);

        let mock_state = Arc::new(StdMutex::new(MockCoreState::healthy_default()));
        // Make delay probe take 300ms so AuditActor heartbeats MUST fire & preempt during it!
        mock_state.lock().unwrap().delay_sleep = Duration::from_millis(300);
        let core_server = spawn_mock_core_server(core_sock.clone(), Arc::clone(&mock_state));

        let pf_ok_flag = Arc::new(AtomicBool::new(true));
        let listener_ok = Arc::new(AtomicBool::new(true));
        let listener_ok_clone = Arc::clone(&listener_ok);
        let clock: Arc<dyn AuditClock> = Arc::new(SystemMonotonicClock);

        let managed = Arc::new(ManagedCoreController::new(ManagedRuntimeConfig {
            runtime_dir_config: rt_cfg,
            mihomo_source_path: None,
            expected_mihomo_sha256: None,
            proxy_port: MANAGED_UPSTREAM_PORT,
            drop_to_nobody: false,
            use_external_mock_core: true,
            listener_checker: Some(Arc::new(move || listener_ok_clone.load(Ordering::SeqCst))),
            clock: Arc::clone(&clock),
            admin_sock_self_path: None,
        }));

        let (helper_stream, mut gw_stream) = TokioUnixStream::pair().expect("unix pair");
        let hex_a = "1".repeat(64);
        let hex_b = "2".repeat(64);

        let session_cfg = ServeSessionConfig {
            uid: 501,
            app_port: 45678,
            mode: HelperMode::Managed,
            pf_baseline: [hex_a.clone(), hex_b.clone()],
            mihomo_sha256: Some("3".repeat(64)),
            pinned_gateway: AuthenticatedPeer {
                pid: self_pid,
                uid: self_uid,
                gid: self_gid,
                pid_version: 1,
                birth_us: self_birth,
                path: self_exe.to_string_lossy().into_owned(),
            },
            audit_interval_ns: 60 * 1_000_000, // 60ms in test so multiple HBs emit during 300ms DelayProbe
            exit_wait_limit_ns: audit::EXIT_WAIT_LIMIT_NS,
            recheck_limit_ns: audit::RECHECK_LIMIT_NS,
            watch_gateway_exit: false,
        };

        let server_task = tokio::spawn(run_serve_session(
            helper_stream,
            session_cfg,
            clock,
            Arc::new(TogglePfChecker(Arc::clone(&pf_ok_flag))),
            Arc::new(CleanProcessSource {
                uid: 501,
                gid: 60501,
            }),
            Arc::new(NoopExitWaiter),
            Some(Arc::clone(&managed)),
            None,
            None,
        ));

        // 1. Handshake: receive `0x01 Hello`, send `0x02 HelloAck`.
        let hello_raw = config::read_frame_async_timeout(&mut gw_stream)
            .await
            .expect("read Hello");
        let HelperMessage::Hello(hello) = HelperMessage::decode_raw_frame(&hello_raw).unwrap()
        else {
            panic!("expected Hello");
        };
        assert_eq!(hello.protocol, IPC_PROTOCOL_VERSION);
        assert_eq!(hello.mode, HelperMode::Managed);

        let ack_wire = HelperMessage::HelloAck(HelloAckPayload {
            protocol: IPC_PROTOCOL_VERSION,
            gateway_pid: self_pid,
            gateway_port: 45678,
            mode: HelperMode::Managed,
        })
        .encode_json_frame()
        .unwrap();
        gw_stream.write_all(&ack_wire).await.unwrap();

        // Helper helper to read until matching req_id while counting intervening Heartbeats.
        async fn read_response_counting_hbs(
            stream: &mut TokioUnixStream,
            target_req_id: u64,
            hb_counter: &AtomicUsize,
        ) -> RpcResponsePayload {
            for _ in 0..64 {
                let raw = config::read_frame_async_timeout(stream)
                    .await
                    .expect("read frame");
                match HelperMessage::decode_raw_frame(&raw).unwrap() {
                    HelperMessage::Heartbeat(_) => {
                        hb_counter.fetch_add(1, Ordering::SeqCst);
                    }
                    HelperMessage::Response(resp) if resp.req_id == target_req_id => {
                        return resp;
                    }
                    _ => {}
                }
            }
            panic!("timed out waiting for req_id={target_req_id}");
        }

        let hb_count = AtomicUsize::new(0);

        // 2. `0x10 ApplyManagedConfigBytes`: deploys config, generates 128b user / 256b pass, verifies core.sock!
        let (stage1_bytes, digest_v2) = two_node_stage1_bytes();
        let apply_wire = config::encode_apply_managed_config_frame(
            &ApplyManagedConfigMeta {
                version: IPC_PROTOCOL_VERSION,
                expected_digest_v2: digest_v2.clone(),
                expected_mode: HelperMode::Managed,
                request_id: 10,
                expected_sha256: Some(config::sha256_hex(&stage1_bytes)),
            },
            &stage1_bytes,
        )
        .unwrap();
        gw_stream.write_all(&apply_wire).await.unwrap();
        let apply_resp = read_response_counting_hbs(&mut gw_stream, 10, &hb_count).await;
        assert!(apply_resp.ok, "apply failed: {apply_resp:?}");
        let apply_data = apply_resp.data.unwrap();
        assert_eq!(apply_data["config_digest"], digest_v2);
        assert_eq!(
            apply_data["proxy_auth"]["username"].as_str().unwrap().len(),
            32
        );
        assert_eq!(
            apply_data["proxy_auth"]["password"].as_str().unwrap().len(),
            64
        );

        // 3. `0x12 GetConfigs`: returns trimmed config (secret stripped!).
        gw_stream
            .write_all(
                &HelperMessage::GetConfigs(GetConfigsPayload { req_id: 12 })
                    .encode_json_frame()
                    .unwrap(),
            )
            .await
            .unwrap();
        let cfg_resp = read_response_counting_hbs(&mut gw_stream, 12, &hb_count).await;
        assert!(cfg_resp.ok);
        let cfg_str = serde_json::to_string(&cfg_resp.data).unwrap();
        assert!(!cfg_str.contains("MUST_NEVER_LEAK_SECRET"));
        assert_eq!(cfg_resp.data.unwrap()["mode"], "global");

        // 4. `0x13 GetProxies`: returns redacted proxy graph (UUID & Trojan password stripped!).
        gw_stream
            .write_all(
                &HelperMessage::GetProxies(GetProxiesPayload { req_id: 13 })
                    .encode_json_frame()
                    .unwrap(),
            )
            .await
            .unwrap();
        let px_resp = read_response_counting_hbs(&mut gw_stream, 13, &hb_count).await;
        assert!(px_resp.ok);
        let px_str = serde_json::to_string(&px_resp.data).unwrap();
        assert!(!px_str.contains("SUPER_SECRET_PASSWORD"));
        assert!(!px_str.contains("11111111-2222-3333-4444-555555555555"));

        // 5. `0x14 ProxySelect`: switches to node-b, verifies post-select DAG, updates route_epoch.
        gw_stream
            .write_all(
                &HelperMessage::ProxySelect(ProxySelectPayload {
                    req_id: 14,
                    group: "Protected Entry".to_owned(),
                    member: "node-b".to_owned(),
                })
                .encode_json_frame()
                .unwrap(),
            )
            .await
            .unwrap();
        let sel_resp = read_response_counting_hbs(&mut gw_stream, 14, &hb_count).await;
        assert!(sel_resp.ok, "select failed: {sel_resp:?}");
        assert_eq!(sel_resp.data.unwrap()["member"], "node-b");

        // 6. `0x15 DelayProbe`: takes 300ms while AuditActor MUST emit >= 2 Heartbeats uninterrupted!
        let hbs_before_probe = hb_count.load(Ordering::SeqCst);
        gw_stream
            .write_all(
                &HelperMessage::DelayProbe(DelayProbePayload {
                    req_id: 15,
                    proxy: "node-a".to_owned(),
                    url: config::ALLOWED_TEST_URLS[1].to_owned(),
                    timeout_ms: 3500,
                })
                .encode_json_frame()
                .unwrap(),
            )
            .await
            .unwrap();
        let probe_resp = read_response_counting_hbs(&mut gw_stream, 15, &hb_count).await;
        let hbs_during_probe = hb_count.load(Ordering::SeqCst) - hbs_before_probe;
        assert!(probe_resp.ok, "delay probe failed: {probe_resp:?}");
        assert_eq!(probe_resp.data.unwrap()["delay_ms"], 88);
        assert!(
            hbs_during_probe >= 2,
            "AuditActor must emit heartbeats uninterrupted during slow DelayProbe (got {hbs_during_probe})"
        );

        // 7. `0x17 QueryAuditSample` & `0x18 VerifyFirewallBaseline`.
        gw_stream
            .write_all(
                &HelperMessage::QueryAuditSample(QueryAuditSamplePayload {
                    action: None,
                    request_id: 17,
                })
                .encode_json_frame()
                .unwrap(),
            )
            .await
            .unwrap();
        let sample_resp = read_response_counting_hbs(&mut gw_stream, 17, &hb_count).await;
        assert!(sample_resp.ok);
        assert_eq!(sample_resp.data.unwrap()["pf_ok"], true);

        gw_stream
            .write_all(
                &HelperMessage::VerifyFirewallBaseline(VerifyFirewallBaselinePayload {
                    action: None,
                    request_id: 18,
                    app_port: Some(45678),
                    expected_mode: Some(HelperMode::Managed),
                    expected_parent_sha256: Some(hex_a),
                    expected_anchor_sha256: Some(hex_b),
                })
                .encode_json_frame()
                .unwrap(),
            )
            .await
            .unwrap();
        let pf_resp = read_response_counting_hbs(&mut gw_stream, 18, &hb_count).await;
        assert!(pf_resp.ok);
        assert_eq!(pf_resp.data.unwrap()["ok"], true);

        // 8. `0x11 StopManagedCore`.
        gw_stream
            .write_all(
                &HelperMessage::StopManagedCore(StopManagedCorePayload {
                    action: None,
                    request_id: 11,
                    reason: Some("test-stop".to_owned()),
                })
                .encode_json_frame()
                .unwrap(),
            )
            .await
            .unwrap();
        let stop_resp = read_response_counting_hbs(&mut gw_stream, 11, &hb_count).await;
        assert!(stop_resp.ok);
        assert_eq!(stop_resp.data.unwrap()["was_running"], true);

        // 9. `0x16 Shutdown`.
        gw_stream
            .write_all(
                &HelperMessage::Shutdown(ShutdownPayload { req_id: 16 })
                    .encode_json_frame()
                    .unwrap(),
            )
            .await
            .unwrap();
        let shut_resp = read_response_counting_hbs(&mut gw_stream, 16, &hb_count).await;
        assert!(shut_resp.ok);

        let outcome = server_task.await.unwrap().expect("serve clean exit");
        assert!(outcome.clean_shutdown);
        assert!(outcome.heartbeats_written >= 3);
        core_server.abort();
    }

    #[tokio::test]
    async fn external_mode_rejects_all_mihomo_rpcs_with_mode_mismatch() {
        let (helper_stream, mut gw_stream) = TokioUnixStream::pair().unwrap();
        let hex_a = "a".repeat(64);
        let hex_b = "b".repeat(64);
        let session_cfg = ServeSessionConfig {
            uid: 501,
            app_port: 45678,
            mode: HelperMode::External,
            pf_baseline: [hex_a, hex_b],
            mihomo_sha256: None,
            pinned_gateway: AuthenticatedPeer {
                pid: 4242,
                uid: 501,
                gid: 20,
                pid_version: 1,
                birth_us: 123456,
                path: "/Applications/Clash Monitor.app/Contents/MacOS/cfc-gateway".to_owned(),
            },
            audit_interval_ns: 500 * 1_000_000,
            exit_wait_limit_ns: audit::EXIT_WAIT_LIMIT_NS,
            recheck_limit_ns: audit::RECHECK_LIMIT_NS,
            watch_gateway_exit: false,
        };

        let server_task = tokio::spawn(run_serve_session(
            helper_stream,
            session_cfg,
            Arc::new(SystemMonotonicClock),
            Arc::new(AlwaysOkPfChecker),
            Arc::new(CleanProcessSource {
                uid: 501,
                gid: 60501,
            }),
            Arc::new(NoopExitWaiter),
            None,
            None,
            None,
        ));

        let _ = config::read_frame_async_timeout(&mut gw_stream).await.unwrap();
        gw_stream
            .write_all(
                &HelperMessage::HelloAck(HelloAckPayload {
                    protocol: IPC_PROTOCOL_VERSION,
                    gateway_pid: 4242,
                    gateway_port: 45678,
                    mode: HelperMode::External,
                })
                .encode_json_frame()
                .unwrap(),
            )
            .await
            .unwrap();

        let (stage1_bytes, digest_v2) = two_node_stage1_bytes();
        let blocked_frames = vec![
            (
                210u64,
                config::encode_apply_managed_config_frame(
                    &ApplyManagedConfigMeta {
                        version: IPC_PROTOCOL_VERSION,
                        expected_digest_v2: digest_v2,
                        expected_mode: HelperMode::Managed,
                        request_id: 210,
                        expected_sha256: None,
                    },
                    &stage1_bytes,
                )
                .unwrap(),
            ),
            (
                211,
                HelperMessage::StopManagedCore(StopManagedCorePayload {
                    action: None,
                    request_id: 211,
                    reason: None,
                })
                .encode_json_frame()
                .unwrap(),
            ),
            (
                212,
                HelperMessage::GetConfigs(GetConfigsPayload { req_id: 212 })
                    .encode_json_frame()
                    .unwrap(),
            ),
            (
                213,
                HelperMessage::GetProxies(GetProxiesPayload { req_id: 213 })
                    .encode_json_frame()
                    .unwrap(),
            ),
            (
                214,
                HelperMessage::ProxySelect(ProxySelectPayload {
                    req_id: 214,
                    group: "Protected Entry".to_owned(),
                    member: "node-a".to_owned(),
                })
                .encode_json_frame()
                .unwrap(),
            ),
            (
                215,
                HelperMessage::DelayProbe(DelayProbePayload {
                    req_id: 215,
                    proxy: "node-a".to_owned(),
                    url: config::ALLOWED_TEST_URLS[0].to_owned(),
                    timeout_ms: 1000,
                })
                .encode_json_frame()
                .unwrap(),
            ),
        ];

        for (req_id, wire) in blocked_frames {
            gw_stream.write_all(&wire).await.unwrap();
            loop {
                let raw = config::read_frame_async_timeout(&mut gw_stream).await.unwrap();
                if let HelperMessage::Response(resp) = HelperMessage::decode_raw_frame(&raw).unwrap()
                {
                    assert_eq!(resp.req_id, req_id);
                    assert!(!resp.ok);
                    assert_eq!(resp.error_code.as_deref(), Some("ERR_MODE_MISMATCH"));
                    break;
                }
            }
        }

        gw_stream
            .write_all(
                &HelperMessage::Shutdown(ShutdownPayload { req_id: 299 })
                    .encode_json_frame()
                    .unwrap(),
            )
            .await
            .unwrap();
        let outcome = server_task.await.unwrap().unwrap();
        assert!(outcome.clean_shutdown);
    }

    #[tokio::test]
    async fn managed_mode_rejects_apply_when_pf_unhealthy_and_kills_on_pf_tamper() {
        let base = TempDirBuilder::new()
            .prefix("cm-pf-")
            .tempdir_in(RENDEZVOUS_BASE_DIR)
            .expect("tempdir in /private/tmp");
        let rt_cfg = RuntimeDirConfig::for_unprivileged_tests(base.path(), 502).unwrap();
        let pf_ok_flag = Arc::new(AtomicBool::new(false));
        let clock: Arc<dyn AuditClock> = Arc::new(SystemMonotonicClock);

        let managed = Arc::new(ManagedCoreController::new(ManagedRuntimeConfig {
            runtime_dir_config: rt_cfg,
            mihomo_source_path: None,
            expected_mihomo_sha256: None,
            proxy_port: MANAGED_UPSTREAM_PORT,
            drop_to_nobody: false,
            use_external_mock_core: true,
            listener_checker: Some(Arc::new(|| true)),
            clock: Arc::clone(&clock),
            admin_sock_self_path: None,
        }));

        let (helper_stream, mut gw_stream) = TokioUnixStream::pair().unwrap();
        let hex_a = "c".repeat(64);
        let hex_b = "d".repeat(64);
        let session_cfg = ServeSessionConfig {
            uid: 502,
            app_port: 45678,
            mode: HelperMode::Managed,
            pf_baseline: [hex_a, hex_b],
            mihomo_sha256: None,
            pinned_gateway: AuthenticatedPeer {
                pid: 4242,
                uid: 502,
                gid: 20,
                pid_version: 1,
                birth_us: 123456,
                path: "/Applications/Clash Monitor.app/Contents/MacOS/cfc-gateway".to_owned(),
            },
            audit_interval_ns: 60 * 1_000_000,
            exit_wait_limit_ns: audit::EXIT_WAIT_LIMIT_NS,
            recheck_limit_ns: audit::RECHECK_LIMIT_NS,
            watch_gateway_exit: false,
        };

        let server_task = tokio::spawn(run_serve_session(
            helper_stream,
            session_cfg,
            clock,
            Arc::new(TogglePfChecker(Arc::clone(&pf_ok_flag))),
            Arc::new(CleanProcessSource {
                uid: 502,
                gid: 60502,
            }),
            Arc::new(NoopExitWaiter),
            Some(Arc::clone(&managed)),
            None,
            None,
        ));

        let _ = config::read_frame_async_timeout(&mut gw_stream).await.unwrap();
        gw_stream
            .write_all(
                &HelperMessage::HelloAck(HelloAckPayload {
                    protocol: IPC_PROTOCOL_VERSION,
                    gateway_pid: 4242,
                    gateway_port: 45678,
                    mode: HelperMode::Managed,
                })
                .encode_json_frame()
                .unwrap(),
            )
            .await
            .unwrap();

        // Wait for first unhealthy heartbeat confirming `pf_ok == false` and `state == "pf_killed"`.
        let mut saw_pf_killed = false;
        for _ in 0..8 {
            let raw = config::read_frame_async_timeout(&mut gw_stream).await.unwrap();
            if let HelperMessage::Heartbeat(hb) = HelperMessage::decode_raw_frame(&raw).unwrap() {
                assert!(!hb.ok);
                assert!(!hb.pf_ok);
                if hb.mihomo.as_ref().map(|m| m.state.as_str()) == Some("pf_killed") {
                    saw_pf_killed = true;
                    break;
                }
            }
        }
        assert!(saw_pf_killed, "PF tamper must immediately trigger on_pf_tampered -> pf_killed");

        // `ApplyManagedConfigBytes` MUST be rejected with `E_PF_NOT_OK` while PF is unhealthy.
        let (stage1_bytes, digest_v2) = two_node_stage1_bytes();
        let apply_wire = config::encode_apply_managed_config_frame(
            &ApplyManagedConfigMeta {
                version: IPC_PROTOCOL_VERSION,
                expected_digest_v2: digest_v2,
                expected_mode: HelperMode::Managed,
                request_id: 310,
                expected_sha256: Some(config::sha256_hex(&stage1_bytes)),
            },
            &stage1_bytes,
        )
        .unwrap();
        gw_stream.write_all(&apply_wire).await.unwrap();
        loop {
            let raw = config::read_frame_async_timeout(&mut gw_stream).await.unwrap();
            if let HelperMessage::Response(resp) = HelperMessage::decode_raw_frame(&raw).unwrap() {
                assert_eq!(resp.req_id, 310);
                assert!(!resp.ok);
                assert_eq!(resp.error_code.as_deref(), Some("E_PF_NOT_OK"));
                break;
            }
        }

        gw_stream
            .write_all(
                &HelperMessage::Shutdown(ShutdownPayload { req_id: 399 })
                    .encode_json_frame()
                    .unwrap(),
            )
            .await
            .unwrap();
        let outcome = server_task.await.unwrap().unwrap();
        assert!(outcome.clean_shutdown);
    }

    #[tokio::test]
    async fn handshake_rejects_hello_ack_mismatch_fail_closed() {
        let (helper_stream, mut gw_stream) = TokioUnixStream::pair().unwrap();
        let hex_a = "e".repeat(64);
        let hex_b = "f".repeat(64);
        let session_cfg = ServeSessionConfig {
            uid: 501,
            app_port: 45678,
            mode: HelperMode::External,
            pf_baseline: [hex_a, hex_b],
            mihomo_sha256: None,
            pinned_gateway: AuthenticatedPeer {
                pid: 4242,
                uid: 501,
                gid: 20,
                pid_version: 1,
                birth_us: 123456,
                path: "/Applications/Clash Monitor.app/Contents/MacOS/cfc-gateway".to_owned(),
            },
            audit_interval_ns: 500 * 1_000_000,
            exit_wait_limit_ns: audit::EXIT_WAIT_LIMIT_NS,
            recheck_limit_ns: audit::RECHECK_LIMIT_NS,
            watch_gateway_exit: false,
        };

        let server_task = tokio::spawn(run_serve_session(
            helper_stream,
            session_cfg,
            Arc::new(SystemMonotonicClock),
            Arc::new(AlwaysOkPfChecker),
            Arc::new(CleanProcessSource {
                uid: 501,
                gid: 60501,
            }),
            Arc::new(NoopExitWaiter),
            None,
            None,
            None,
        ));

        let _ = config::read_frame_async_timeout(&mut gw_stream).await.unwrap();
        // Send wrong gateway_pid (9999 != pinned 4242).
        gw_stream
            .write_all(
                &HelperMessage::HelloAck(HelloAckPayload {
                    protocol: IPC_PROTOCOL_VERSION,
                    gateway_pid: 9999,
                    gateway_port: 45678,
                    mode: HelperMode::External,
                })
                .encode_json_frame()
                .unwrap(),
            )
            .await
            .unwrap();

        let err = server_task
            .await
            .unwrap()
            .expect_err("HelloAck gateway_pid mismatch must fail closed");
        assert_eq!(err.code, "E_HANDSHAKE");
    }

    #[test]
    fn self_check_frames_succeeds_without_root() {
        let val = run_self_check_frames().expect("self-check-frames must succeed non-root");
        assert_eq!(val["ok"], true);
        assert_eq!(val["frames_verified"], 13);
        assert_eq!(val["rendezvous_bidirectional_auth"], true);
        assert_eq!(val["heartbeat_received"], true);
        assert_eq!(val["clean_shutdown"], true);
    }

    #[tokio::test]
    async fn managed_audit_bridge_inspect_and_pf_tamper_never_block_on_lifecycle_lock() {
        let base = TempDirBuilder::new()
            .prefix("cm-nonblock-")
            .tempdir_in(RENDEZVOUS_BASE_DIR)
            .expect("tempdir in /private/tmp");
        let rt_cfg = RuntimeDirConfig::for_unprivileged_tests(base.path(), 503).unwrap();
        let clock: Arc<dyn AuditClock> = Arc::new(SystemMonotonicClock);
        let managed = Arc::new(ManagedCoreController::new(ManagedRuntimeConfig {
            runtime_dir_config: rt_cfg,
            mihomo_source_path: None,
            expected_mihomo_sha256: None,
            proxy_port: MANAGED_UPSTREAM_PORT,
            drop_to_nobody: false,
            use_external_mock_core: true,
            listener_checker: Some(Arc::new(|| true)),
            clock,
            admin_sock_self_path: None,
        }));
        let bridge = ManagedAuditBridge(Arc::clone(&managed));

        // Hold the heavy lifecycle mutex (simulating a 3-5s ApplyManagedConfigBytes).
        let _held = managed.lifecycle.lock().await;

        // AuditActor's `inspect_mihomo()` MUST return immediately without stalling
        // (reporting stopped state while lifecycle.lock() is held).
        let inspect = tokio::time::timeout(Duration::from_millis(250), bridge.inspect_mihomo())
            .await
            .expect("inspect_mihomo must never block on lifecycle.lock()");
        let (_, opt_status) = inspect.expect_err("unstarted managed core reports stopped status");
        assert_eq!(opt_status.unwrap().state, "stopped");

        // AuditActor's `on_pf_tampered()` MUST ALSO complete lock-free immediately!
        tokio::time::timeout(
            Duration::from_millis(250),
            bridge.on_pf_tampered("pf tampered during apply"),
        )
        .await
        .expect("on_pf_tampered must never block on lifecycle.lock()");
        assert!(managed.pf_tampered.load(AtomicOrdering::SeqCst));
    }

    #[test]
    fn rendezvous_debug_redacts_token_and_oneshot_survives_unauthorized_peer() {
        let secret = "deadbeefcafebabe0123456789abcdef";
        let policy = RendezvousPolicy {
            base_dir: PathBuf::from(RENDEZVOUS_BASE_DIR),
            session_token: secret.to_owned(),
            expected_uid: 501,
            protected_gid: 60501,
            pinned_gateway_pid: 1234,
            pinned_gateway_birth_us: 999999,
            expected_gateway_path: PathBuf::from("/Applications/Clash Monitor.app/Contents/MacOS/cfc-gateway"),
        };
        let dbg = format!("{policy:?}");
        assert!(
            !dbg.contains(secret),
            "RendezvousPolicy Debug leaked session_token: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"));

        // Verify `accept_rendezvous_oneshot` authenticates the expected peer
        // and unlinks `helper.sock` + removes the directory on completion.
        let base = TempDirBuilder::new()
            .prefix("cm-rv-dos-")
            .tempdir_in(RENDEZVOUS_BASE_DIR)
            .expect("tempdir in /private/tmp");
        let rv_dir = base.path().join("clash-monitor-0123456789abcdef0123456789abcdef");
        fs::create_dir(&rv_dir).expect("create rv dir");
        let sock_path = rv_dir.join(RENDEZVOUS_SOCK_NAME);
        let listener = StdUnixListener::bind(&sock_path).expect("bind test sock");
        let self_pid = unsafe { libc::getpid() } as u32;
        let self_uid = unsafe { libc::getuid() };
        let self_path = current_exe_pidpath().expect("self exe");
        let sock_clone = sock_path.clone();

        let client_handle = std::thread::spawn(move || {
            let _c = StdUnixStream::connect(&sock_clone).expect("authentic peer connect");
            std::thread::sleep(Duration::from_millis(50));
        });
        let (_accepted, peer) = accept_rendezvous_oneshot(
            listener,
            &rv_dir,
            self_uid,
            Some(self_path.as_path()),
        )
        .expect("authentic peer must be accepted");
        client_handle.join().unwrap();
        assert_eq!(peer.pid, self_pid);
        assert!(!sock_path.exists(), "socket must be unlinked after authentic accept");
        assert!(!rv_dir.exists(), "rendezvous dir must be removed after authentic accept");

        // Verify FD-based session token + ready-pipe handoff primitives.
        let (tok_r, tok_w) = create_cloexec_pipe().expect("token pipe");
        write_ready_fd_and_close(tok_w, format!("{secret}\n").as_bytes());
        let raw_tok_r = tok_r.as_raw_fd();
        std::mem::forget(tok_r); // adopted and closed by read_session_token_from_raw_fd
        let read_tok = read_session_token_from_raw_fd(raw_tok_r, true)
            .expect("read valid 32-hex token from FD");
        assert_eq!(read_tok, secret);

        let (ready_r, ready_w) = create_cloexec_pipe().expect("ready pipe");
        write_ready_fd_and_close(ready_w, b"ok\n");
        wait_for_serve_ready_pipe(ready_r, 2).expect("ok ready signal must pass");

        let (ready_r2, ready_w2) = create_cloexec_pipe().expect("ready err pipe");
        write_ready_fd_and_close(ready_w2, b"handshake failed");
        let ready_err = wait_for_serve_ready_pipe(ready_r2, 2)
            .expect_err("error ready signal must fail closed");
        assert_eq!(ready_err.code, "E_SERVE_HANDSHAKE");
        assert!(ready_err.message.contains("handshake failed"));
    }

    #[test]
    fn cli_parser_supports_fd_token_handoff_and_rejects_traversal_and_bad_chrome_binary() {
        let h64 = "a".repeat(64);
        let mk = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

        // `prepare` supports `--session-token-fd` and `--session-token-stdin`
        let prep_fd = parse_cli_args(&mk(&[
            "prepare",
            "--uid",
            "501",
            "--port",
            "45678",
            "--session-token-fd",
            "7",
        ]))
        .expect("prepare --session-token-fd must parse");
        match prep_fd {
            CliCommand::Prepare(a) => {
                assert_eq!(a.session_token_fd, Some(7));
                assert!(a.session_token.is_none());
                assert!(!a.session_token_stdin);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let prep_stdin = parse_cli_args(&mk(&[
            "prepare",
            "--uid",
            "501",
            "--port",
            "45678",
            "--session-token-stdin",
        ]))
        .expect("prepare --session-token-stdin must parse");
        assert!(matches!(
            prep_stdin,
            CliCommand::Prepare(PrepareArgs {
                session_token_stdin: true,
                ..
            })
        ));

        // Multiple token sources rejected
        let dup_tok = parse_cli_args(&mk(&[
            "prepare",
            "--uid",
            "501",
            "--port",
            "45678",
            "--session-token",
            "0123456789abcdef0123456789abcdef",
            "--session-token-fd",
            "7",
        ]))
        .expect_err("multiple session token sources must fail");
        assert_eq!(dup_tok.code, "E_INVALID_ARGS");

        // `serve` supports `--session-token-fd` + `--ready-fd`
        let srv = parse_cli_args(&mk(&[
            "serve",
            "--uid",
            "501",
            "--port",
            "45678",
            "--gateway-pid",
            "2000",
            "--gateway-birth",
            "123456789",
            "--mode",
            "managed",
            "--pf-root-sha256",
            &h64,
            "--pf-anchor-sha256",
            &h64,
            "--session-token-fd",
            "8",
            "--ready-fd",
            "9",
        ]))
        .expect("serve --session-token-fd --ready-fd must parse");
        match srv {
            CliCommand::Serve(a) => {
                assert_eq!(a.session_token_fd, Some(8));
                assert_eq!(a.ready_fd, Some(9));
                assert!(a.ipc_fd.is_none());
                assert!(a.session_token.is_none());
            }
            other => panic!("unexpected: {other:?}"),
        }

        // `--gateway-path` with `..` rejected
        let bad_gw = parse_cli_args(&mk(&[
            "serve",
            "--uid",
            "501",
            "--port",
            "45678",
            "--gateway-pid",
            "2000",
            "--gateway-birth",
            "123456789",
            "--mode",
            "external",
            "--pf-root-sha256",
            &h64,
            "--pf-anchor-sha256",
            &h64,
            "--session-token-fd",
            "8",
            "--gateway-path",
            "/Applications/Clash Monitor.app/Contents/MacOS/../Evil/cfc-gateway",
        ]))
        .expect_err("gateway-path containing .. must be rejected");
        assert_eq!(bad_gw.code, "E_INVALID_PATH");

        // Chrome `--binary` allowlist rejects arbitrary binaries
        let bad_chrome = validate_chrome_binary_path_arg(Some(Path::new("/tmp/evil-binary")))
            .expect_err("arbitrary Chrome --binary must be rejected");
        assert_eq!(bad_chrome.code, "E_INVALID_BINARY");
        assert_eq!(
            validate_chrome_binary_path_arg(None).unwrap(),
            PathBuf::from(pf::CHROME_BINARY_PATH)
        );
        assert_eq!(
            validate_chrome_binary_path_arg(Some(Path::new(pf::CHROME_BINARY_PATH))).unwrap(),
            PathBuf::from(pf::CHROME_BINARY_PATH)
        );
    }

    #[test]
    fn read_exec_status_pipe_parses_claude_version_and_rejects_split_exec_errors() {
        // Valid Claude version on EOF
        let (r1, w1) = create_cloexec_pipe().expect("pipe 1");
        write_ready_fd_and_close(w1, b"desktop=1.2.3\n");
        assert_eq!(
            read_exec_status_pipe(r1, AppTarget::Claude, 2).unwrap(),
            Some("1.2.3".to_owned())
        );

        // Split write of valid version across two chunks, then clean EOF
        let (r2, w2) = create_cloexec_pipe().expect("pipe 2");
        let writer = std::thread::spawn(move || {
            let mut f = unsafe { fs::File::from_raw_fd(w2.as_raw_fd()) };
            std::mem::forget(w2);
            f.write_all(b"desktop=12.").unwrap();
            f.flush().unwrap();
            std::thread::sleep(Duration::from_millis(20));
            f.write_all(b"34.567\n").unwrap();
            drop(f);
        });
        assert_eq!(
            read_exec_status_pipe(r2, AppTarget::Claude, 2).unwrap(),
            Some("12.34.567".to_owned())
        );
        writer.join().unwrap();

        // Split write where execve fails after writing version -> must fail closed!
        let (r3, w3) = create_cloexec_pipe().expect("pipe 3");
        write_ready_fd_and_close(w3, b"desktop=1.2.3\nexecve failed: permission denied");
        let err3 = read_exec_status_pipe(r3, AppTarget::Claude, 2).unwrap_err();
        assert_eq!(err3.code, "E_EXEC_FAILED");
        assert!(err3.message.contains("execve failed"));

        // Empty EOF for Claude (missing desktop=<ver>\n) -> rejected
        let (r4, w4) = create_cloexec_pipe().expect("pipe 4");
        drop(w4);
        let err4 = read_exec_status_pipe(r4, AppTarget::Claude, 2).unwrap_err();
        assert_eq!(err4.code, "E_EXEC_FAILED");

        // Malformed version (>9 digits or missing newline) -> rejected
        let (r5, w5) = create_cloexec_pipe().expect("pipe 5");
        write_ready_fd_and_close(w5, b"desktop=1234567890.1.2\n");
        assert_eq!(
            read_exec_status_pipe(r5, AppTarget::Claude, 2)
                .unwrap_err()
                .code,
            "E_EXEC_FAILED"
        );

        // Chrome expects empty EOF -> Ok(None), non-empty -> E_EXEC_FAILED
        let (r6, w6) = create_cloexec_pipe().expect("pipe 6");
        drop(w6);
        assert_eq!(read_exec_status_pipe(r6, AppTarget::Chrome, 2).unwrap(), None);

        let (r7, w7) = create_cloexec_pipe().expect("pipe 7");
        write_ready_fd_and_close(w7, b"chrome exec failed");
        assert_eq!(
            read_exec_status_pipe(r7, AppTarget::Chrome, 2)
                .unwrap_err()
                .code,
            "E_EXEC_FAILED"
        );
    }
}

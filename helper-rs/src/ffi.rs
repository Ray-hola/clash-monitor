//! Safe Rust FFI wrappers around the statically linked Darwin read-only status
//! probes in `Sources/status.c` (`libcmstatus.a`), plus sleep-advancing
//! monotonic clock access (`libc::CLOCK_MONOTONIC`).
//!
//! All FFI entry points validate arguments fail-closed before crossing into C
//! and explicitly preserve macOS unsigned `nobody` (`4294967294 = 0xffff_fffe`)
//! while rejecting the invalid `u32::MAX` (`0xffff_ffff`) sentinel.

use libc::{c_char, c_int};
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fmt;
use std::net::IpAddr;
use std::os::unix::io::RawFd;

/// Exact macOS `PROC_PIDPATHINFO_MAXSIZE` (`4 * MAXPATHLEN = 4096`), matching
/// `struct cm_peer_info` in `Sources/status.c`.
pub const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

/// Initial process table snapshot capacity (matches `Sources/native_status.py`).
const INITIAL_PROCESS_CAPACITY: usize = 2048;

/// Maximum process table snapshot capacity enforced by `cm_processes` in
/// `Sources/status.c`.
pub const MAX_PROCESS_CAPACITY: usize = 131_072;

/// Nanoseconds per second for `CLOCK_MONOTONIC` conversion.
pub const NS_PER_SEC: u64 = 1_000_000_000;

/// Process table record matching `struct cm_process` in `Sources/status.c`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub pid: u32,
    pub parent: u32,
    pub uid: u32,
    pub ruid: u32,
    pub gid: u32,
    pub rgid: u32,
    pub birth: u64,
}

const _: () = assert!(std::mem::size_of::<ProcessRecord>() == 32);
const _: () = assert!(std::mem::align_of::<ProcessRecord>() == 8);

/// Raw C layout matching `struct cm_peer_info` in `Sources/status.c`.
#[repr(C)]
struct RawCmPeerInfo {
    pid: u32,
    uid: u32,
    gid: u32,
    pid_version: i32,
    birth_us: u64,
    path: [c_char; PROC_PIDPATHINFO_MAXSIZE],
}

const _: () = assert!(std::mem::size_of::<RawCmPeerInfo>() == 24 + PROC_PIDPATHINFO_MAXSIZE);
const _: () = assert!(std::mem::align_of::<RawCmPeerInfo>() == 8);

extern "C" {
    fn cm_claude_identity(team: *const c_char, name: *const c_char) -> c_int;
    fn cm_outside_claude(
        rows: *const ProcessRecord,
        count: c_int,
        uid: u32,
        gid: u32,
        out: *mut u32,
    ) -> c_int;
    fn cm_processes(out: *mut ProcessRecord, capacity: c_int) -> c_int;
    fn cm_peers(p: *const ProcessRecord, port: u16, totals: *mut u32) -> c_int;
    fn cm_alive(pid: c_int, uid: u32, gid: u32, expected: *const c_char) -> c_int;
    fn cm_interface(
        name: *const c_char,
        expected: *const *const c_char,
        count: c_int,
    ) -> c_int;
    fn cm_confirm_ps(pid: c_int, birth: u64, parent: c_int, uid: u32, gid: u32) -> c_int;
    fn cm_audit_processes(
        out: *mut ProcessRecord,
        capacity: c_int,
        uid: u32,
        gid: u32,
        result: *mut c_int,
    ) -> c_int;
    fn cm_process_birth(
        pid: c_int,
        uid: u32,
        gid: u32,
        expected_path: *const c_char,
        birth_out: *mut u64,
    ) -> c_int;
    fn cm_check_listener(
        pid: c_int,
        birth: u64,
        uid: u32,
        gid: u32,
        expected_path: *const c_char,
        port: u16,
        strict_no_extra: c_int,
    ) -> c_int;
    fn cm_owns_listener(pid: c_int, uid: u32, gid: u32, port: u16) -> c_int;
    fn cm_peer_audit_info(sock_fd: c_int, out: *mut RawCmPeerInfo) -> c_int;
}

#[repr(C)]
struct DarwinAuditToken {
    val: [u32; 8],
}

#[link(name = "bsm")]
extern "C" {
    /// Referenced (never invoked directly) so the Darwin linker retains
    /// `/usr/lib/libbsm.0.dylib` even under release LTO / dead-strip, allowing
    /// `cm_peer_audit_info`'s `dlsym(RTLD_DEFAULT, "audit_token_to_*")` to succeed.
    /// Matches `<bsm/libbsm.h>`: `int audit_token_to_pidversion(audit_token_t)`.
    fn audit_token_to_pidversion(atoken: DarwinAuditToken) -> c_int;
}

/// Errors returned by fallible `status.c` FFI wrappers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FfiError {
    /// Caller passed an invalid argument (out-of-range sentinel, empty string,
    /// zero port, negative FD, or interior NUL byte).
    InvalidArgument(&'static str),
    /// `cm_processes` / `cm_audit_processes` failed to capture a complete process
    /// table snapshot (`raw` is the negative C status code).
    ProcessSnapshotFailed(i32),
    /// `cm_audit_processes` returned an out-of-bounds candidate index.
    InvalidSnapshotIndex(i32),
    /// `cm_outside_claude` failed to read code-signing identities (`raw` is the C return).
    CodeSigningQueryFailed(i32),
    /// `cm_interface` failed to enumerate network interfaces (`getifaddrs` error).
    InterfaceQueryFailed(i32),
    /// `cm_peer_audit_info` rejected or could not authenticate the Unix socket peer.
    PeerAuditFailed,
    /// `cm_peer_audit_info` returned a malformed or non-UTF-8 executable path.
    InvalidPeerPath,
}

impl fmt::Display for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid FFI argument: {msg}"),
            Self::ProcessSnapshotFailed(code) => {
                write!(f, "failed to capture complete process snapshot (rc={code})")
            }
            Self::InvalidSnapshotIndex(idx) => {
                write!(f, "audit process snapshot returned invalid candidate index {idx}")
            }
            Self::CodeSigningQueryFailed(code) => {
                write!(f, "failed to query process code-signing identities (rc={code})")
            }
            Self::InterfaceQueryFailed(code) => {
                write!(f, "failed to query network interfaces (rc={code})")
            }
            Self::PeerAuditFailed => f.write_str("Unix socket peer audit verification failed"),
            Self::InvalidPeerPath => {
                f.write_str("Unix socket peer returned malformed or non-UTF-8 executable path")
            }
        }
    }
}

impl std::error::Error for FfiError {}

/// Fine-grained diagnostic status returned by [`check_listener`], matching
/// `enum cm_listener_result` (`1..-10`) in `Sources/status.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(i32)]
pub enum ListenerResult {
    /// Alive, credential/birth/path-verified process exclusively owns
    /// `127.0.0.1:<port>` TCP listener (`CM_LISTEN_OWNED = 1`).
    Owned = 1,
    /// Full FD scan completed; target process does not listen on
    /// `127.0.0.1:<port>` (`CM_LISTEN_NOT_FOUND = 0`).
    NotFound = 0,
    /// Invalid input parameter (`CM_LISTEN_INVALID = -1`).
    Invalid = -1,
    /// `PROC_PIDTBSDINFO` failed (`ESRCH`/`EPERM`/short read) (`CM_LISTEN_NO_PROC = -2`).
    NoProc = -2,
    /// Process not in `SRUN`/`SSLEEP` (e.g., `SZOMB`/`SIDL`/`SSTOP`) or exiting
    /// (`CM_LISTEN_NOT_ALIVE = -3`).
    NotAlive = -3,
    /// Real, effective, or saved UID/GID mismatch (`CM_LISTEN_CRED_MISMATCH = -4`).
    CredMismatch = -4,
    /// Start timestamp zero/overflow or != expected birth (`CM_LISTEN_BIRTH_MISMATCH = -5`).
    BirthMismatch = -5,
    /// `proc_pidpath` failed or bytewise mismatch (`CM_LISTEN_PATH_MISMATCH = -6`).
    PathMismatch = -6,
    /// `PROC_PIDLISTFDS`/`PROC_PIDFDSOCKETINFO` error, OOM, or truncated after
    /// retries (`CM_LISTEN_FDS_ERROR = -7`).
    FdsError = -7,
    /// Post-scan re-check detected exit, PID reuse, path change, or credential
    /// drift (`CM_LISTEN_CHANGED = -8`).
    Changed = -8,
    /// Matched `127.0.0.1:<port>` listener has `SO_REUSEPORT` set
    /// (`CM_LISTEN_REUSEPORT = -9`).
    ReusePort = -9,
    /// Strict mode detected extra INET/INET6 TCP listener or sensitive UDP bind
    /// (`CM_LISTEN_UNEXPECTED_BIND = -10`).
    UnexpectedBind = -10,
}

impl ListenerResult {
    /// Convert a raw C `enum cm_listener_result` code (`1..-10`).
    #[inline]
    pub const fn from_raw(code: i32) -> Option<Self> {
        match code {
            1 => Some(Self::Owned),
            0 => Some(Self::NotFound),
            -1 => Some(Self::Invalid),
            -2 => Some(Self::NoProc),
            -3 => Some(Self::NotAlive),
            -4 => Some(Self::CredMismatch),
            -5 => Some(Self::BirthMismatch),
            -6 => Some(Self::PathMismatch),
            -7 => Some(Self::FdsError),
            -8 => Some(Self::Changed),
            -9 => Some(Self::ReusePort),
            -10 => Some(Self::UnexpectedBind),
            _ => None,
        }
    }

    /// Convert a raw C return code fail-closed: any unrecognized value maps to
    /// [`Self::FdsError`] and NEVER to [`Self::Owned`].
    #[inline]
    pub const fn from_raw_fail_closed(code: i32) -> Self {
        match Self::from_raw(code) {
            Some(result) => result,
            None => Self::FdsError,
        }
    }

    /// Return the exact raw `i32` ABI code (`1..-10`).
    #[inline]
    pub const fn as_raw(self) -> i32 {
        self as i32
    }

    /// Return `true` strictly when the listener is verified owned (`1`).
    #[inline]
    pub const fn is_owned(self) -> bool {
        matches!(self, Self::Owned)
    }
}

impl fmt::Display for ListenerResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Owned => "owned (1)",
            Self::NotFound => "not_found (0)",
            Self::Invalid => "invalid (-1)",
            Self::NoProc => "no_proc (-2)",
            Self::NotAlive => "not_alive (-3)",
            Self::CredMismatch => "cred_mismatch (-4)",
            Self::BirthMismatch => "birth_mismatch (-5)",
            Self::PathMismatch => "path_mismatch (-6)",
            Self::FdsError => "fds_error (-7)",
            Self::Changed => "changed (-8)",
            Self::ReusePort => "reuseport (-9)",
            Self::UnexpectedBind => "unexpected_bind (-10)",
        };
        f.write_str(label)
    }
}

/// Verified Unix domain socket peer identity returned by [`peer_audit_info`].
///
/// Backed by `cm_peer_audit_info` in `Sources/status.c` (`getpeereid` +
/// `LOCAL_PEERPID` + `LOCAL_PEERTOKEN` + bracketed `PROC_PIDTBSDINFO` +
/// `proc_pidpath`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAuditInfo {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub pid_version: i32,
    pub birth_us: u64,
    pub path: String,
}

/// Diagnostic stage returned by `check_ps` inside `cm_audit_processes`
/// (`enum ps_result` in `Sources/status.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(i32)]
pub enum PsCheckResult {
    Confirmed = 1,
    Invalid = -1,
    Unreadable = -2,
    WrongPath = -3,
    Helper = -4,
    Ancestry = -5,
    Gone = -6,
    Changed = -7,
    Snapshot = -8,
}

impl PsCheckResult {
    /// Convert a raw C `enum ps_result` code.
    #[inline]
    pub const fn from_raw(code: i32) -> Option<Self> {
        match code {
            1 => Some(Self::Confirmed),
            -1 => Some(Self::Invalid),
            -2 => Some(Self::Unreadable),
            -3 => Some(Self::WrongPath),
            -4 => Some(Self::Helper),
            -5 => Some(Self::Ancestry),
            -6 => Some(Self::Gone),
            -7 => Some(Self::Changed),
            -8 => Some(Self::Snapshot),
            _ => None,
        }
    }

    /// Return `true` strictly for [`Self::Confirmed`] (`1`).
    #[inline]
    pub const fn is_confirmed(self) -> bool {
        matches!(self, Self::Confirmed)
    }
}

/// Bound evidence for a single transient setuid `/bin/ps` candidate inside an
/// [`AuditSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsCandidateEvidence {
    /// Index into [`AuditSnapshot::processes`].
    pub index: usize,
    /// Exact process record at [`Self::index`].
    pub process: ProcessRecord,
    /// Raw status returned by `check_ps` (`1` = confirmed, `-1..-8` = failure stage).
    pub raw_status: i32,
    /// Parsed [`PsCheckResult`] if recognized.
    pub status: Option<PsCheckResult>,
}

/// Complete kernel process table snapshot paired with optional bound
/// transient `/bin/ps` evidence from [`audit_processes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSnapshot {
    pub processes: Vec<ProcessRecord>,
    pub ps_evidence: Option<PsCandidateEvidence>,
}

/// Live interface check outcome returned by [`check_interface`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InterfaceStatus {
    /// Interface is `IFF_UP | IFF_RUNNING` and carries at least one expected address (`2`).
    Matched,
    /// Interface is `IFF_UP | IFF_RUNNING`, but none of the expected addresses matched (`1`).
    AddressMismatch,
    /// Interface does not exist or is not `IFF_UP | IFF_RUNNING` (`0`).
    NotReady,
}

/// Aggregated connected-peer counts across all processes matching `(uid, gid)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerTotals {
    /// Number of matching processes inspected.
    pub processes: usize,
    /// Established IPv4 TCP connections to `127.0.0.1:<port>`.
    pub gateway: u32,
    /// Other connected TCP/UDP peers.
    pub other: u32,
    /// Number of processes whose FD inspection was partial or failed ownership re-check.
    pub partial: usize,
}

/// Connected-peer counts for a single [`ProcessRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProcessPeers {
    /// Established IPv4 TCP connections to `127.0.0.1:<port>`.
    pub gateway: u32,
    /// Other connected TCP/UDP peers.
    pub other: u32,
    /// `true` if `cm_peers` returned `-1` (partial FD read or ownership/birth drift).
    pub partial: bool,
}

/// Convert a POSIX `timespec` pair into exact integer nanoseconds (`u64`).
///
/// Rejects negative seconds, negative nanoseconds, `tv_nsec >= 1_000_000_000`,
/// and arithmetic overflow.
fn timespec_to_ns(tv_sec: libc::time_t, tv_nsec: libc::c_long) -> Option<u64> {
    let secs = u64::try_from(tv_sec).ok()?;
    let nsecs = u64::try_from(tv_nsec).ok()?;
    if nsecs >= NS_PER_SEC {
        return None;
    }
    secs.checked_mul(NS_PER_SEC)?.checked_add(nsecs)
}

/// Read the OS sleep-advancing monotonic clock (`libc::CLOCK_MONOTONIC`) in
/// exact integer nanoseconds (`u64`).
///
/// On macOS, `CLOCK_MONOTONIC` advances across system sleep (unlike
/// `std::time::Instant` / `CLOCK_UPTIME_RAW`, which pauses during sleep), so
/// leases checked against this clock fail closed immediately upon wake.
///
/// # Panics
/// Panics if `libc::clock_gettime(libc::CLOCK_MONOTONIC, ...)` fails or returns
/// an out-of-range `timespec`.
pub fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a properly aligned, writable `libc::timespec` on the stack,
    // and `libc::CLOCK_MONOTONIC` is a valid POSIX/Darwin clock identifier.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    assert_eq!(
        rc,
        0,
        "libc::clock_gettime(CLOCK_MONOTONIC) failed: {}",
        std::io::Error::last_os_error()
    );
    timespec_to_ns(ts.tv_sec, ts.tv_nsec)
        .expect("libc::clock_gettime(CLOCK_MONOTONIC) returned invalid timespec")
}

/// Strict boolean check: returns `true` ONLY when `pid` is alive, matches exact
/// real/effective/saved `(uid, gid)`, and exclusively listens on TCP
/// `127.0.0.1:<port>` (or dual-stack `::ffff:127.0.0.1:<port>`) without
/// `SO_REUSEPORT`.
pub fn owns_listener(pid: i32, uid: u32, gid: u32, port: u16) -> bool {
    if pid <= 0 || port == 0 || uid == u32::MAX || gid == u32::MAX {
        return false;
    }
    // SAFETY: Pure read-only Darwin libproc query taking scalar arguments.
    unsafe { cm_owns_listener(pid as c_int, uid, gid, port) == 1 }
}

/// Fine-grained listener ownership verification returning [`ListenerResult`]
/// (`1..-10`).
///
/// - Pass `birth == 0` to skip birth matching, or a timestamp from
///   [`process_birth`] to pin against PID reuse.
/// - Pass `expected_path = Some(path)` to require exact bytewise `proc_pidpath`
///   equality (empty paths or interior NUL bytes fail closed with
///   [`ListenerResult::Invalid`]).
/// - Pass `strict_no_extra = true` to reject extra INET/INET6 TCP listeners or
///   sensitive UDP binds with [`ListenerResult::UnexpectedBind`].
pub fn check_listener(
    pid: i32,
    birth: u64,
    uid: u32,
    gid: u32,
    expected_path: Option<&str>,
    port: u16,
    strict_no_extra: bool,
) -> ListenerResult {
    if pid <= 0 || port == 0 || uid == u32::MAX || gid == u32::MAX {
        return ListenerResult::Invalid;
    }
    let c_path = match expected_path {
        Some("") => return ListenerResult::Invalid,
        Some(path) => match CString::new(path) {
            Ok(s) => Some(s),
            Err(_) => return ListenerResult::Invalid,
        },
        None => None,
    };
    let path_ptr = c_path.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
    // SAFETY: `path_ptr` is either NULL or points to a NUL-terminated `CString`
    // that stays alive for the duration of the call.
    let rc = unsafe {
        cm_check_listener(
            pid as c_int,
            birth,
            uid,
            gid,
            path_ptr,
            port,
            c_int::from(strict_no_extra),
        )
    };
    ListenerResult::from_raw_fail_closed(rc)
}

/// Capture the microsecond birth timestamp (`pbi_start_tvsec * 1e6 +
/// pbi_start_tvusec`) of a live process verified against `(uid, gid)` and
/// optional exact `expected_path`.
pub fn process_birth(pid: i32, uid: u32, gid: u32, expected_path: Option<&str>) -> Option<u64> {
    if pid <= 0 || uid == u32::MAX || gid == u32::MAX {
        return None;
    }
    let c_path = match expected_path {
        Some("") => return None,
        Some(path) => Some(CString::new(path).ok()?),
        None => None,
    };
    let path_ptr = c_path.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
    let mut birth: u64 = 0;
    // SAFETY: `birth` is a valid writable `u64` and `path_ptr` is NULL or a
    // valid NUL-terminated `CString` kept alive across the call.
    let rc = unsafe { cm_process_birth(pid as c_int, uid, gid, path_ptr, &mut birth) };
    if rc == 1 && birth > 0 {
        Some(birth)
    } else {
        None
    }
}

/// Authenticate the peer of a connected `AF_UNIX` stream socket via
/// `cm_peer_audit_info` (`getpeereid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`,
/// bracketed `PROC_PIDTBSDINFO`, and `proc_pidpath`).
pub fn peer_audit_info(sock_fd: RawFd) -> Result<PeerAuditInfo, FfiError> {
    if sock_fd < 0 {
        return Err(FfiError::InvalidArgument("sock_fd must be non-negative"));
    }
    // Pin a symbol reference into `/usr/lib/libbsm.0.dylib` so Darwin's linker
    // never dead-strips `libbsm` before `status.c`'s `dlsym(RTLD_DEFAULT, ...)`.
    std::hint::black_box(audit_token_to_pidversion as *const ());
    let mut raw = RawCmPeerInfo {
        pid: 0,
        uid: 0,
        gid: 0,
        pid_version: 0,
        birth_us: 0,
        path: [0; PROC_PIDPATHINFO_MAXSIZE],
    };
    // SAFETY: `raw` is fully initialized, properly aligned, and matches the
    // exact C `struct cm_peer_info` ABI in `Sources/status.c`.
    let rc = unsafe { cm_peer_audit_info(sock_fd as c_int, &mut raw) };
    if rc != 1
        || raw.pid <= 1
        || i32::try_from(raw.pid).is_err()
        || raw.uid == u32::MAX
        || raw.gid == u32::MAX
        || raw.birth_us == 0
    {
        return Err(FfiError::PeerAuditFailed);
    }
    // SAFETY: `raw.path` is fully initialized and `c_char` has the same size
    // and alignment as `u8`.
    let path_bytes =
        unsafe { std::slice::from_raw_parts(raw.path.as_ptr().cast::<u8>(), raw.path.len()) };
    let c_str = CStr::from_bytes_until_nul(path_bytes).map_err(|_| FfiError::InvalidPeerPath)?;
    let path = c_str
        .to_str()
        .map_err(|_| FfiError::InvalidPeerPath)?
        .to_owned();
    if path.is_empty() {
        return Err(FfiError::InvalidPeerPath);
    }
    Ok(PeerAuditInfo {
        pid: raw.pid,
        uid: raw.uid,
        gid: raw.gid,
        pid_version: raw.pid_version,
        birth_us: raw.birth_us,
        path,
    })
}

/// Capture a complete read-only snapshot of live non-zombie processes via
/// `cm_processes`, growing the buffer up to [`MAX_PROCESS_CAPACITY`] on `ENOMEM`.
pub fn processes() -> Result<Vec<ProcessRecord>, FfiError> {
    let mut capacity = INITIAL_PROCESS_CAPACITY;
    loop {
        let mut rows = vec![ProcessRecord::default(); capacity];
        // SAFETY: `rows` has at least `capacity` initialized `ProcessRecord`
        // slots, and `capacity <= MAX_PROCESS_CAPACITY <= c_int::MAX`.
        let count = unsafe { cm_processes(rows.as_mut_ptr(), capacity as c_int) };
        if count == -2 && capacity < MAX_PROCESS_CAPACITY {
            capacity = (capacity * 2).min(MAX_PROCESS_CAPACITY);
            continue;
        }
        if count <= 0 || (count as usize) > capacity {
            return Err(FfiError::ProcessSnapshotFailed(count));
        }
        rows.truncate(count as usize);
        return Ok(rows);
    }
}

/// Capture a complete kernel process snapshot together with optional bound
/// transient `/bin/ps` evidence for protected `(uid, gid)` via
/// `cm_audit_processes`.
pub fn audit_processes(uid: u32, gid: u32) -> Result<AuditSnapshot, FfiError> {
    if uid == u32::MAX || gid == u32::MAX {
        return Err(FfiError::InvalidArgument(
            "uid and gid must not be u32::MAX sentinel",
        ));
    }
    let mut capacity = INITIAL_PROCESS_CAPACITY;
    loop {
        let mut rows = vec![ProcessRecord::default(); capacity];
        let mut result: [c_int; 2] = [-1, 0];
        // SAFETY: `rows` has `capacity` initialized slots, `capacity <= MAX_PROCESS_CAPACITY`,
        // and `result` is a writable 2-element `c_int` array.
        let count = unsafe {
            cm_audit_processes(
                rows.as_mut_ptr(),
                capacity as c_int,
                uid,
                gid,
                result.as_mut_ptr(),
            )
        };
        if count == -2 && capacity < MAX_PROCESS_CAPACITY {
            capacity = (capacity * 2).min(MAX_PROCESS_CAPACITY);
            continue;
        }
        if count <= 0 || (count as usize) > capacity {
            return Err(FfiError::ProcessSnapshotFailed(count));
        }
        rows.truncate(count as usize);
        let index = result[0];
        let ps_evidence = if index == -1 {
            None
        } else if index < -1 || index >= count {
            return Err(FfiError::InvalidSnapshotIndex(index));
        } else {
            let idx = index as usize;
            let raw_status = result[1];
            Some(PsCandidateEvidence {
                index: idx,
                process: rows[idx],
                raw_status,
                status: PsCheckResult::from_raw(raw_status),
            })
        };
        return Ok(AuditSnapshot {
            processes: rows,
            ps_evidence,
        });
    }
}

/// Confirm whether `(pid, birth, parent)` is a legitimate transient setuid
/// `/bin/ps` child of Claude's `disclaimer` helper under `(uid, gid)`.
pub fn confirm_ps(pid: i32, birth: u64, parent: i32, uid: u32, gid: u32) -> bool {
    if pid <= 0
        || parent <= 0
        || birth == 0
        || uid == 0
        || uid == u32::MAX
        || gid == 0
        || gid == u32::MAX
    {
        return false;
    }
    // SAFETY: Pure read-only Darwin sysctl/libproc query taking scalar arguments.
    unsafe { cm_confirm_ps(pid as c_int, birth, parent as c_int, uid, gid) == 1 }
}

/// Check whether `pid` is alive (non-zombie), matches real/effective `(uid, gid)`,
/// and has an executable path bytewise equal to `expected_path`.
pub fn alive(pid: i32, uid: u32, gid: u32, expected_path: &str) -> bool {
    if pid <= 0 || uid == u32::MAX || gid == u32::MAX || expected_path.is_empty() {
        return false;
    }
    let Ok(c_path) = CString::new(expected_path) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated C string alive for the call.
    unsafe { cm_alive(pid as c_int, uid, gid, c_path.as_ptr()) == 1 }
}

/// Check whether a team/signing identifier pair matches a known Anthropic
/// Claude binary (`cm_claude_identity`).
pub fn claude_identity(team: &str, name: &str) -> bool {
    let (Ok(c_team), Ok(c_name)) = (CString::new(team), CString::new(name)) else {
        return false;
    };
    // SAFETY: Both pointers reference valid NUL-terminated `CString` values.
    unsafe { cm_claude_identity(c_team.as_ptr(), c_name.as_ptr()) == 1 }
}

/// Strip a valid CIDR `/prefix` suffix (e.g. `127.0.0.1/8` -> `127.0.0.1`,
/// `::1/128` -> `::1`), leaving invalid or non-CIDR strings untouched so
/// `inet_pton` rejects them fail-closed.
fn strip_valid_cidr(addr: &str) -> &str {
    if let Some((ip_part, prefix_part)) = addr.split_once('/') {
        if !prefix_part.is_empty() && prefix_part.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(prefix) = prefix_part.parse::<u8>() {
                if let Ok(ip) = ip_part.parse::<IpAddr>() {
                    let max_prefix = match ip {
                        IpAddr::V4(_) => 32,
                        IpAddr::V6(_) => 128,
                    };
                    if prefix <= max_prefix {
                        return ip_part;
                    }
                }
            }
        }
    }
    addr
}

/// Verify that network interface `name` is `IFF_UP | IFF_RUNNING` and carries
/// at least one IP address from `expected_addrs` (bare IP or valid CIDR).
pub fn check_interface<S: AsRef<str>>(
    name: &str,
    expected_addrs: &[S],
) -> Result<InterfaceStatus, FfiError> {
    if name.is_empty() {
        return Err(FfiError::InvalidArgument("interface name must not be empty"));
    }
    let c_name = CString::new(name)
        .map_err(|_| FfiError::InvalidArgument("interface name contains interior NUL"))?;
    let count = c_int::try_from(expected_addrs.len())
        .map_err(|_| FfiError::InvalidArgument("too many expected interface addresses"))?;

    let mut c_addrs = Vec::with_capacity(expected_addrs.len());
    for entry in expected_addrs {
        let raw = entry.as_ref();
        if raw.as_bytes().contains(&0) {
            return Err(FfiError::InvalidArgument(
                "interface address contains interior NUL",
            ));
        }
        let ip_only = strip_valid_cidr(raw);
        let c_addr = CString::new(ip_only)
            .map_err(|_| FfiError::InvalidArgument("interface address contains interior NUL"))?;
        c_addrs.push(c_addr);
    }
    let ptrs: Vec<*const c_char> = c_addrs.iter().map(|s| s.as_ptr()).collect();
    let expected_ptr = if ptrs.is_empty() {
        std::ptr::null()
    } else {
        ptrs.as_ptr()
    };

    // SAFETY: `c_name` and all `c_addrs` remain alive for the entire duration
    // of `cm_interface`, and `count == ptrs.len()`. When `count == 0`,
    // `expected_ptr` is NULL and `cm_interface` never dereferences it.
    let rc = unsafe { cm_interface(c_name.as_ptr(), expected_ptr, count) };
    match rc {
        2 => Ok(InterfaceStatus::Matched),
        1 => Ok(InterfaceStatus::AddressMismatch),
        0 => Ok(InterfaceStatus::NotReady),
        other => Err(FfiError::InterfaceQueryFailed(other)),
    }
}

/// Identify sorted PIDs belonging to `uid` that carry an Anthropic Claude code
/// signature while running outside the protected `(uid, gid)` identity, given
/// an existing process snapshot.
pub fn outside_claude_in_snapshot(
    rows: &[ProcessRecord],
    uid: u32,
    gid: u32,
) -> Result<Vec<u32>, FfiError> {
    if uid == u32::MAX || gid == u32::MAX {
        return Err(FfiError::InvalidArgument(
            "uid and gid must not be u32::MAX sentinel",
        ));
    }
    for row in rows {
        if row.pid == 0
            || i32::try_from(row.pid).is_err()
            || row.uid == u32::MAX
            || row.ruid == u32::MAX
            || row.gid == u32::MAX
            || row.rgid == u32::MAX
        {
            return Err(FfiError::InvalidArgument(
                "process snapshot contains invalid pid or u32::MAX credential sentinel",
            ));
        }
    }
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let count = c_int::try_from(rows.len())
        .map_err(|_| FfiError::InvalidArgument("process snapshot exceeds c_int::MAX"))?;
    let mut out = vec![0u32; rows.len()];
    // SAFETY: `rows` has `count > 0` valid elements and `out` has space for up to
    // `count` `u32` PIDs (the maximum `cm_outside_claude` can write).
    let n = unsafe { cm_outside_claude(rows.as_ptr(), count, uid, gid, out.as_mut_ptr()) };
    if n < 0 || (n as usize) > rows.len() {
        return Err(FfiError::CodeSigningQueryFailed(n));
    }
    out.truncate(n as usize);
    out.sort_unstable();
    Ok(out)
}

/// Capture a fresh process snapshot and return sorted PIDs of Anthropic
/// Claude-signed processes running under `uid` outside the protected `(uid, gid)`
/// identity.
pub fn outside_claude(uid: u32, gid: u32) -> Result<Vec<u32>, FfiError> {
    let snapshot = processes()?;
    outside_claude_in_snapshot(&snapshot, uid, gid)
}

/// Inspect connected TCP/UDP peers for a single [`ProcessRecord`] against
/// gateway loopback `port`.
pub fn process_peers(process: &ProcessRecord, port: u16) -> Result<ProcessPeers, FfiError> {
    if port == 0 {
        return Err(FfiError::InvalidArgument("port must be non-zero"));
    }
    if process.pid == 0
        || i32::try_from(process.pid).is_err()
        || process.birth == 0
        || process.uid == u32::MAX
        || process.ruid == u32::MAX
        || process.gid == u32::MAX
        || process.rgid == u32::MAX
    {
        return Err(FfiError::InvalidArgument(
            "process record has invalid pid, birth, or u32::MAX credential sentinel",
        ));
    }
    let mut totals = [0u32; 2];
    // SAFETY: `process` is a valid `ProcessRecord` reference and `totals` is a
    // writable 2-element `u32` array.
    let rc = unsafe { cm_peers(process as *const ProcessRecord, port, totals.as_mut_ptr()) };
    Ok(ProcessPeers {
        gateway: totals[0],
        other: totals[1],
        partial: rc != 0,
    })
}

/// Aggregate connected TCP/UDP peers across all records in `rows` whose real
/// and effective `(uid, gid)` match `(uid, gid)`.
pub fn peers_in_snapshot(
    rows: &[ProcessRecord],
    uid: u32,
    gid: u32,
    port: u16,
) -> Result<PeerTotals, FfiError> {
    if port == 0 {
        return Err(FfiError::InvalidArgument("port must be non-zero"));
    }
    if uid == u32::MAX || gid == u32::MAX {
        return Err(FfiError::InvalidArgument(
            "uid and gid must not be u32::MAX sentinel",
        ));
    }
    let mut summary = PeerTotals::default();
    for row in rows {
        if row.uid != uid || row.ruid != uid || row.gid != gid || row.rgid != gid {
            continue;
        }
        summary.processes += 1;
        let single = process_peers(row, port)?;
        summary.gateway = summary.gateway.saturating_add(single.gateway);
        summary.other = summary.other.saturating_add(single.other);
        if single.partial {
            summary.partial += 1;
        }
    }
    Ok(summary)
}

/// Capture a fresh process snapshot and aggregate connected TCP/UDP peers for
/// all processes matching exact real and effective `(uid, gid)`.
pub fn peers(uid: u32, gid: u32, port: u16) -> Result<PeerTotals, FfiError> {
    if port == 0 {
        return Err(FfiError::InvalidArgument("port must be non-zero"));
    }
    if uid == u32::MAX || gid == u32::MAX {
        return Err(FfiError::InvalidArgument(
            "uid and gid must not be u32::MAX sentinel",
        ));
    }
    let snapshot = processes()?;
    peers_in_snapshot(&snapshot, uid, gid, port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::process::Command;
    use std::sync::Mutex;
    use std::thread;
    use std::time::{Duration, Instant};

    /// Serializes tests that bind INET/INET6 sockets in the current test
    /// process so `strict_no_extra = true` never observes sibling test listeners.
    static SELF_SOCKET_LOCK: Mutex<()> = Mutex::new(());

    fn current_ids() -> (i32, u32, u32) {
        // SAFETY: POSIX `getpid`, `getuid`, `getgid` are always safe to call.
        unsafe { (libc::getpid(), libc::getuid(), libc::getgid()) }
    }

    fn bind_ipv6_tcp(addr: &str, v6only: bool, reuseport: bool) -> (RawFd, u16) {
        unsafe {
            let fd = libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0);
            assert!(fd >= 0, "socket(AF_INET6) failed");

            let flag: c_int = c_int::from(v6only);
            assert_eq!(
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    (&flag as *const c_int).cast(),
                    std::mem::size_of::<c_int>() as libc::socklen_t,
                ),
                0
            );

            if reuseport {
                let rp: c_int = 1;
                assert_eq!(
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_REUSEPORT,
                        (&rp as *const c_int).cast(),
                        std::mem::size_of::<c_int>() as libc::socklen_t,
                    ),
                    0
                );
            }

            let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
            sa.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = 0;
            sa.sin6_addr.s6_addr = addr
                .parse::<std::net::Ipv6Addr>()
                .expect("valid IPv6 address")
                .octets();

            assert_eq!(
                libc::bind(
                    fd,
                    (&sa as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                ),
                0,
                "bind({addr}) failed: {}",
                std::io::Error::last_os_error()
            );
            assert_eq!(libc::listen(fd, 4), 0);

            let mut bound: libc::sockaddr_in6 = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            assert_eq!(
                libc::getsockname(fd, (&mut bound as *mut libc::sockaddr_in6).cast(), &mut len),
                0
            );
            (fd, u16::from_be(bound.sin6_port))
        }
    }

    struct FdGuard(RawFd);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            // SAFETY: Owned file descriptor closed once on drop.
            unsafe {
                libc::close(self.0);
            }
        }
    }

    #[test]
    fn listener_result_roundtrip_and_fail_closed() {
        let pairs = [
            (1, ListenerResult::Owned),
            (0, ListenerResult::NotFound),
            (-1, ListenerResult::Invalid),
            (-2, ListenerResult::NoProc),
            (-3, ListenerResult::NotAlive),
            (-4, ListenerResult::CredMismatch),
            (-5, ListenerResult::BirthMismatch),
            (-6, ListenerResult::PathMismatch),
            (-7, ListenerResult::FdsError),
            (-8, ListenerResult::Changed),
            (-9, ListenerResult::ReusePort),
            (-10, ListenerResult::UnexpectedBind),
        ];
        for (raw, expected) in pairs {
            assert_eq!(ListenerResult::from_raw(raw), Some(expected));
            assert_eq!(ListenerResult::from_raw_fail_closed(raw), expected);
            assert_eq!(expected.as_raw(), raw);
            assert_eq!(expected.is_owned(), raw == 1);
            assert!(!expected.to_string().is_empty());
        }

        for unknown in [2, 99, -11, -999, i32::MIN, i32::MAX] {
            assert_eq!(ListenerResult::from_raw(unknown), None);
            let mapped = ListenerResult::from_raw_fail_closed(unknown);
            assert_eq!(mapped, ListenerResult::FdsError);
            assert!(!mapped.is_owned());
        }
    }

    #[test]
    fn monotonic_now_ns_advances_and_validates_timespec() {
        let t0 = monotonic_now_ns();
        assert!(t0 > 0);
        let mut prev = t0;
        for _ in 0..32 {
            let cur = monotonic_now_ns();
            assert!(cur >= prev, "CLOCK_MONOTONIC regressed: {cur} < {prev}");
            prev = cur;
        }
        thread::sleep(Duration::from_millis(10));
        let t1 = monotonic_now_ns();
        let delta = t1.saturating_sub(t0);
        assert!(delta >= 5_000_000, "expected >= 5ms elapsed, got {delta}ns");
        assert!(delta < 30 * NS_PER_SEC, "unexpectedly large delta: {delta}ns");

        assert_eq!(timespec_to_ns(0, 0), Some(0));
        assert_eq!(timespec_to_ns(2, 500_000_000), Some(2_500_000_000));
        assert_eq!(timespec_to_ns(-1, 0), None);
        assert_eq!(timespec_to_ns(0, -1), None);
        assert_eq!(timespec_to_ns(0, NS_PER_SEC as libc::c_long), None);
        assert_eq!(timespec_to_ns(libc::time_t::MAX, 0), None);
    }

    #[test]
    fn owns_and_check_listener_loopback_strict_and_errors() {
        let _guard = SELF_SOCKET_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (pid, uid, gid) = current_ids();
        let birth = process_birth(pid, uid, gid, None).expect("self process_birth");
        assert!(birth > 0);

        // Fetch exact kernel path via unix socketpair peer_audit_info so path
        // matches `proc_pidpath` even across firmlinks/symlinks.
        let (sa, _sb) = UnixStream::pair().expect("UnixStream::pair");
        let self_path = peer_audit_info(sa.as_raw_fd()).expect("self peer_audit_info").path;
        assert_eq!(process_birth(pid, uid, gid, Some(&self_path)), Some(birth));
        assert_eq!(process_birth(pid, uid, gid, Some("/bin/not-this-process")), None);
        assert_eq!(process_birth(pid, uid, gid, Some("")), None);
        assert_eq!(process_birth(pid, uid, gid, Some("/bin/a\0b")), None);
        assert_eq!(process_birth(0, uid, gid, None), None);
        assert_eq!(process_birth(pid, u32::MAX, gid, None), None);
        assert_eq!(process_birth(pid, uid, u32::MAX, None), None);

        // Bound-but-not-listening TCP socket must report NotFound / false.
        let raw_bound = unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            assert!(fd >= 0);
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = 0;
            sa.sin_addr.s_addr = u32::to_be(libc::INADDR_LOOPBACK);
            assert_eq!(
                libc::bind(
                    fd,
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                ),
                0
            );
            let mut bound: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            assert_eq!(
                libc::getsockname(fd, (&mut bound as *mut libc::sockaddr_in).cast(), &mut len),
                0
            );
            (FdGuard(fd), u16::from_be(bound.sin_port))
        };
        assert!(!owns_listener(pid, uid, gid, raw_bound.1));
        assert_eq!(
            check_listener(pid, birth, uid, gid, Some(&self_path), raw_bound.1, false),
            ListenerResult::NotFound
        );
        drop(raw_bound);

        // Live TCP listener on 127.0.0.1:<port>.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let port = listener.local_addr().unwrap().port();

        assert!(owns_listener(pid, uid, gid, port));
        assert_eq!(
            check_listener(pid, birth, uid, gid, Some(&self_path), port, true),
            ListenerResult::Owned
        );

        let wrong_port = if port > 1 { port - 1 } else { port + 1 };
        assert!(!owns_listener(pid, uid, gid, wrong_port));
        assert_eq!(
            check_listener(pid, birth, uid, gid, Some(&self_path), wrong_port, false),
            ListenerResult::NotFound
        );

        // Credential mismatches including macOS unsigned nobody (4294967294).
        for (bad_uid, bad_gid) in [(uid + 1, gid), (uid, gid + 1), (4_294_967_294, 4_294_967_294)] {
            assert!(!owns_listener(pid, bad_uid, bad_gid, port));
            assert_eq!(
                check_listener(pid, birth, bad_uid, bad_gid, None, port, false),
                ListenerResult::CredMismatch
            );
        }

        // Birth mismatch, path mismatch, invalid args.
        assert_eq!(
            check_listener(pid, birth + 1, uid, gid, None, port, false),
            ListenerResult::BirthMismatch
        );
        assert_eq!(
            check_listener(pid, birth, uid, gid, Some("/bin/not-this-process"), port, false),
            ListenerResult::PathMismatch
        );
        assert_eq!(
            check_listener(pid, birth, uid, gid, Some(""), port, false),
            ListenerResult::Invalid
        );
        assert_eq!(
            check_listener(pid, birth, uid, gid, Some("/bin/a\0b"), port, false),
            ListenerResult::Invalid
        );
        assert_eq!(
            check_listener(0, birth, uid, gid, None, port, false),
            ListenerResult::Invalid
        );
        assert_eq!(
            check_listener(-1, birth, uid, gid, None, port, false),
            ListenerResult::Invalid
        );
        assert_eq!(
            check_listener(pid, birth, uid, gid, None, 0, false),
            ListenerResult::Invalid
        );
        assert_eq!(
            check_listener(pid, birth, u32::MAX, gid, None, port, false),
            ListenerResult::Invalid
        );
        assert_eq!(
            check_listener(pid, birth, uid, u32::MAX, None, port, false),
            ListenerResult::Invalid
        );
        assert!(!owns_listener(0, uid, gid, port));
        assert!(!owns_listener(pid, uid, gid, 0));
        assert!(!owns_listener(pid, u32::MAX, gid, port));
        assert!(!owns_listener(pid, uid, u32::MAX, port));

        // Strict mode rejects extra INET TCP listener with UnexpectedBind (-10).
        {
            let _extra = TcpListener::bind("127.0.0.1:0").expect("bind extra");
            assert_eq!(
                check_listener(pid, birth, uid, gid, Some(&self_path), port, true),
                ListenerResult::UnexpectedBind
            );
            assert_eq!(
                check_listener(pid, birth, uid, gid, Some(&self_path), port, false),
                ListenerResult::Owned
            );
        }

        drop(listener);
        assert!(!owns_listener(pid, uid, gid, port));
        assert_eq!(
            check_listener(pid, birth, uid, gid, None, port, false),
            ListenerResult::NotFound
        );
    }

    #[test]
    fn check_listener_ipv6_v4mapped_wildcards_udp_and_reuseport() {
        let _guard = SELF_SOCKET_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (pid, uid, gid) = current_ids();
        let birth = process_birth(pid, uid, gid, None).expect("self birth");

        // Dual-stack ::ffff:127.0.0.1 -> Owned.
        let (fd_v4m, port_v4m) = bind_ipv6_tcp("::ffff:127.0.0.1", false, false);
        let _g_v4m = FdGuard(fd_v4m);
        assert!(owns_listener(pid, uid, gid, port_v4m));
        assert_eq!(
            check_listener(pid, birth, uid, gid, None, port_v4m, false),
            ListenerResult::Owned
        );
        drop(_g_v4m);

        // Wildcard 0.0.0.0 must be rejected.
        let wildcard4 = TcpListener::bind("0.0.0.0:0").expect("bind 0.0.0.0");
        let wport4 = wildcard4.local_addr().unwrap().port();
        assert!(!owns_listener(pid, uid, gid, wport4));
        assert_eq!(
            check_listener(pid, birth, uid, gid, None, wport4, false),
            ListenerResult::NotFound
        );
        drop(wildcard4);

        // IPv6 wildcard [::] and pure IPv6 loopback [::1] must be rejected.
        for addr in ["::", "::1"] {
            for v6only in [false, true] {
                let (fd, p) = bind_ipv6_tcp(addr, v6only, false);
                let _g = FdGuard(fd);
                assert!(!owns_listener(pid, uid, gid, p));
                assert_eq!(
                    check_listener(pid, birth, uid, gid, None, p, false),
                    ListenerResult::NotFound
                );
            }
        }

        // UDP socket bound to 127.0.0.1:<port> must be rejected.
        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        let uport = udp.local_addr().unwrap().port();
        assert!(!owns_listener(pid, uid, gid, uport));
        drop(udp);

        // SO_REUSEPORT listener on 127.0.0.1:<port> must return ReusePort (-9).
        let (rp_guard, rp_port) = unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            assert!(fd >= 0);
            let one: c_int = 1;
            assert_eq!(
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEPORT,
                    (&one as *const c_int).cast(),
                    std::mem::size_of::<c_int>() as libc::socklen_t,
                ),
                0
            );
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = 0;
            sa.sin_addr.s_addr = u32::to_be(libc::INADDR_LOOPBACK);
            assert_eq!(
                libc::bind(
                    fd,
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                ),
                0
            );
            assert_eq!(libc::listen(fd, 4), 0);
            let mut bound: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            assert_eq!(
                libc::getsockname(fd, (&mut bound as *mut libc::sockaddr_in).cast(), &mut len),
                0
            );
            (FdGuard(fd), u16::from_be(bound.sin_port))
        };
        assert!(!owns_listener(pid, uid, gid, rp_port));
        assert_eq!(
            check_listener(pid, birth, uid, gid, None, rp_port, false),
            ListenerResult::ReusePort
        );
        drop(rp_guard);

        // SO_REUSEPORT on dual-stack ::ffff:127.0.0.1 -> ReusePort (-9).
        let (fd6, port6) = bind_ipv6_tcp("::ffff:127.0.0.1", false, true);
        let _g6 = FdGuard(fd6);
        assert!(!owns_listener(pid, uid, gid, port6));
        assert_eq!(
            check_listener(pid, birth, uid, gid, None, port6, false),
            ListenerResult::ReusePort
        );
    }

    #[test]
    fn child_lifecycle_alive_sigstop_and_reaped_proc() {
        let (_, uid, gid) = current_ids();
        let child = Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn /bin/sleep");
        let cpid = child.id() as i32;

        struct ChildCleanup(std::process::Child);
        impl Drop for ChildCleanup {
            fn drop(&mut self) {
                unsafe {
                    libc::kill(self.0.id() as libc::pid_t, libc::SIGCONT);
                }
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut guard = ChildCleanup(child);

        assert!(alive(cpid, uid, gid, "/bin/sleep"));
        assert!(!alive(cpid, uid + 1, gid, "/bin/sleep"));
        assert!(!alive(cpid, uid, gid + 1, "/bin/sleep"));
        assert!(!alive(cpid, uid, gid, "/bin/not-sleep"));
        assert!(!alive(cpid, uid, gid, ""));
        assert!(!alive(cpid, uid, gid, "/bin/sleep\0extra"));

        let cbirth = process_birth(cpid, uid, gid, Some("/bin/sleep")).expect("child birth");
        assert_eq!(
            check_listener(cpid, cbirth, uid, gid, Some("/bin/sleep"), 17893, false),
            ListenerResult::NotFound
        );

        // SIGSTOP -> NotAlive (-3); SIGCONT -> NotFound (0).
        unsafe {
            assert_eq!(libc::kill(cpid, libc::SIGSTOP), 0);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while check_listener(cpid, cbirth, uid, gid, Some("/bin/sleep"), 17893, false)
            != ListenerResult::NotAlive
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            check_listener(cpid, cbirth, uid, gid, Some("/bin/sleep"), 17893, false),
            ListenerResult::NotAlive
        );

        unsafe {
            assert_eq!(libc::kill(cpid, libc::SIGCONT), 0);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while check_listener(cpid, cbirth, uid, gid, Some("/bin/sleep"), 17893, false)
            != ListenerResult::NotFound
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            check_listener(cpid, cbirth, uid, gid, Some("/bin/sleep"), 17893, false),
            ListenerResult::NotFound
        );

        let _ = guard.0.kill();
        let _ = guard.0.wait();
        assert!(!alive(cpid, uid, gid, "/bin/sleep"));
        assert_eq!(
            check_listener(cpid, cbirth, uid, gid, Some("/bin/sleep"), 17893, false),
            ListenerResult::NoProc
        );
    }

    #[test]
    fn peer_audit_info_over_unix_socketpair_and_rejects_bad_fds() {
        let _guard = SELF_SOCKET_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (pid, uid, gid) = current_ids();
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };

        assert_eq!(
            peer_audit_info(-1),
            Err(FfiError::InvalidArgument("sock_fd must be non-negative"))
        );

        // Non-Unix socket (AF_INET) must fail peer_audit_info.
        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        assert_eq!(peer_audit_info(udp.as_raw_fd()), Err(FfiError::PeerAuditFailed));
        drop(udp);

        let (a, _b) = UnixStream::pair().expect("UnixStream::pair");
        let info = peer_audit_info(a.as_raw_fd()).expect("peer_audit_info on socketpair");
        assert_eq!(info.pid, pid as u32);
        assert_eq!(info.uid, euid);
        assert_eq!(info.gid, egid);
        assert!(!info.path.is_empty());
        assert_eq!(
            Some(info.birth_us),
            process_birth(pid, uid, gid, Some(&info.path))
        );
    }

    #[test]
    fn processes_audit_confirm_ps_and_outside_claude() {
        let (pid, uid, gid) = current_ids();
        let ppid = unsafe { libc::getppid() } as u32;
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };

        let snap = audit_processes(uid, gid).expect("audit_processes");
        let self_row = snap
            .processes
            .iter()
            .find(|r| r.pid == pid as u32)
            .expect("current process must be in snapshot");
        assert_eq!(self_row.parent, ppid);
        assert_eq!(self_row.uid, euid);
        assert_eq!(self_row.ruid, uid);
        assert_eq!(self_row.gid, egid);
        assert_eq!(self_row.rgid, gid);
        assert!(self_row.birth > 0);
        assert!(snap.ps_evidence.is_none());

        assert_eq!(
            audit_processes(u32::MAX, gid),
            Err(FfiError::InvalidArgument(
                "uid and gid must not be u32::MAX sentinel"
            ))
        );

        assert!(!confirm_ps(pid, self_row.birth, ppid as i32, uid, gid));
        assert!(!confirm_ps(0, self_row.birth, ppid as i32, uid, gid));
        assert!(!confirm_ps(pid, 0, ppid as i32, uid, gid));
        assert!(!confirm_ps(pid, self_row.birth, 0, uid, gid));
        assert!(!confirm_ps(pid, self_row.birth, ppid as i32, 0, gid));

        assert!(claude_identity("Q6L2SF6YDW", "com.anthropic.claude-code"));
        assert!(claude_identity(
            "Q6L2SF6YDW",
            "com.anthropic.claudefordesktop.helper"
        ));
        assert!(!claude_identity("FAKE", "com.anthropic.claude-code"));
        assert!(!claude_identity("Q6L2SF6YDW", "other-app"));
        assert!(!claude_identity("Q6L2SF6YDW\0", "com.anthropic.claude-code"));

        let outside = outside_claude(uid, 60_000 + uid).expect("outside_claude");
        assert!(!outside.contains(&(pid as u32)));
    }

    #[test]
    fn check_interface_loopback_and_validation() {
        let _guard = SELF_SOCKET_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            check_interface("lo0", &["127.0.0.1"]),
            Ok(InterfaceStatus::Matched)
        );
        assert_eq!(
            check_interface("lo0", &["127.0.0.1/8"]),
            Ok(InterfaceStatus::Matched)
        );
        assert_eq!(
            check_interface("lo0", &["::1"]),
            Ok(InterfaceStatus::Matched)
        );
        assert_eq!(
            check_interface("lo0", &["::1/128"]),
            Ok(InterfaceStatus::Matched)
        );
        assert_eq!(
            check_interface("lo0", &["127.0.0.10"]),
            Ok(InterfaceStatus::AddressMismatch)
        );
        assert_eq!(
            check_interface("lo0", &["not-an-ip"]),
            Ok(InterfaceStatus::AddressMismatch)
        );
        assert_eq!(
            check_interface("lo0", &["127.0.0.1/33"]),
            Ok(InterfaceStatus::AddressMismatch)
        );
        assert_eq!(
            check_interface::<&str>("lo0", &[]),
            Ok(InterfaceStatus::AddressMismatch)
        );
        assert_eq!(
            check_interface("utun999999", &["127.0.0.1/8"]),
            Ok(InterfaceStatus::NotReady)
        );
        assert!(matches!(
            check_interface("", &["127.0.0.1"]),
            Err(FfiError::InvalidArgument(_))
        ));
        assert!(matches!(
            check_interface("lo0\0bad", &["127.0.0.1"]),
            Err(FfiError::InvalidArgument(_))
        ));
        assert!(matches!(
            check_interface("lo0", &["127.0.0.1\0extra"]),
            Err(FfiError::InvalidArgument(_))
        ));
    }

    #[test]
    fn peers_tracks_gateway_other_and_partial() {
        let _guard = SELF_SOCKET_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (pid, uid, gid) = current_ids();
        let rows = processes().expect("processes");
        let self_row = *rows
            .iter()
            .find(|r| r.pid == pid as u32)
            .expect("current process in snapshot");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let addr: SocketAddr = listener.local_addr().unwrap();
        let port = addr.port();

        assert_eq!(
            peers_in_snapshot(&[self_row], uid, gid + 1, port)
                .unwrap()
                .processes,
            0
        );
        let initial = peers_in_snapshot(&[self_row], uid, gid, port).unwrap();
        assert_eq!(initial.processes, 1);
        assert_eq!(initial.gateway, 0);
        assert_eq!(initial.partial, 0);

        let client = TcpStream::connect(addr).expect("connect client");
        let (_accepted, _) = listener.accept().expect("accept");
        let connected = peers_in_snapshot(&[self_row], uid, gid, port).unwrap();
        assert_eq!(connected.gateway, 1);
        assert_eq!(connected.other, initial.other + 1);

        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        udp.connect(addr).expect("connect udp");
        let with_udp = peers_in_snapshot(&[self_row], uid, gid, port).unwrap();
        assert_eq!(with_udp.gateway, 1);
        assert_eq!(with_udp.other, initial.other + 2);
        drop(udp);
        drop(client);
        drop(_accepted);

        // Birth mismatch causes cm_peers to fail ownership check and count as partial.
        let mut stale = self_row;
        stale.birth = stale.birth.wrapping_add(1);
        let stale_res = peers_in_snapshot(&[stale], uid, gid, port).unwrap();
        assert_eq!(stale_res.partial, 1);

        assert!(matches!(
            peers(uid, gid, 0),
            Err(FfiError::InvalidArgument(_))
        ));
        assert!(peers(uid, gid, port).is_ok());
    }

    #[test]
    fn process_peers_and_outside_claude_validate_record_bounds_and_preserve_nobody() {
        let valid_nobody = ProcessRecord {
            pid: 1,
            parent: 0,
            uid: 4_294_967_294,
            ruid: 4_294_967_294,
            gid: 4_294_967_294,
            rgid: 4_294_967_294,
            birth: 123_456,
        };
        // Unsigned nobody (4294967294) passes pre-FFI validation (never treated as invalid).
        assert!(process_peers(&valid_nobody, 45678).is_ok());
        assert!(outside_claude_in_snapshot(&[valid_nobody], 4_294_967_294, 4_294_967_294).is_ok());
        assert_eq!(outside_claude_in_snapshot(&[], 501, 60501), Ok(Vec::new()));

        // Crafted untrusted records with pid==0, pid>i32::MAX, birth==0, or u32::MAX sentinels fail closed.
        let invalid_peer_records = [
            ProcessRecord { pid: 0, ..valid_nobody },
            ProcessRecord { pid: (i32::MAX as u32) + 1, ..valid_nobody },
            ProcessRecord { pid: u32::MAX, ..valid_nobody },
            ProcessRecord { birth: 0, ..valid_nobody },
            ProcessRecord { uid: u32::MAX, ..valid_nobody },
            ProcessRecord { ruid: u32::MAX, ..valid_nobody },
            ProcessRecord { gid: u32::MAX, ..valid_nobody },
            ProcessRecord { rgid: u32::MAX, ..valid_nobody },
        ];
        for bad in invalid_peer_records {
            assert!(
                matches!(process_peers(&bad, 45678), Err(FfiError::InvalidArgument(_))),
                "process_peers must reject invalid record {bad:?}"
            );
        }

        let invalid_outside_records = [
            ProcessRecord { pid: 0, ..valid_nobody },
            ProcessRecord { pid: (i32::MAX as u32) + 1, ..valid_nobody },
            ProcessRecord { uid: u32::MAX, ..valid_nobody },
            ProcessRecord { ruid: u32::MAX, ..valid_nobody },
            ProcessRecord { gid: u32::MAX, ..valid_nobody },
            ProcessRecord { rgid: u32::MAX, ..valid_nobody },
        ];
        for bad in invalid_outside_records {
            assert!(
                matches!(
                    outside_claude_in_snapshot(&[bad], 501, 60501),
                    Err(FfiError::InvalidArgument(_))
                ),
                "outside_claude_in_snapshot must reject invalid record {bad:?}"
            );
        }

        // CIDR prefix with leading '+' is rejected rather than stripped.
        assert_eq!(strip_valid_cidr("127.0.0.1/+8"), "127.0.0.1/+8");
        assert_eq!(strip_valid_cidr("127.0.0.1/8"), "127.0.0.1");
    }
}

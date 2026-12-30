//! Zero-Python, zero-Ruby first-run setup diagnostics, native bundle parity
//! checks, symlink-safe `claude-guard` shortcut management, `claude_binding`
//! symlink verification, and read-only Santa status parsing for Claude Monitor
//! 0.7 (`cfc-gateway`).
//!
//! Direct native Rust port of:
//! - `Sources/setup_checks.py` (`shortcut`, `extension_state`, `santa`, `proxy`,
//!   `components`, `inspect` — completely eliminating `/usr/bin/python3` and
//!   `/usr/bin/ruby` runtime dependencies!)
//! - `Sources/claude_binding.py` (`Binding` receipt validation, symlink checks,
//!   atomic `renamex_np(RENAME_SWAP)` link binding and rollback)
//! - `Sources/santa_policy.py` (read-only `validate_tool`, `configured`,
//!   `status` JSON parser)
//!
//! Safety guarantees:
//! - Read-only by default; when `configure_shortcut = true`, ONLY creates a
//!   missing user-owned `~/.local/bin/claude-guard` symlink using
//!   `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` traversal and `0o022` writability
//!   checks (never overwrites existing files/symlinks or follows redirected dirs).
//! - Uses `crate::clock::monotonic_now_ns()` (`CLOCK_MONOTONIC`) for all
//!   subprocess deadlines — NEVER `std::time::Instant`.
//! - Zero outbound network requests; proxy inspection touches only local Unix
//!   controller sockets and `127.0.0.1:<port>`.

use crate::clock::monotonic_now_ns;
use crate::mihomo::{
    parse_ordered_yaml_bytes, read_proxy_mode, ManagedConfigStore, ProxyMode,
};
use crate::types::{
    MonotonicNs, EXTERNAL_UPSTREAM_PORT, MANAGED_UPSTREAM_PORT, NS_PER_SEC,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, CString, OsStr};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::RawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Canonical Constants
// ---------------------------------------------------------------------------

/// Official Santa CLI location (`Sources/santa_policy.py::CTL`).
pub const SANTA_CTL_PATH: &str = "/Applications/Santa.app/Contents/MacOS/santactl";

/// Santa Endpoint Security daemon bundle identifier (`Sources/setup_checks.py::DAEMON`).
pub const SANTA_DAEMON_ID: &str = "com.northpolesec.santa.daemon";

/// North Pole Security Apple Team ID.
pub const SANTA_TEAM_ID: &str = "ZMCG7MLDV9";

/// System extension category queried via `systemextensionsctl`.
pub const SANTA_ENDPOINT_SECURITY_CATEGORY: &str =
    "com.apple.system_extension.endpoint_security";

/// `codesign` designated requirement for `santactl`.
pub const SANTA_CTL_CODESIGN_REQ: &str = concat!(
    "anchor apple generic and certificate leaf[subject.OU] = \"ZMCG7MLDV9\" ",
    "and identifier \"com.northpolesec.santa.ctl\""
);

/// Default directory under `/private/var` where per-UID Santa roots live.
pub const SANTA_VAR_ROOT: &str = "/private/var";

/// Bundle identifier of `Clash Monitor.app`.
pub const MAIN_BUNDLE_ID: &str = "local.clashforclaude.app";

/// Bundle identifier and executable of `Clash Monitor Checks.app`.
pub const CHECKS_BUNDLE_ID: &str = "local.clashforclaude.checks";
pub const CHECKS_EXECUTABLE: &str = "ClashForClaudeChecks";

/// Bundle identifier and executable of `Claude Gateway.app`.
pub const GATEWAY_BUNDLE_ID: &str = "local.clashforclaude.claude-entry";
pub const GATEWAY_EXECUTABLE: &str = "ClaudeGateway";

/// Native 0.7.0 executables required inside `Clash Monitor.app/Contents/MacOS/`.
pub const REQUIRED_MACOS_EXECUTABLES: [&str; 4] = [
    "cfc-gateway",
    "cfc-checks",
    "cm-helper",
    "cfc-cli",
];

/// Static web assets required inside `Clash Monitor.app/Contents/Resources/ChecksWeb/`.
pub const REQUIRED_CHECKS_WEB_FILES: [&str; 4] = [
    "index.html",
    "checks.css",
    "checks.js",
    "targets.json",
];

/// Maximum `Info.plist` size read during bundle parity verification (`2 MiB`).
pub const MAX_INFO_PLIST_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum external `clash-verge.yaml` size (`2 MiB`, matching `guard.py::LISTENER_LIMIT`).
pub const MAX_EXTERNAL_CONFIG_BYTES: usize = 2 * 1024 * 1024;

/// Maximum `GET /configs` response body size (`64 KiB`, matching `setup_checks.py`).
const MAX_CONFIGS_RESPONSE_BYTES: usize = 65_536;

/// Maximum `GET /proxies` response body size (`1 MiB`, matching `guard.py`).
const MAX_PROXIES_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum `claude-code-guixu.json` receipt size (`4 KiB`, matching `claude_binding.py`).
const MAX_BINDING_RECEIPT_BYTES: u64 = 4096;

/// Darwin `renamex_np` atomic exchange flag (`RENAME_SWAP == 2`).
const RENAME_SWAP_FLAG: libc::c_uint = 2;

const EXTENSIONS_TIMEOUT_NS: MonotonicNs = 3 * NS_PER_SEC;
const SANTACTL_TIMEOUT_NS: MonotonicNs = 8 * NS_PER_SEC;
const PLUTIL_TIMEOUT_NS: MonotonicNs = 5 * NS_PER_SEC;
const SUBPROCESS_MAX_OUTPUT_BYTES: usize = 512 * 1024;

/// Allowed non-group proxy types in external Clash Verge route validation (`guard.py::validate_entry`).
const ALLOWED_EXTERNAL_PROXY_TYPES: &[&str] = &[
    "vless",
    "vmess",
    "shadowsocks",
    "shadowsocksr",
    "trojan",
    "hysteria",
    "hysteria2",
    "tuic",
    "wireguard",
    "ssh",
    "socks5",
    "http",
];

/// Allowed group types in external Clash Verge route validation (`guard.py::validate_entry`).
const ALLOWED_EXTERNAL_GROUP_TYPES: &[&str] = &[
    "selector",
    "fallback",
    "urltest",
    "loadbalance",
];

/// Reserved/unsafe proxy targets rejected inside dedicated entry routes.
const FORBIDDEN_ROUTE_TARGETS: &[&str] = &[
    "DIRECT",
    "GLOBAL",
    "PASS",
    "COMPATIBLE",
    "REJECT",
    "REJECT-DROP",
];

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

/// Structured error returned by setup diagnostics, plist parsing, and binding checks.
#[derive(Debug)]
pub enum SetupError {
    InvalidPlist(String),
    InvalidBundle(String),
    SantaToolUntrusted(String),
    ProxyRouteInvalid(String),
    BindingReceipt(String),
    BindingChanged(String),
    SubprocessTimeout(&'static str),
    Io {
        context: &'static str,
        source: io::Error,
    },
}

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPlist(msg) => write!(f, "invalid Info.plist: {msg}"),
            Self::InvalidBundle(msg) => write!(f, "bundle component check failed: {msg}"),
            Self::SantaToolUntrusted(msg) => write!(f, "Santa CLI validation failed: {msg}"),
            Self::ProxyRouteInvalid(msg) => write!(f, "proxy route validation failed: {msg}"),
            Self::BindingReceipt(msg) => write!(f, "Claude Code binding receipt error: {msg}"),
            Self::BindingChanged(msg) => write!(f, "Claude Code binding changed: {msg}"),
            Self::SubprocessTimeout(tool) => write!(f, "subprocess timed out: {tool}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for SetupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// RAII Owned File Descriptor & Safe Subprocess Helpers
// ---------------------------------------------------------------------------

struct OwnedFd(RawFd);

impl OwnedFd {
    fn raw(&self) -> RawFd {
        self.0
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an exclusively owned open POSIX file descriptor.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

fn read_bounded(mut reader: impl Read, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let rem = max_bytes.saturating_sub(out.len());
        if rem > 0 {
            out.extend_from_slice(&buf[..n.min(rem)]);
        }
    }
    Ok(out)
}

struct CmdResult {
    success: bool,
    stdout: Vec<u8>,
}

/// Run a read-only macOS tool with a clean environment and `CLOCK_MONOTONIC` timeout.
fn run_readonly_cmd(
    program: &Path,
    label: &'static str,
    args: &[&OsStr],
    env_path: &str,
    timeout_ns: MonotonicNs,
) -> Result<CmdResult, SetupError> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", env_path)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| SetupError::Io {
            context: label,
            source,
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_h = thread::spawn(move || {
        stdout_pipe
            .map(|r| read_bounded(r, SUBPROCESS_MAX_OUTPUT_BYTES).unwrap_or_default())
            .unwrap_or_default()
    });
    let stderr_h = thread::spawn(move || {
        stderr_pipe
            .map(|r| read_bounded(r, 64 * 1024).unwrap_or_default())
            .unwrap_or_default()
    });

    let deadline = monotonic_now_ns().saturating_add(timeout_ns);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if monotonic_now_ns() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_h.join();
                    let _ = stderr_h.join();
                    return Err(SetupError::SubprocessTimeout(label));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(source) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_h.join();
                let _ = stderr_h.join();
                return Err(SetupError::Io {
                    context: label,
                    source,
                });
            }
        }
    };

    let stdout = stdout_h.join().unwrap_or_default();
    let _ = stderr_h.join();
    Ok(CmdResult {
        success: status.success(),
        stdout,
    })
}

fn path_is_executable(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated string.
    unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
}

fn is_regular_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

fn random_hex_12() -> Result<String, SetupError> {
    let mut bytes = [0u8; 12];
    let mut f = File::open("/dev/urandom").map_err(|source| SetupError::Io {
        context: "open /dev/urandom",
        source,
    })?;
    f.read_exact(&mut bytes).map_err(|source| SetupError::Io {
        context: "read /dev/urandom",
        source,
    })?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(24);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 1. SetupReport JSON Contract (Matches Swift `SetupReport` + `builtinConfigured`)
// ---------------------------------------------------------------------------

/// JSON payload returned by [`inspect_setup`], matching Swift `SetupReport`
/// (`Sources/Setup.swift`) plus 0.7.0 `builtinConfigured`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupReport {
    pub proxy: String,
    pub managed: bool,
    pub cli: String,
    pub santa: String,
    pub enrolled: bool,
    pub desktop_managed: bool,
    pub checks: bool,
    pub builtin_configured: bool,
}

/// Live helper-reported proxy readiness in Built-in Managed Mihomo mode
/// (since `/private/var/run/clash-monitor-<uid>/work/core.sock` is `0700 nobody:nobody`
/// and intentionally unreadable by the unprivileged gateway).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedProxyLiveStatus {
    pub controller_ok: bool,
    pub route_ok: bool,
}

/// Explicit, side-effect-controlled inputs to [`inspect_setup`].
#[derive(Debug, Clone)]
pub struct SetupContext {
    pub home: PathBuf,
    pub support: PathBuf,
    pub app_contents: PathBuf,
    pub uid: u32,
    /// When `true`, creates a missing user-owned `~/.local/bin/claude-guard`
    /// symlink (never replaces existing commands or traverses symlinks/group-writable dirs).
    pub configure_shortcut: bool,
    /// Optional override for `/private/var` (used in tests to avoid touching `/private/var`).
    pub santa_var_root: PathBuf,
    /// Optional override for `/Applications/Santa.app/Contents/MacOS/santactl`.
    pub santa_ctl_path: PathBuf,
    /// Optional pre-computed Santa state override (useful in unit tests).
    pub santa_override: Option<SantaState>,
    /// Optional override for Clash Verge Unix controller socket path.
    pub external_controller_socket: Option<PathBuf>,
    /// Optional override for Clash Verge `clash-verge.yaml` path.
    pub external_config_path: Option<PathBuf>,
    /// Loopback port expected in External mode (default `7893`).
    pub external_port: u16,
    /// Loopback port expected in Managed mode (default `17893`).
    pub managed_port: u16,
    /// Live built-in Mihomo status reported by `cm-helper` heartbeat (if active).
    pub managed_live_status: Option<ManagedProxyLiveStatus>,
}

impl SetupContext {
    /// Construct a production context from the current user environment and
    /// `Clash Monitor.app/Contents` path.
    pub fn from_env(app_contents: impl Into<PathBuf>, configure_shortcut: bool) -> Result<Self, SetupError> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| SetupError::Io {
                context: "HOME environment variable missing",
                source: io::Error::new(io::ErrorKind::NotFound, "HOME not set"),
            })?;
        let support = home.join("Library/Application Support/ClashForClaude");
        let uid = unsafe { libc::getuid() };
        Ok(Self {
            home,
            support,
            app_contents: app_contents.into(),
            uid,
            configure_shortcut,
            santa_var_root: PathBuf::from(SANTA_VAR_ROOT),
            santa_ctl_path: PathBuf::from(SANTA_CTL_PATH),
            santa_override: None,
            external_controller_socket: None,
            external_config_path: None,
            external_port: EXTERNAL_UPSTREAM_PORT,
            managed_port: MANAGED_UPSTREAM_PORT,
            managed_live_status: None,
        })
    }

    /// Return `app_contents/Resources`.
    pub fn resources_dir(&self) -> PathBuf {
        self.app_contents.join("Resources")
    }
}

// ---------------------------------------------------------------------------
// 2. Symlink-Safe `claude-guard` Shortcut Check / Create (`O_NOFOLLOW | O_DIRECTORY`)
// ---------------------------------------------------------------------------

/// Status of the user-owned `~/.local/bin/claude-guard` CLI shortcut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortcutStatus {
    Ok,
    Missing,
    Location,
    Invalid,
    Conflict,
}

impl ShortcutStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Missing => "missing",
            Self::Location => "location",
            Self::Invalid => "invalid",
            Self::Conflict => "conflict",
        }
    }
}

fn open_dir_nofollow(parent_fd: Option<RawFd>, name: &CStr) -> Result<OwnedFd, i32> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `name` is a valid NUL-terminated C string; `parent_fd` (when Some)
    // is a valid open directory file descriptor.
    let fd = unsafe {
        match parent_fd {
            Some(pfd) => libc::openat(pfd, name.as_ptr(), flags),
            None => libc::open(name.as_ptr(), flags),
        }
    };
    if fd < 0 {
        Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
    } else {
        Ok(OwnedFd(fd))
    }
}

/// Symlink-safe check (and optional creation) of `~/.local/bin/claude-guard`.
///
/// Exact Rust port of `Sources/setup_checks.py::shortcut`:
/// - Requires standard installation location (`~/Applications/Clash Monitor.app/Contents/Resources`)
/// - Verifies `Claude Code.command` is a canonical, non-symlink, regular executable file
/// - Opens `home`, `.local`, and `bin` strictly via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`
/// - Rejects any directory not owned by `getuid()` or writable by group/other (`st_mode & 0o022 != 0`)
/// - Never replaces an existing regular file, directory, or foreign symlink
pub fn check_or_create_shortcut(home: &Path, resources: &Path, create: bool) -> ShortcutStatus {
    let expected_resources = home.join("Applications/Clash Monitor.app/Contents/Resources");
    if resources != expected_resources {
        return ShortcutStatus::Location;
    }

    let command = resources.join("Claude Code.command");
    let command_meta = match fs::symlink_metadata(&command) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return ShortcutStatus::Invalid,
        Err(_) => return ShortcutStatus::Conflict,
    };
    if !command_meta.file_type().is_file() || !path_is_executable(&command) {
        return ShortcutStatus::Invalid;
    }
    // Verify no symlink redirection anywhere inside the install path under `home`.
    let Ok(canon_home) = fs::canonicalize(home) else {
        return ShortcutStatus::Conflict;
    };
    let Ok(canon_command) = fs::canonicalize(&command) else {
        return ShortcutStatus::Invalid;
    };
    let expected_canon_command =
        canon_home.join("Applications/Clash Monitor.app/Contents/Resources/Claude Code.command");
    if canon_command != expected_canon_command {
        return ShortcutStatus::Invalid;
    }

    let Ok(c_home) = CString::new(home.as_os_str().as_bytes()) else {
        return ShortcutStatus::Conflict;
    };
    let mut parent = match open_dir_nofollow(None, &c_home) {
        Ok(fd) => fd,
        Err(libc::ENOENT) => return ShortcutStatus::Missing,
        Err(_) => return ShortcutStatus::Conflict,
    };

    let my_uid = unsafe { libc::getuid() };
    for seg in [".local", "bin"] {
        let c_seg = CString::new(seg).expect("static ASCII segment");
        if create {
            // SAFETY: `parent.raw()` is a live open directory FD and `c_seg` is NUL-terminated.
            let rc = unsafe { libc::mkdirat(parent.raw(), c_seg.as_ptr(), 0o755) };
            if rc != 0 {
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno != libc::EEXIST {
                    return ShortcutStatus::Conflict;
                }
            }
        }
        let next = match open_dir_nofollow(Some(parent.raw()), &c_seg) {
            Ok(fd) => fd,
            Err(libc::ENOENT) => return ShortcutStatus::Missing,
            Err(_) => return ShortcutStatus::Conflict,
        };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `next.raw()` is a valid open directory FD and `st` is writable.
        if unsafe { libc::fstat(next.raw(), &mut st) } != 0 {
            return ShortcutStatus::Conflict;
        }
        if st.st_uid != my_uid || (st.st_mode & 0o022) != 0 {
            return ShortcutStatus::Conflict;
        }
        parent = next;
    }

    let c_entry = CString::new("claude-guard").expect("static ASCII name");
    if create {
        let Ok(c_target) = CString::new(command.as_os_str().as_bytes()) else {
            return ShortcutStatus::Conflict;
        };
        // SAFETY: `c_target` and `c_entry` are NUL-terminated; `parent.raw()` is open.
        let rc = unsafe { libc::symlinkat(c_target.as_ptr(), parent.raw(), c_entry.as_ptr()) };
        if rc != 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno != libc::EEXIST {
                return ShortcutStatus::Conflict;
            }
        }
    }

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fstatat` with `AT_SYMLINK_NOFOLLOW` never follows the target symlink.
    if unsafe {
        libc::fstatat(
            parent.raw(),
            c_entry.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return if errno == libc::ENOENT {
            ShortcutStatus::Missing
        } else {
            ShortcutStatus::Conflict
        };
    }

    if (st.st_mode & libc::S_IFMT) != libc::S_IFLNK {
        return ShortcutStatus::Conflict;
    }

    let mut link_buf = vec![0u8; 4096];
    // SAFETY: `link_buf` has capacity 4096 writable bytes; `parent.raw()` is valid.
    let n = unsafe {
        libc::readlinkat(
            parent.raw(),
            c_entry.as_ptr(),
            link_buf.as_mut_ptr() as *mut libc::c_char,
            link_buf.len(),
        )
    };
    if n < 0 || (n as usize) >= link_buf.len() {
        return ShortcutStatus::Conflict;
    }
    let observed = &link_buf[..n as usize];
    if observed == command.as_os_str().as_bytes() {
        ShortcutStatus::Ok
    } else {
        ShortcutStatus::Conflict
    }
}

// ---------------------------------------------------------------------------
// 3. `claude_binding` Safe Symlink Verification & Atomic Binding
// ---------------------------------------------------------------------------

/// Persisted receipt format (`claude-code-guixu.json`) matching `Sources/claude_binding.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingReceipt {
    pub version: u32,
    pub original: BTreeMap<String, String>,
}

/// High-level read-only verification status of a [`ClaudeBinding`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingStatus {
    /// User has not opted in (`claude-code-guixu.json` absent).
    Unrequested,
    /// Opted in and all expected symlinks currently point to `Claude Code.command`.
    Connected,
    /// Opted in, receipt is valid, and symlinks point to their original expected
    /// targets (eligible for safe activation/repair).
    PendingOrReverted,
    /// One or more symlinks were replaced by an unknown command or non-symlink.
    Changed(String),
    /// Receipt file is malformed, symlinked, or does not match this host.
    InvalidReceipt(String),
}

/// Native Rust port of `Sources/claude_binding.py::Binding`.
///
/// Never edits signed binary contents and never trusts destination paths from
/// the receipt file: only fixed host-derived original symlinks and the installed
/// `Claude Code.command` are permitted targets.
#[derive(Debug, Clone)]
pub struct ClaudeBinding {
    pub support: PathBuf,
    pub record: PathBuf,
    pub command: PathBuf,
    pub native: PathBuf,
    pub package: PathBuf,
    pub npm_target: PathBuf,
    pub managed_link: PathBuf,
    pub local_link: PathBuf,
}

impl ClaudeBinding {
    pub fn new(home: &Path, support: &Path) -> Self {
        let command = home.join("Applications/Clash Monitor.app/Contents/Resources/Claude Code.command");
        let native = home.join(".quixu/cli-packages/claude/node_modules/.bin/claude");
        let package = home.join(
            ".quixu/cli-packages/claude/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
        );
        let npm_target = PathBuf::from("../@anthropic-ai/claude-code/bin/claude.exe");
        let managed_link = home.join(".quixu/bin/claude");
        let local_link = home.join(".local/bin/claude");
        Self {
            support: support.to_path_buf(),
            record: support.join("claude-code-guixu.json"),
            command,
            native,
            package,
            npm_target,
            managed_link,
            local_link,
        }
    }

    /// Primary link pairs `(link_path, original_target)`.
    pub fn primary_links(&self) -> [(PathBuf, PathBuf); 2] {
        [
            (self.managed_link.clone(), self.native.clone()),
            (self.local_link.clone(), self.managed_link.clone()),
        ]
    }

    /// All link pairs to manage, including the npm `.bin/claude` shim when it is
    /// already a recognized symlink.
    pub fn targets(&self) -> Vec<(PathBuf, PathBuf)> {
        let mut out: Vec<(PathBuf, PathBuf)> = self.primary_links().into_iter().collect();
        if let Ok(meta) = fs::symlink_metadata(&self.native) {
            if meta.file_type().is_symlink() {
                if let Ok(dest) = fs::read_link(&self.native) {
                    if dest == self.npm_target || dest == self.command {
                        out.push((self.native.clone(), self.npm_target.clone()));
                    }
                }
            }
        }
        out
    }

    /// Resolve the underlying Claude CLI binary without recursing through `Claude Code.command`.
    pub fn binary(&self) -> PathBuf {
        if let Ok(meta) = fs::symlink_metadata(&self.native) {
            if meta.file_type().is_symlink() {
                if let Ok(dest) = fs::read_link(&self.native) {
                    if dest == self.command {
                        return self.package.clone();
                    }
                }
            }
        }
        self.native.clone()
    }

    /// Whether the opt-in binding receipt exists (`lexists`).
    pub fn requested(&self) -> bool {
        fs::symlink_metadata(&self.record).is_ok()
    }

    /// Expected deterministic receipt derived exclusively from host paths.
    pub fn expected_receipt(&self) -> BindingReceipt {
        let mut original = BTreeMap::new();
        for (k, v) in self.primary_links() {
            original.insert(
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            );
        }
        BindingReceipt {
            version: 1,
            original,
        }
    }

    /// Strictly validate `claude-code-guixu.json` (`O_NOFOLLOW`, regular file,
    /// `<= 4 KiB`, exact schema & host-path equality).
    pub fn check_receipt(&self) -> Result<(), SetupError> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.record)
            .map_err(|e| SetupError::BindingReceipt(format!("cannot open receipt safely: {e}")))?;
        let meta = file
            .metadata()
            .map_err(|e| SetupError::BindingReceipt(format!("fstat receipt failed: {e}")))?;
        if !meta.file_type().is_file() || meta.len() > MAX_BINDING_RECEIPT_BYTES {
            return Err(SetupError::BindingReceipt(
                "Claude Code 接入记录异常".to_string(),
            ));
        }
        let mut raw = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut raw)
            .map_err(|e| SetupError::BindingReceipt(format!("read receipt failed: {e}")))?;
        let parsed: BindingReceipt = serde_json::from_slice(&raw)
            .map_err(|_| SetupError::BindingReceipt("Claude Code 接入记录异常".to_string()))?;
        if parsed != self.expected_receipt() {
            return Err(SetupError::BindingReceipt(
                "Claude Code 接入记录与本机不匹配".to_string(),
            ));
        }
        Ok(())
    }

    /// Check whether all target symlinks are currently bound to `Claude Code.command`.
    pub fn connected(&self) -> bool {
        let targets = self.targets();
        let native_included = targets.iter().any(|(k, _)| k == &self.native);
        if !native_included && is_regular_non_symlink_file(&self.package) {
            return false;
        }
        targets.iter().all(|(link, _)| {
            fs::symlink_metadata(link)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
                && fs::read_link(link).map(|t| t == self.command).unwrap_or(false)
        })
    }

    /// Verify every primary link is still a symlink pointing ONLY to its expected
    /// original target or to `Claude Code.command` (never an unknown binary/symlink).
    pub fn validate(&self, restoring: bool) -> Result<(), SetupError> {
        for (link, original) in self.primary_links() {
            let meta = fs::symlink_metadata(&link).map_err(|_| {
                SetupError::BindingChanged("Claude Code 入口已变更，保留现有文件".to_string())
            })?;
            if !meta.file_type().is_symlink() {
                return Err(SetupError::BindingChanged(
                    "Claude Code 入口已变更，保留现有文件".to_string(),
                ));
            }
            let target = fs::read_link(&link).map_err(|_| {
                SetupError::BindingChanged("Claude Code 入口已变更，保留现有文件".to_string())
            })?;
            if target != original && target != self.command {
                return Err(SetupError::BindingChanged(
                    "Claude Code 入口已变更，保留现有文件".to_string(),
                ));
            }
        }
        if !restoring
            && (!is_regular_non_symlink_file(&self.command) || !path_is_executable(&self.command))
        {
            return Err(SetupError::BindingChanged(
                "找不到已安装的 Claude Code 保护入口".to_string(),
            ));
        }
        Ok(())
    }

    /// Pure read-only verification helper reporting the exact binding state.
    pub fn verify_status(&self) -> BindingStatus {
        if !self.requested() {
            return BindingStatus::Unrequested;
        }
        if let Err(err) = self.check_receipt() {
            return BindingStatus::InvalidReceipt(err.to_string());
        }
        if let Err(err) = self.validate(false) {
            return BindingStatus::Changed(err.to_string());
        }
        if self.connected() {
            BindingStatus::Connected
        } else {
            BindingStatus::PendingOrReverted
        }
    }

    /// Opt-in schedule: verify original links and write `0o600` receipt atomically.
    pub fn schedule(&self) -> Result<(), SetupError> {
        self.validate(false)?;
        if self.requested() {
            self.check_receipt()?;
            return Ok(());
        }
        for (link, original) in self.primary_links() {
            let target = fs::read_link(&link).map_err(|_| {
                SetupError::BindingChanged("Claude Code 原始链接与预期不符".to_string())
            })?;
            if target != original {
                return Err(SetupError::BindingChanged(
                    "Claude Code 原始链接与预期不符".to_string(),
                ));
            }
        }
        fs::create_dir_all(&self.support).map_err(|source| SetupError::Io {
            context: "create support dir",
            source,
        })?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.record)
            .map_err(|source| SetupError::Io {
                context: "create binding receipt",
                source,
            })?;
        let payload = serde_json::to_vec(&self.expected_receipt())
            .map_err(|e| SetupError::BindingReceipt(e.to_string()))?;
        f.write_all(&payload).map_err(|source| SetupError::Io {
            context: "write binding receipt",
            source,
        })?;
        Ok(())
    }

    /// Atomically replace a single symlink via `renamex_np(RENAME_SWAP)` and verify
    /// the displaced symlink matched `expected_old` (undoing immediately on race).
    pub fn replace_link(
        link: &Path,
        expected_old: &Path,
        new_target: &Path,
    ) -> Result<(), SetupError> {
        let parent = link.parent().ok_or_else(|| {
            SetupError::BindingChanged("symlink path has no parent directory".to_string())
        })?;
        let temp = parent.join(format!(".clash-claude-{}", random_hex_12()?));
        std::os::unix::fs::symlink(new_target, &temp).map_err(|source| SetupError::Io {
            context: "create staging symlink",
            source,
        })?;

        let exchange = |a: &Path, b: &Path| -> Result<(), SetupError> {
            let ca = CString::new(a.as_os_str().as_bytes())
                .map_err(|_| SetupError::BindingChanged("invalid path NUL".to_string()))?;
            let cb = CString::new(b.as_os_str().as_bytes())
                .map_err(|_| SetupError::BindingChanged("invalid path NUL".to_string()))?;
            // SAFETY: Both paths are valid NUL-terminated C strings; RENAME_SWAP == 2.
            let rc = unsafe { libc::renamex_np(ca.as_ptr(), cb.as_ptr(), RENAME_SWAP_FLAG) };
            if rc != 0 {
                return Err(SetupError::Io {
                    context: "renamex_np(RENAME_SWAP) symlink",
                    source: io::Error::last_os_error(),
                });
            }
            Ok(())
        };

        if let Err(err) = exchange(&temp, link) {
            let _ = fs::remove_file(&temp);
            return Err(err);
        }

        let displaced_ok = fs::symlink_metadata(&temp)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
            && fs::read_link(&temp)
                .map(|t| t == expected_old)
                .unwrap_or(false);

        if !displaced_ok {
            let _ = exchange(&temp, link);
            let _ = fs::remove_file(&temp);
            return Err(SetupError::BindingChanged(
                "Claude Code 链接在接入期间发生变化".to_string(),
            ));
        }

        let _ = fs::remove_file(&temp);
        Ok(())
    }

    /// Apply (or restore) all binding symlinks with reverse rollback on error.
    pub fn apply(&self, restoring: bool) -> Result<(), SetupError> {
        self.check_receipt()?;
        self.validate(restoring)?;
        let mut changed: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::new();

        let res = (|| -> Result<(), SetupError> {
            for (link, original) in self.targets() {
                let (old, new) = if restoring {
                    (self.command.clone(), original)
                } else {
                    (original, self.command.clone())
                };
                let current = fs::read_link(&link).map_err(|source| SetupError::Io {
                    context: "readlink during apply",
                    source,
                })?;
                if current != new {
                    Self::replace_link(&link, &old, &new)?;
                    changed.push((link, old, new));
                }
            }
            if restoring {
                fs::remove_file(&self.record).map_err(|source| SetupError::Io {
                    context: "remove binding receipt",
                    source,
                })?;
            }
            Ok(())
        })();

        if res.is_err() {
            for (link, old, new) in changed.into_iter().rev() {
                let _ = Self::replace_link(&link, &new, &old);
            }
        }
        res
    }
}

// ---------------------------------------------------------------------------
// 4. Native Bundle Component & Info.plist Parity Verification (Zero Python)
// ---------------------------------------------------------------------------

fn decode_xml_entities(input: &str) -> Result<String, SetupError> {
    if !input.contains('&') {
        return Ok(input.to_string());
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        let Some(semi) = after_amp.find(';') else {
            return Err(SetupError::InvalidPlist("unterminated XML entity".to_string()));
        };
        let entity = &after_amp[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            s if s.starts_with("#x") || s.starts_with("#X") => {
                let cp = u32::from_str_radix(&s[2..], 16)
                    .map_err(|_| SetupError::InvalidPlist("invalid hex char ref".to_string()))?;
                let ch = char::from_u32(cp)
                    .ok_or_else(|| SetupError::InvalidPlist("invalid unicode scalar".to_string()))?;
                out.push(ch);
            }
            s if s.starts_with('#') => {
                let cp = s[1..]
                    .parse::<u32>()
                    .map_err(|_| SetupError::InvalidPlist("invalid decimal char ref".to_string()))?;
                let ch = char::from_u32(cp)
                    .ok_or_else(|| SetupError::InvalidPlist("invalid unicode scalar".to_string()))?;
                out.push(ch);
            }
            _ => {
                return Err(SetupError::InvalidPlist(format!(
                    "unsupported XML entity: &{entity};"
                )))
            }
        }
        rest = &after_amp[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Pure-Rust XML plist parser extracting top-level `<dict>` string entries.
///
/// Tracks `<dict>` / `<array>` nesting depth so nested structures (such as
/// `CFBundleURLTypes`) are skipped cleanly without shadowing top-level keys.
pub fn parse_xml_plist_top_level_strings(xml: &str) -> Result<BTreeMap<String, String>, SetupError> {
    let mut map = BTreeMap::new();
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut dict_depth: usize = 0;
    let mut array_depth: usize = 0;
    let mut saw_root_dict = false;
    let mut pending_key: Option<String> = None;

    while pos < len {
        let Some(lt_rel) = xml[pos..].find('<') else {
            break;
        };
        pos += lt_rel;

        // XML comment `<!-- ... -->`
        if xml[pos..].starts_with("<!--") {
            let Some(end) = xml[pos + 4..].find("-->") else {
                return Err(SetupError::InvalidPlist("unterminated XML comment".to_string()));
            };
            pos = pos + 4 + end + 3;
            continue;
        }
        // Processing instruction `<?...?>` or DOCTYPE `<!...>`
        if xml[pos..].starts_with("<?") {
            let Some(end) = xml[pos + 2..].find("?>") else {
                return Err(SetupError::InvalidPlist("unterminated XML PI".to_string()));
            };
            pos = pos + 2 + end + 2;
            continue;
        }
        if xml[pos..].starts_with("<!") {
            let Some(end) = xml[pos + 2..].find('>') else {
                return Err(SetupError::InvalidPlist("unterminated XML decl".to_string()));
            };
            pos = pos + 2 + end + 1;
            continue;
        }

        let Some(gt_rel) = xml[pos..].find('>') else {
            return Err(SetupError::InvalidPlist("unterminated XML tag".to_string()));
        };
        let raw_tag = xml[pos + 1..pos + gt_rel].trim();
        let tag_end = pos + gt_rel + 1;
        let self_closing = raw_tag.ends_with('/');
        let closing = raw_tag.starts_with('/');
        let tag_name = raw_tag
            .trim_start_matches('/')
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");

        pos = tag_end;

        match (closing, self_closing, tag_name) {
            (false, false, "dict") => {
                if dict_depth == 1 && array_depth == 0 {
                    // Nested dict value for a top-level key; clear pending key.
                    pending_key = None;
                }
                if !saw_root_dict && dict_depth == 0 && array_depth == 0 {
                    saw_root_dict = true;
                }
                dict_depth += 1;
            }
            (true, false, "dict") => {
                if dict_depth == 0 {
                    return Err(SetupError::InvalidPlist("unbalanced </dict>".to_string()));
                }
                dict_depth -= 1;
                if dict_depth == 0 {
                    break;
                }
            }
            (false, true, "dict") => {
                if dict_depth == 1 && array_depth == 0 {
                    pending_key = None;
                }
            }
            (false, false, "array") => {
                if dict_depth == 1 && array_depth == 0 {
                    pending_key = None;
                }
                array_depth += 1;
            }
            (true, false, "array") => {
                if array_depth == 0 {
                    return Err(SetupError::InvalidPlist("unbalanced </array>".to_string()));
                }
                array_depth -= 1;
            }
            (false, true, "array") => {
                if dict_depth == 1 && array_depth == 0 {
                    pending_key = None;
                }
            }
            (false, false, "key") if dict_depth == 1 && array_depth == 0 => {
                let Some(close_rel) = xml[pos..].find("</key>") else {
                    return Err(SetupError::InvalidPlist("unterminated <key>".to_string()));
                };
                let key_text = decode_xml_entities(&xml[pos..pos + close_rel])?;
                pending_key = Some(key_text);
                pos += close_rel + "</key>".len();
            }
            (false, false, "string") if dict_depth == 1 && array_depth == 0 => {
                let Some(close_rel) = xml[pos..].find("</string>") else {
                    return Err(SetupError::InvalidPlist("unterminated <string>".to_string()));
                };
                let val_text = decode_xml_entities(&xml[pos..pos + close_rel])?;
                if let Some(k) = pending_key.take() {
                    map.insert(k, val_text);
                }
                pos += close_rel + "</string>".len();
            }
            (false, true, "string") if dict_depth == 1 && array_depth == 0 => {
                if let Some(k) = pending_key.take() {
                    map.insert(k, String::new());
                }
            }
            (false, _, "true" | "false" | "integer" | "real" | "date" | "data")
                if dict_depth == 1 && array_depth == 0 =>
            {
                // Non-string value consumes any pending key so the next value cannot bind to it.
                pending_key = None;
                if !self_closing {
                    let close_tag = format!("</{tag_name}>");
                    let Some(close_rel) = xml[pos..].find(&close_tag) else {
                        return Err(SetupError::InvalidPlist(format!(
                            "unterminated <{tag_name}>"
                        )));
                    };
                    pos += close_rel + close_tag.len();
                }
            }
            _ => {}
        }
    }

    if !saw_root_dict || dict_depth != 0 || array_depth != 0 {
        return Err(SetupError::InvalidPlist(
            "missing or unbalanced root <dict> in XML plist".to_string(),
        ));
    }

    Ok(map)
}

/// Read top-level string keys from an XML or binary (`bplist00`) `Info.plist`.
///
/// XML plists are parsed in-process with zero subprocesses; binary plists fall
/// back to native macOS `/usr/bin/plutil -convert json -o -` (zero Python/Ruby).
pub fn read_info_plist_strings(path: &Path) -> Result<BTreeMap<String, String>, SetupError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|source| SetupError::Io {
            context: "open Info.plist with O_NOFOLLOW",
            source,
        })?;
    let meta = file.metadata().map_err(|source| SetupError::Io {
        context: "fstat Info.plist",
        source,
    })?;
    if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > MAX_INFO_PLIST_BYTES {
        return Err(SetupError::InvalidPlist(
            "Info.plist is missing, empty, or exceeds 2 MiB".to_string(),
        ));
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut raw).map_err(|source| SetupError::Io {
        context: "read Info.plist",
        source,
    })?;

    if raw.starts_with(b"bplist00") {
        let out = run_readonly_cmd(
            Path::new("/usr/bin/plutil"),
            "/usr/bin/plutil",
            &[
                "-convert".as_ref(),
                "json".as_ref(),
                "-o".as_ref(),
                "-".as_ref(),
                "--".as_ref(),
                path.as_os_str(),
            ],
            "/usr/bin:/bin",
            PLUTIL_TIMEOUT_NS,
        )?;
        if !out.success {
            return Err(SetupError::InvalidPlist(
                "plutil failed converting binary Info.plist".to_string(),
            ));
        }
        let val: Value = serde_json::from_slice(&out.stdout)
            .map_err(|e| SetupError::InvalidPlist(format!("invalid plutil JSON: {e}")))?;
        let obj = val
            .as_object()
            .ok_or_else(|| SetupError::InvalidPlist("plist root is not a dict".to_string()))?;
        let mut map = BTreeMap::new();
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_string());
            }
        }
        return Ok(map);
    }

    let xml = std::str::from_utf8(&raw)
        .map_err(|_| SetupError::InvalidPlist("XML plist is not valid UTF-8".to_string()))?;
    parse_xml_plist_top_level_strings(xml)
}

/// Verified metadata extracted from a healthy 0.7.0 bundle suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleParityInfo {
    pub short_version: String,
    pub bundle_version: String,
}

/// Verify all 0.7.0 native bundle components without launching them:
/// - `MacOS/{cfc-gateway, cfc-checks, cm-helper, cfc-cli}` executable non-symlink files
/// - `Frameworks/CMStatus.dylib` non-empty non-symlink regular file
/// - `Resources/ChecksWeb/{index.html, checks.css, checks.js, targets.json}` non-symlink regular files
/// - Main `Contents/Info.plist` (`local.clashforclaude.app`)
/// - Sibling `Clash Monitor Checks.app` (`local.clashforclaude.checks`, `ClashForClaudeChecks`)
///   and `Claude Gateway.app` (`local.clashforclaude.claude-entry`, `ClaudeGateway`)
///   with exact `CFBundleShortVersionString` and `CFBundleVersion` parity!
pub fn inspect_bundle_components(app_contents: &Path) -> Result<BundleParityInfo, SetupError> {
    let dir_meta = fs::symlink_metadata(app_contents).map_err(|source| SetupError::Io {
        context: "lstat app Contents",
        source,
    })?;
    if !dir_meta.file_type().is_dir() {
        return Err(SetupError::InvalidBundle(
            "app Contents is not a real directory".to_string(),
        ));
    }
    for subdir in ["MacOS", "Frameworks", "Resources", "Resources/ChecksWeb"] {
        let m = fs::symlink_metadata(app_contents.join(subdir)).map_err(|_| {
            SetupError::InvalidBundle(format!("missing bundle directory: {subdir}"))
        })?;
        if !m.file_type().is_dir() {
            return Err(SetupError::InvalidBundle(format!(
                "bundle path is not a real non-symlink directory: {subdir}"
            )));
        }
    }

    for exe in REQUIRED_MACOS_EXECUTABLES {
        let p = app_contents.join("MacOS").join(exe);
        if !is_regular_non_symlink_file(&p) || !path_is_executable(&p) {
            return Err(SetupError::InvalidBundle(format!(
                "missing or non-executable native binary: MacOS/{exe}"
            )));
        }
    }

    let dylib = app_contents.join("Frameworks/CMStatus.dylib");
    let dylib_meta = fs::symlink_metadata(&dylib).map_err(|_| {
        SetupError::InvalidBundle("missing Frameworks/CMStatus.dylib".to_string())
    })?;
    if !dylib_meta.file_type().is_file() || dylib_meta.len() == 0 {
        return Err(SetupError::InvalidBundle(
            "invalid Frameworks/CMStatus.dylib".to_string(),
        ));
    }

    let web_dir = app_contents.join("Resources/ChecksWeb");
    for name in REQUIRED_CHECKS_WEB_FILES {
        if !is_regular_non_symlink_file(&web_dir.join(name)) {
            return Err(SetupError::InvalidBundle(format!(
                "missing ChecksWeb resource: {name}"
            )));
        }
    }

    let main_info = read_info_plist_strings(&app_contents.join("Info.plist"))?;
    if main_info.get("CFBundleIdentifier").map(String::as_str) != Some(MAIN_BUNDLE_ID) {
        return Err(SetupError::InvalidBundle(
            "main Info.plist CFBundleIdentifier mismatch".to_string(),
        ));
    }
    let short_version = main_info
        .get("CFBundleShortVersionString")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SetupError::InvalidBundle("missing CFBundleShortVersionString".to_string())
        })?
        .clone();
    let bundle_version = main_info
        .get("CFBundleVersion")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SetupError::InvalidBundle("missing CFBundleVersion".to_string()))?
        .clone();

    let apps_dir = app_contents
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| {
            SetupError::InvalidBundle("cannot resolve parent Applications directory".to_string())
        })?;

    for (app_name, expected_id, expected_exe) in [
        (
            "Clash Monitor Checks.app",
            CHECKS_BUNDLE_ID,
            CHECKS_EXECUTABLE,
        ),
        ("Claude Gateway.app", GATEWAY_BUNDLE_ID, GATEWAY_EXECUTABLE),
    ] {
        let sibling_app = apps_dir.join(app_name);
        let app_meta = fs::symlink_metadata(&sibling_app).map_err(|_| {
            SetupError::InvalidBundle(format!("missing sibling bundle {app_name}"))
        })?;
        if !app_meta.file_type().is_dir() {
            return Err(SetupError::InvalidBundle(format!(
                "sibling bundle {app_name} is not a real directory"
            )));
        }
        let helper_contents = sibling_app.join("Contents");
        let h_meta = fs::symlink_metadata(&helper_contents).map_err(|_| {
            SetupError::InvalidBundle(format!("missing sibling bundle {app_name}/Contents"))
        })?;
        if !h_meta.file_type().is_dir() {
            return Err(SetupError::InvalidBundle(format!(
                "sibling bundle {app_name}/Contents is not a real directory"
            )));
        }
        let helper_macos = helper_contents.join("MacOS");
        let m_meta = fs::symlink_metadata(&helper_macos).map_err(|_| {
            SetupError::InvalidBundle(format!("missing sibling bundle {app_name}/Contents/MacOS"))
        })?;
        if !m_meta.file_type().is_dir() {
            return Err(SetupError::InvalidBundle(format!(
                "sibling bundle {app_name}/Contents/MacOS is not a real directory"
            )));
        }
        let info = read_info_plist_strings(&helper_contents.join("Info.plist"))?;
        if info.get("CFBundleIdentifier").map(String::as_str) != Some(expected_id)
            || info.get("CFBundleExecutable").map(String::as_str) != Some(expected_exe)
        {
            return Err(SetupError::InvalidBundle(format!(
                "{app_name} bundle identity mismatch"
            )));
        }
        if info.get("CFBundleShortVersionString") != Some(&short_version)
            || info.get("CFBundleVersion") != Some(&bundle_version)
        {
            return Err(SetupError::InvalidBundle(format!(
                "{app_name} Info.plist version mismatch with main bundle"
            )));
        }
        let exe_path = helper_contents.join("MacOS").join(expected_exe);
        if !is_regular_non_symlink_file(&exe_path) || !path_is_executable(&exe_path) {
            return Err(SetupError::InvalidBundle(format!(
                "{app_name} executable missing or not executable"
            )));
        }
    }

    Ok(BundleParityInfo {
        short_version,
        bundle_version,
    })
}

/// Convenience boolean check matching `SetupReport.checks`.
pub fn verify_bundle_components(app_contents: &Path) -> bool {
    inspect_bundle_components(app_contents).is_ok()
}

// ---------------------------------------------------------------------------
// 5. Santa Read-Only `systemextensionsctl` + `santactl` Status Parser
// ---------------------------------------------------------------------------

/// Parsed activation state of Santa's Endpoint Security system extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SantaExtensionState {
    Enabled,
    Pending,
    Unknown,
}

impl SantaExtensionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Pending => "pending",
            Self::Unknown => "unknown",
        }
    }
}

/// Overall read-only Santa setup state matching `SetupReport.santa` (`Sources/Setup.swift`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SantaState {
    Missing,
    Untrusted,
    Extension,
    Service,
    Unknown,
    Conflict,
    Ready,
}

impl SantaState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Untrusted => "untrusted",
            Self::Extension => "extension",
            Self::Service => "service",
            Self::Unknown => "unknown",
            Self::Conflict => "conflict",
            Self::Ready => "ready",
        }
    }
}

/// Parsed read-only `santactl status --json` summary for compatible Monitor-mode Santa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SantaStatusSummary {
    pub mode: String,
    pub binary_rules: u64,
    pub cdhash_rules: u64,
    pub signingid_rules: u64,
}

/// Error classifying why `santactl status --json` is not ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SantaStatusError {
    /// Daemon responded, but uses non-Monitor mode, external sync/static rules,
    /// or higher-priority binary/cdhash rules that Clash Monitor must not overwrite.
    Conflict,
    /// Daemon did not respond or returned unreadable/incomplete status JSON.
    Unavailable,
}

fn json_is_truthy(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                u != 0
            } else if let Some(i) = n.as_i64() {
                i != 0
            } else if let Some(f) = n.as_f64() {
                f != 0.0
            } else {
                true
            }
        }
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(m)) => !m.is_empty(),
    }
}

/// Parse `/usr/bin/systemextensionsctl list com.apple.system_extension.endpoint_security`
/// stdout with exact Team ID (`ZMCG7MLDV9`) and bundle ID (`com.northpolesec.santa.daemon`)
/// matching (`Sources/setup_checks.py::extension_state`).
///
/// Ignores the network extension (`santa.netd`), spoofed identifiers, and
/// non-matching Team IDs; prefers `[activated enabled]` when multiple versions appear.
pub fn parse_santa_extension_state(stdout: &str) -> SantaExtensionState {
    let mut matching_rows: Vec<&str> = Vec::new();
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let matches_daemon = tokens.windows(3).any(|w| {
            w[0] == SANTA_TEAM_ID && w[1] == SANTA_DAEMON_ID && w[2].starts_with('(')
        });
        if matches_daemon {
            matching_rows.push(line);
        }
    }

    for &row in &matching_rows {
        let mut toks = row.split_whitespace();
        let has_two_stars = toks.next() == Some("*") && toks.next() == Some("*");
        if has_two_stars && row.trim_end().ends_with("[activated enabled]") {
            return SantaExtensionState::Enabled;
        }
    }

    for &row in &matching_rows {
        if row.contains("waiting for user")
            || row.contains("waiting for the user")
            || row.contains("activated disabled")
        {
            return SantaExtensionState::Pending;
        }
    }

    SantaExtensionState::Unknown
}

/// Parse `santactl status --json` stdout matching `Sources/santa_policy.py::status`
/// and `Sources/setup_checks.py::santa`.
pub fn parse_santactl_status_json(stdout: &str) -> Result<SantaStatusSummary, SantaStatusError> {
    let data: Value =
        serde_json::from_str(stdout).map_err(|_| SantaStatusError::Unavailable)?;
    let obj = data.as_object().ok_or(SantaStatusError::Unavailable)?;
    let daemon = obj
        .get("daemon")
        .and_then(Value::as_object)
        .ok_or(SantaStatusError::Unavailable)?;

    let mode = daemon
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("");
    if mode != "Monitor" {
        return Err(SantaStatusError::Conflict);
    }

    if json_is_truthy(daemon.get("static_rules")) {
        return Err(SantaStatusError::Conflict);
    }

    if let Some(sync_val) = obj.get("sync") {
        if !sync_val.is_null() {
            let sync = sync_val.as_object().ok_or(SantaStatusError::Unavailable)?;
            if json_is_truthy(sync.get("server")) || json_is_truthy(sync.get("enabled")) {
                return Err(SantaStatusError::Conflict);
            }
        }
    }

    let rules = obj
        .get("rule_types")
        .and_then(Value::as_object)
        .ok_or(SantaStatusError::Unavailable)?;
    let binary_rules = rules
        .get("binary_rules")
        .and_then(Value::as_u64)
        .ok_or(SantaStatusError::Unavailable)?;
    let cdhash_rules = rules
        .get("cdhash_rules")
        .and_then(Value::as_u64)
        .ok_or(SantaStatusError::Unavailable)?;
    let signingid_rules = rules
        .get("signingid_rules")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    if binary_rules > 0 || cdhash_rules > 0 {
        return Err(SantaStatusError::Conflict);
    }

    Ok(SantaStatusSummary {
        mode: mode.to_string(),
        binary_rules,
        cdhash_rules,
        signingid_rules,
    })
}

/// Pure combiner for `systemextensionsctl` state and `santactl status --json` result
/// matching `Sources/setup_checks.py::santa`.
pub fn classify_santa_status(
    ext_state: SantaExtensionState,
    ctl_status: Result<SantaStatusSummary, SantaStatusError>,
) -> SantaState {
    if ext_state == SantaExtensionState::Pending {
        return SantaState::Extension;
    }
    match ctl_status {
        Ok(_) => SantaState::Ready,
        Err(SantaStatusError::Conflict) => SantaState::Conflict,
        Err(SantaStatusError::Unavailable) => {
            if ext_state == SantaExtensionState::Enabled {
                SantaState::Service
            } else {
                SantaState::Unknown
            }
        }
    }
}

/// Validate `santactl` path, root ownership, non-group/world-writable parents,
/// and official Apple/North Pole Security `codesign` designated requirement.
pub fn validate_santa_tool(ctl_path: &Path) -> Result<(), SetupError> {
    let meta = fs::symlink_metadata(ctl_path)
        .map_err(|_| SetupError::SantaToolUntrusted("未找到 Santa 官方组件".to_string()))?;
    if !meta.file_type().is_file() {
        return Err(SetupError::SantaToolUntrusted(
            "未找到 Santa 官方组件".to_string(),
        ));
    }
    let canon = fs::canonicalize(ctl_path)
        .map_err(|_| SetupError::SantaToolUntrusted("未找到 Santa 官方组件".to_string()))?;
    if canon != ctl_path {
        return Err(SetupError::SantaToolUntrusted(
            "Santa 组件路径存在符号链接重定向".to_string(),
        ));
    }

    // Check `santactl` and its 3 immediate parent directories (`MacOS`, `Contents`, `Santa.app`).
    let mut cur: Option<&Path> = Some(ctl_path);
    for _ in 0..4 {
        let p = cur.ok_or_else(|| {
            SetupError::SantaToolUntrusted("Santa 安装目录层级异常".to_string())
        })?;
        let st = fs::metadata(p).map_err(|_| {
            SetupError::SantaToolUntrusted("Santa 安装目录所有权异常".to_string())
        })?;
        if st.uid() != 0 || (st.mode() & 0o022) != 0 {
            return Err(SetupError::SantaToolUntrusted(
                "Santa 安装目录所有权异常".to_string(),
            ));
        }
        cur = p.parent();
    }

    let req_arg = format!("-R={SANTA_CTL_CODESIGN_REQ}");
    let out = run_readonly_cmd(
        Path::new("/usr/bin/codesign"),
        "/usr/bin/codesign",
        &[
            "--verify".as_ref(),
            "--strict".as_ref(),
            OsStr::new(&req_arg),
            ctl_path.as_os_str(),
        ],
        "/usr/bin:/bin:/usr/sbin:/sbin",
        SANTACTL_TIMEOUT_NS,
    )?;
    if !out.success {
        return Err(SetupError::SantaToolUntrusted(
            "Santa 控制工具签名无效".to_string(),
        ));
    }
    Ok(())
}

/// Read-only Santa setup status probe matching `Sources/setup_checks.py::santa`.
///
/// Never executes `santactl` when `ctl_path` is absent or fails [`validate_santa_tool`].
pub fn inspect_santa_at(ctl_path: &Path) -> SantaState {
    match fs::symlink_metadata(ctl_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return SantaState::Missing,
        Err(_) => return SantaState::Untrusted,
        Ok(meta) if meta.file_type().is_symlink() => return SantaState::Untrusted,
        Ok(meta) if !meta.file_type().is_file() => return SantaState::Missing,
        Ok(_) => {}
    }

    if validate_santa_tool(ctl_path).is_err() {
        return SantaState::Untrusted;
    }

    let ext_state = match run_readonly_cmd(
        Path::new("/usr/bin/systemextensionsctl"),
        "/usr/bin/systemextensionsctl",
        &[
            "list".as_ref(),
            OsStr::new(SANTA_ENDPOINT_SECURITY_CATEGORY),
        ],
        "/usr/bin:/bin",
        EXTENSIONS_TIMEOUT_NS,
    ) {
        Ok(res) if res.success => {
            parse_santa_extension_state(&String::from_utf8_lossy(&res.stdout))
        }
        _ => SantaExtensionState::Unknown,
    };

    if ext_state == SantaExtensionState::Pending {
        return SantaState::Extension;
    }

    let ctl_status = match run_readonly_cmd(
        ctl_path,
        SANTA_CTL_PATH,
        &["status".as_ref(), "--json".as_ref()],
        "/usr/bin:/bin:/usr/sbin:/sbin",
        SANTACTL_TIMEOUT_NS,
    ) {
        Ok(res) if res.success => {
            parse_santactl_status_json(&String::from_utf8_lossy(&res.stdout))
        }
        _ => Err(SantaStatusError::Unavailable),
    };

    classify_santa_status(ext_state, ctl_status)
}

/// Check whether Santa per-user root (`/private/var/ClashMonitor-<uid>`) exists (`lexists`).
pub fn santa_enrolled_at(var_root: &Path, uid: u32) -> bool {
    if !(500..2500).contains(&uid) {
        return false;
    }
    fs::symlink_metadata(var_root.join(format!("ClashMonitor-{uid}"))).is_ok()
}

// ---------------------------------------------------------------------------
// 6. Zero-Ruby Proxy Setup Diagnostics (`setup_checks.py::proxy`)
// ---------------------------------------------------------------------------

/// Proxy readiness classification matching Swift `SetupReport.proxy` (zero `"ruby"` branch!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxySetupStatus {
    Ok,
    Controller,
    Config,
    Route,
    Listener,
}

impl ProxySetupStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Controller => "controller",
            Self::Config => "config",
            Self::Route => "route",
            Self::Listener => "listener",
        }
    }
}

/// Pure-Rust extraction of top-level `listeners` from external `clash-verge.yaml`
/// (replaces `Sources/guard.py::listener_json`'s `/usr/bin/ruby` subprocess!).
pub fn extract_external_listeners_from_yaml(yaml_bytes: &[u8]) -> Result<Vec<Value>, SetupError> {
    if yaml_bytes.is_empty() || yaml_bytes.len() > MAX_EXTERNAL_CONFIG_BYTES {
        return Err(SetupError::ProxyRouteInvalid(
            "Clash 配置文件为空或超过 2 MiB".to_string(),
        ));
    }
    let ordered = parse_ordered_yaml_bytes(yaml_bytes)
        .map_err(|e| SetupError::ProxyRouteInvalid(format!("YAML parse error: {e}")))?;
    let Some(listeners_ov) = ordered.get("listeners") else {
        return Ok(Vec::new());
    };
    let listeners_val = listeners_ov
        .to_json_value()
        .map_err(|e| SetupError::ProxyRouteInvalid(format!("invalid listeners value: {e}")))?;
    let arr = listeners_val
        .as_array()
        .ok_or_else(|| SetupError::ProxyRouteInvalid("listeners must be a list".to_string()))?;
    if !arr.iter().all(Value::is_object) {
        return Err(SetupError::ProxyRouteInvalid(
            "every listener entry must be a mapping".to_string(),
        ));
    }
    Ok(arr.clone())
}

/// Pure-Rust port of `Sources/guard.py::validate_entry`.
///
/// Ensures a unique `mixed` listener on `127.0.0.1:<port>` pinned to a cycle-free
/// proxy group DAG containing zero `DIRECT`/`REJECT`/reserved targets.
pub fn validate_external_entry(
    listeners: &[Value],
    proxies: &Map<String, Value>,
    port: u16,
) -> Result<String, SetupError> {
    let target_port = u64::from(port);
    let matches: Vec<&Map<String, Value>> = listeners
        .iter()
        .filter_map(Value::as_object)
        .filter(|obj| obj.get("port").and_then(Value::as_u64) == Some(target_port))
        .collect();
    if matches.len() != 1 {
        return Err(SetupError::ProxyRouteInvalid(format!(
            "expected unique listener on port {port}, found {}",
            matches.len()
        )));
    }
    let entry = matches[0];
    let entry_type = entry.get("type").and_then(Value::as_str).unwrap_or("");
    let listen = entry.get("listen").and_then(Value::as_str).unwrap_or("");
    let entry_proxy = entry.get("proxy").and_then(Value::as_str).unwrap_or("");
    if entry_type != "mixed" || listen != "127.0.0.1" || entry_proxy.is_empty() {
        return Err(SetupError::ProxyRouteInvalid(
            "dedicated entry must be mixed on 127.0.0.1 pinned to a proxy group".to_string(),
        ));
    }

    let mut visiting: HashSet<String> = HashSet::new();
    let mut verified: HashSet<String> = HashSet::new();
    let mut stack: Vec<(String, bool)> = vec![(entry_proxy.to_string(), false)];

    while let Some((name, complete)) = stack.pop() {
        if complete {
            visiting.remove(&name);
            verified.insert(name);
            continue;
        }
        if verified.contains(&name) {
            continue;
        }
        let upper = name.to_ascii_uppercase();
        if visiting.contains(&name) || FORBIDDEN_ROUTE_TARGETS.contains(&upper.as_str()) {
            return Err(SetupError::ProxyRouteInvalid(format!(
                "cycle or forbidden direct/reject target in route: {name}"
            )));
        }
        let node = proxies
            .get(&name)
            .and_then(Value::as_object)
            .ok_or_else(|| {
                SetupError::ProxyRouteInvalid(format!("missing proxy node in controller: {name}"))
            })?;
        let kind = node
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();

        let mut members: Vec<String> = Vec::new();
        if ALLOWED_EXTERNAL_GROUP_TYPES.contains(&kind.as_str()) {
            let all = node
                .get("all")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    SetupError::ProxyRouteInvalid(format!("group {name} missing member list"))
                })?;
            if all.is_empty() {
                return Err(SetupError::ProxyRouteInvalid(format!(
                    "group {name} has empty member list"
                )));
            }
            for item in all {
                let s = item.as_str().ok_or_else(|| {
                    SetupError::ProxyRouteInvalid(format!("group {name} has non-string member"))
                })?;
                members.push(s.to_string());
            }
            let now = node.get("now").and_then(Value::as_str).ok_or_else(|| {
                SetupError::ProxyRouteInvalid(format!("group {name} missing selected member"))
            })?;
            if !members.iter().any(|m| m == now) {
                return Err(SetupError::ProxyRouteInvalid(format!(
                    "group {name} current selection {now} not in members"
                )));
            }
        } else if !ALLOWED_EXTERNAL_PROXY_TYPES.contains(&kind.as_str()) {
            return Err(SetupError::ProxyRouteInvalid(format!(
                "disallowed proxy type {kind:?} on node {name}"
            )));
        }

        visiting.insert(name.clone());
        stack.push((name, true));
        for member in members.into_iter().rev() {
            stack.push((member, false));
        }
        if let Some(dialer_val) = node.get("dialer-proxy") {
            if !dialer_val.is_null() {
                let dialer = dialer_val.as_str().ok_or_else(|| {
                    SetupError::ProxyRouteInvalid("invalid non-string dialer-proxy".to_string())
                })?;
                if !dialer.is_empty() {
                    stack.push((dialer.to_string(), false));
                }
            }
        }
    }

    Ok(entry_proxy.to_string())
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, SetupError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(crlf_rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(SetupError::ProxyRouteInvalid(
                "malformed chunked HTTP body".to_string(),
            ));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + crlf_rel])
            .map_err(|_| SetupError::ProxyRouteInvalid("non-UTF-8 chunk size".to_string()))?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16)
            .map_err(|_| SetupError::ProxyRouteInvalid("invalid chunk size hex".to_string()))?;
        pos += crlf_rel + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(SetupError::ProxyRouteInvalid(
                "controller response exceeded body limit".to_string(),
            ));
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| SetupError::ProxyRouteInvalid("chunk overflow".to_string()))?;
        if end + 2 > raw.len() || &raw[end..end + 2] != b"\r\n" {
            return Err(SetupError::ProxyRouteInvalid(
                "truncated chunk payload".to_string(),
            ));
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end + 2;
    }
}

/// Bounded HTTP/1.1 GET over a local Unix domain controller socket (zero Python).
fn unix_http_get(
    sock_path: &Path,
    http_path: &str,
    max_body_bytes: usize,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), SetupError> {
    let mut stream = UnixStream::connect(sock_path).map_err(|source| SetupError::Io {
        context: "connect Unix controller socket",
        source,
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "GET {http_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|source| SetupError::Io {
            context: "write HTTP request to Unix controller",
            source,
        })?;

    let max_total = max_body_bytes.saturating_add(16 * 1024);
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > max_total {
                    return Err(SetupError::ProxyRouteInvalid(
                        "controller HTTP response exceeded limit".to_string(),
                    ));
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(source) => {
                return Err(SetupError::Io {
                    context: "read HTTP response from Unix controller",
                    source,
                });
            }
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    let body_start = match resp.parse(&raw) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => {
            return Err(SetupError::ProxyRouteInvalid(
                "incomplete or malformed controller HTTP response".to_string(),
            ))
        }
    };
    let status = resp
        .code
        .ok_or_else(|| SetupError::ProxyRouteInvalid("missing HTTP status code".to_string()))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            let v = String::from_utf8_lossy(h.value).to_ascii_lowercase();
            if v.contains("chunked") {
                is_chunked = true;
            }
        } else if h.name.eq_ignore_ascii_case("content-length") {
            if let Ok(s) = std::str::from_utf8(h.value) {
                content_length = s.trim().parse::<usize>().ok();
            }
        }
    }

    let raw_body = &raw[body_start..];
    let body = if is_chunked {
        decode_chunked_body(raw_body, max_body_bytes)?
    } else {
        let slice = match content_length {
            Some(cl) if cl > max_body_bytes => {
                return Err(SetupError::ProxyRouteInvalid(
                    "controller Content-Length exceeds limit".to_string(),
                ))
            }
            Some(cl) if cl <= raw_body.len() => &raw_body[..cl],
            _ => raw_body,
        };
        if slice.len() > max_body_bytes {
            return Err(SetupError::ProxyRouteInvalid(
                "controller body exceeds limit".to_string(),
            ));
        }
        slice.to_vec()
    };

    Ok((status, body))
}

fn loopback_port_listening(port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr, timeout).is_ok()
}

fn find_external_controller_socket(ctx: &SetupContext) -> Option<PathBuf> {
    if let Some(ref custom) = ctx.external_controller_socket {
        return if custom.exists() {
            Some(custom.clone())
        } else {
            None
        };
    }
    let candidates = [
        PathBuf::from(format!(
            "/var/run/clash-verge-service/users/{}/verge-mihomo.sock",
            ctx.uid
        )),
        std::env::temp_dir().join("verge-mihomo.sock"),
    ];
    candidates.into_iter().find(|p| p.exists())
}

/// Zero-Ruby, zero-Python proxy readiness check for [`inspect_setup`].
pub fn inspect_proxy(
    ctx: &SetupContext,
    managed: bool,
    builtin_configured: bool,
) -> ProxySetupStatus {
    if managed {
        if !builtin_configured {
            return ProxySetupStatus::Config;
        }
        let Some(live) = ctx.managed_live_status else {
            return ProxySetupStatus::Controller;
        };
        if !live.controller_ok {
            return ProxySetupStatus::Controller;
        }
        if !live.route_ok {
            return ProxySetupStatus::Route;
        }
        return if loopback_port_listening(ctx.managed_port, Duration::from_millis(400)) {
            ProxySetupStatus::Ok
        } else {
            ProxySetupStatus::Listener
        };
    }

    // External Clash Verge Rev TUN mode.
    let Some(sock) = find_external_controller_socket(ctx) else {
        return ProxySetupStatus::Controller;
    };
    match unix_http_get(
        &sock,
        "/configs",
        MAX_CONFIGS_RESPONSE_BYTES,
        Duration::from_millis(350),
    ) {
        Ok((200, _)) => {}
        _ => return ProxySetupStatus::Controller,
    }

    let config_path = ctx.external_config_path.clone().unwrap_or_else(|| {
        ctx.home.join(
            "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
        )
    });
    let config_bytes = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&config_path)
    {
        Ok(mut f) => {
            let Ok(meta) = f.metadata() else {
                return ProxySetupStatus::Config;
            };
            if !meta.file_type().is_file()
                || meta.len() == 0
                || meta.len() as usize > MAX_EXTERNAL_CONFIG_BYTES
            {
                return ProxySetupStatus::Route;
            }
            let mut data = Vec::with_capacity(meta.len() as usize);
            if f.read_to_end(&mut data).is_err() {
                return ProxySetupStatus::Config;
            }
            data
        }
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            return ProxySetupStatus::Config;
        }
        Err(_) => return ProxySetupStatus::Route,
    };

    let Ok(listeners) = extract_external_listeners_from_yaml(&config_bytes) else {
        return ProxySetupStatus::Route;
    };

    let proxies_body = match unix_http_get(
        &sock,
        "/proxies",
        MAX_PROXIES_RESPONSE_BYTES,
        Duration::from_millis(500),
    ) {
        Ok((200, body)) => body,
        _ => return ProxySetupStatus::Route,
    };
    let Ok(proxies_json) = serde_json::from_slice::<Value>(&proxies_body) else {
        return ProxySetupStatus::Route;
    };
    let Some(proxies_map) = proxies_json.get("proxies").and_then(Value::as_object) else {
        return ProxySetupStatus::Route;
    };

    if validate_external_entry(&listeners, proxies_map, ctx.external_port).is_err() {
        return ProxySetupStatus::Route;
    }

    if loopback_port_listening(ctx.external_port, Duration::from_millis(400)) {
        ProxySetupStatus::Ok
    } else {
        ProxySetupStatus::Listener
    }
}

// ---------------------------------------------------------------------------
// 7. Top-Level Zero-Python / Zero-Ruby `inspect_setup()`
// ---------------------------------------------------------------------------

/// Run full zero-Python / zero-Ruby setup diagnostics returning [`SetupReport`]
/// matching Swift `SetupReport` (`proxy`, `managed`, `cli`, `santa`, `enrolled`,
/// `desktopManaged`, `checks`, plus `builtinConfigured`).
pub fn inspect_setup(ctx: &SetupContext) -> SetupReport {
    // Explicit mode persistence only; NEVER infer managed mode from directory existence.
    let managed = matches!(
        read_proxy_mode(&ctx.support),
        Ok(ProxyMode::BuiltinAppOnly)
    );
    let cm_core_configured =
        crate::outbound::CmCoreManager::load_or_empty(&ctx.support).is_configured();
    let builtin_configured = cm_core_configured
        || ManagedConfigStore::new(&ctx.support)
            .load_active()
            .map(|opt| opt.is_some())
            .unwrap_or(false);

    let proxy = if managed && cm_core_configured {
        ProxySetupStatus::Ok.as_str().to_string()
    } else {
        inspect_proxy(ctx, managed, builtin_configured)
            .as_str()
            .to_string()
    };
    let cli = check_or_create_shortcut(&ctx.home, &ctx.resources_dir(), ctx.configure_shortcut)
        .as_str()
        .to_string();
    let santa = ctx
        .santa_override
        .unwrap_or_else(|| inspect_santa_at(&ctx.santa_ctl_path))
        .as_str()
        .to_string();
    let enrolled = santa_enrolled_at(&ctx.santa_var_root, ctx.uid);
    let desktop_managed = fs::symlink_metadata(ctx.support.join("DesktopUpdates/current")).is_ok();
    let checks = verify_bundle_components(&ctx.app_contents);

    SetupReport {
        proxy,
        managed,
        cli,
        santa,
        enrolled,
        desktop_managed,
        checks,
        builtin_configured,
    }
}

/// Serialize [`inspect_setup`] directly to a `serde_json::Value` with the exact
/// camelCase fields expected by Swift `SetupReport`.
pub fn inspect_setup_json(ctx: &SetupContext) -> Value {
    serde_json::to_value(inspect_setup(ctx)).expect("SetupReport serialization is infallible")
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use tempfile::TempDir;

    fn make_executable(path: &Path, content: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn plist_xml(id: &str, exe: &str, short_ver: &str, bundle_ver: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>{id}</string>
    <key>CFBundleExecutable</key>
    <string>{exe}</string>
    <key>CFBundleShortVersionString</key>
    <string>{short_ver}</string>
    <key>CFBundleVersion</key>
    <string>{bundle_ver}</string>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleShortVersionString</key>
            <string>SHOULD_NOT_SHADOW_TOP_LEVEL</string>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>clashforclaude</string>
            </array>
        </dict>
    </array>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
"#
        )
    }

    fn populate_valid_070_bundles(apps_dir: &Path, short_ver: &str, bundle_ver: &str) -> PathBuf {
        let main_contents = apps_dir.join("Clash Monitor.app/Contents");
        for exe in REQUIRED_MACOS_EXECUTABLES {
            make_executable(&main_contents.join("MacOS").join(exe), b"#!/bin/sh\n");
        }
        fs::create_dir_all(main_contents.join("Frameworks")).unwrap();
        fs::write(main_contents.join("Frameworks/CMStatus.dylib"), b"dylib").unwrap();
        fs::create_dir_all(main_contents.join("Resources/ChecksWeb")).unwrap();
        for asset in REQUIRED_CHECKS_WEB_FILES {
            fs::write(main_contents.join("Resources/ChecksWeb").join(asset), b"ok").unwrap();
        }
        make_executable(
            &main_contents.join("Resources/Claude Code.command"),
            b"#!/bin/sh\n",
        );
        fs::write(
            main_contents.join("Info.plist"),
            plist_xml(MAIN_BUNDLE_ID, "ClashForClaude", short_ver, bundle_ver),
        )
        .unwrap();

        for (app, id, exe) in [
            ("Clash Monitor Checks.app", CHECKS_BUNDLE_ID, CHECKS_EXECUTABLE),
            ("Claude Gateway.app", GATEWAY_BUNDLE_ID, GATEWAY_EXECUTABLE),
        ] {
            let c = apps_dir.join(app).join("Contents");
            make_executable(&c.join("MacOS").join(exe), b"#!/bin/sh\n");
            fs::write(c.join("Info.plist"), plist_xml(id, exe, short_ver, bundle_ver)).unwrap();
        }
        main_contents
    }

    #[test]
    fn shortcut_idempotent_read_only_and_conflict_detection() {
        let tmp = TempDir::new().expect("tempdir");
        let home = fs::canonicalize(tmp.path()).unwrap();
        let resources = home.join("Applications/Clash Monitor.app/Contents/Resources");
        fs::create_dir_all(&resources).unwrap();
        let cmd = resources.join("Claude Code.command");
        make_executable(&cmd, b"#!/bin/sh\n");
        let entry = home.join(".local/bin/claude-guard");

        // 1. Read-only check reports missing without creating `.local`.
        assert_eq!(
            check_or_create_shortcut(&home, &resources, false),
            ShortcutStatus::Missing
        );
        assert!(!home.join(".local").exists());

        // 2. Create succeeds and is idempotent (preserves symlink inode).
        assert_eq!(
            check_or_create_shortcut(&home, &resources, true),
            ShortcutStatus::Ok
        );
        let ino = fs::symlink_metadata(&entry).unwrap().ino();
        assert_eq!(fs::read_link(&entry).unwrap(), cmd);
        assert_eq!(
            check_or_create_shortcut(&home, &resources, true),
            ShortcutStatus::Ok
        );
        assert_eq!(fs::symlink_metadata(&entry).unwrap().ino(), ino);
        assert!(!home.join(".local/bin/claude").exists());

        // 3. Existing regular file at `claude-guard` -> Conflict, file preserved untouched!
        fs::remove_file(&entry).unwrap();
        fs::write(&entry, "other launcher").unwrap();
        assert_eq!(
            check_or_create_shortcut(&home, &resources, true),
            ShortcutStatus::Conflict
        );
        assert_eq!(fs::read_to_string(&entry).unwrap(), "other launcher");

        // 4. Existing foreign symlink -> Conflict, symlink target preserved untouched!
        fs::remove_file(&entry).unwrap();
        std::os::unix::fs::symlink("/usr/local/bin/other", &entry).unwrap();
        assert_eq!(
            check_or_create_shortcut(&home, &resources, true),
            ShortcutStatus::Conflict
        );
        assert_eq!(
            fs::read_link(&entry).unwrap(),
            PathBuf::from("/usr/local/bin/other")
        );

        // 5. Redirected `.local` symlink -> `O_NOFOLLOW | O_DIRECTORY` detects Conflict
        //    and NEVER creates `bin/` inside the redirected directory!
        fs::remove_dir_all(home.join(".local")).unwrap();
        let elsewhere = home.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, home.join(".local")).unwrap();
        assert_eq!(
            check_or_create_shortcut(&home, &resources, true),
            ShortcutStatus::Conflict
        );
        assert!(!elsewhere.join("bin").exists());

        // 6. World/group-writable `.local` (`0o777`) -> Conflict without creating `bin/`.
        fs::remove_file(home.join(".local")).unwrap();
        fs::create_dir(home.join(".local")).unwrap();
        fs::set_permissions(home.join(".local"), fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            check_or_create_shortcut(&home, &resources, true),
            ShortcutStatus::Conflict
        );
        assert!(!home.join(".local/bin").exists());

        // 7. Non-standard install location & non-executable command do not write.
        assert_eq!(
            check_or_create_shortcut(&home, &home, true),
            ShortcutStatus::Location
        );
        fs::set_permissions(&cmd, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            check_or_create_shortcut(&home, &resources, true),
            ShortcutStatus::Invalid
        );
    }

    #[test]
    fn claude_binding_safe_symlink_verification_apply_restore_and_conflict() {
        let tmp = TempDir::new().expect("tempdir");
        let home = fs::canonicalize(tmp.path()).unwrap();
        let support = home.join("support");
        let binding = ClaudeBinding::new(&home, &support);

        make_executable(&binding.command, b"#!/bin/sh\n");
        make_executable(&binding.native, b"#!/bin/sh\n");
        for (link, target) in binding.primary_links() {
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();
        }

        // Initially unrequested.
        assert_eq!(binding.verify_status(), BindingStatus::Unrequested);

        // Schedule creates 0o600 receipt without modifying symlinks yet.
        binding.schedule().unwrap();
        assert_eq!(
            fs::symlink_metadata(&binding.record).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(binding.verify_status(), BindingStatus::PendingOrReverted);
        assert!(!binding.connected());

        // Apply binds both symlinks atomically via renamex_np(RENAME_SWAP).
        binding.apply(false).unwrap();
        assert!(binding.connected());
        assert_eq!(binding.verify_status(), BindingStatus::Connected);
        assert_eq!(fs::read_link(&binding.managed_link).unwrap(), binding.command);
        assert_eq!(fs::read_link(&binding.local_link).unwrap(), binding.command);

        // Replacing a managed symlink with an unknown command is detected as Changed
        // and never overwritten.
        fs::remove_file(&binding.managed_link).unwrap();
        std::os::unix::fs::symlink("/custom/claude", &binding.managed_link).unwrap();
        assert!(matches!(binding.verify_status(), BindingStatus::Changed(_)));
        assert!(binding.apply(false).is_err());
        assert_eq!(
            fs::read_link(&binding.managed_link).unwrap(),
            PathBuf::from("/custom/claude")
        );

        // Repairing back to original allows clean restore.
        fs::remove_file(&binding.managed_link).unwrap();
        std::os::unix::fs::symlink(&binding.command, &binding.managed_link).unwrap();
        binding.apply(true).unwrap();
        assert!(!binding.requested());
        assert_eq!(fs::read_link(&binding.managed_link).unwrap(), binding.native);
        assert_eq!(
            fs::read_link(&binding.local_link).unwrap(),
            binding.managed_link
        );

        // Tampered receipt attempting path redirection is rejected.
        fs::write(
            &binding.record,
            serde_json::json!({
                "version": 1,
                "original": { binding.local_link.to_string_lossy(): "/etc/passwd" }
            })
            .to_string(),
        )
        .unwrap();
        assert!(matches!(
            binding.verify_status(),
            BindingStatus::InvalidReceipt(_)
        ));
    }

    #[test]
    fn bundle_components_require_all_070_binaries_and_sibling_version_parity() {
        let tmp = TempDir::new().expect("tempdir");
        let apps = tmp.path().join("Applications");
        let main_contents = populate_valid_070_bundles(&apps, "0.7.0", "50");

        let parity = inspect_bundle_components(&main_contents).expect("valid 0.7.0 suite");
        assert_eq!(parity.short_version, "0.7.0");
        assert_eq!(parity.bundle_version, "50");
        assert!(verify_bundle_components(&main_contents));

        // Sibling Info.plist version drift fails parity.
        let gateway_plist = apps.join("Claude Gateway.app/Contents/Info.plist");
        let saved = fs::read_to_string(&gateway_plist).unwrap();
        fs::write(
            &gateway_plist,
            plist_xml(GATEWAY_BUNDLE_ID, GATEWAY_EXECUTABLE, "0.6.2", "48"),
        )
        .unwrap();
        assert!(!verify_bundle_components(&main_contents));
        fs::write(&gateway_plist, saved).unwrap();
        assert!(verify_bundle_components(&main_contents));

        // Missing any of the 4 native executables (e.g. cm-helper) fails check.
        let helper = main_contents.join("MacOS/cm-helper");
        fs::remove_file(&helper).unwrap();
        assert!(!verify_bundle_components(&main_contents));
        make_executable(&helper, b"#!/bin/sh\n");
        assert!(verify_bundle_components(&main_contents));

        // Missing ChecksWeb asset fails check.
        fs::remove_file(main_contents.join("Resources/ChecksWeb/targets.json")).unwrap();
        assert!(!verify_bundle_components(&main_contents));
        fs::write(main_contents.join("Resources/ChecksWeb/targets.json"), b"ok").unwrap();
        assert!(verify_bundle_components(&main_contents));

        // Binary plist (`bplist00`) converted with native macOS `plutil` is also parsed cleanly!
        let main_plist = main_contents.join("Info.plist");
        let conv = Command::new("/usr/bin/plutil")
            .args(["-convert", "binary1", main_plist.to_str().unwrap()])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .output()
            .expect("plutil binary1");
        assert!(conv.status.success());
        assert!(fs::read(&main_plist).unwrap().starts_with(b"bplist00"));
        assert!(verify_bundle_components(&main_contents));

        // Symlinked Info.plist fails closed via O_NOFOLLOW.
        let outside_plist = tmp.path().join("outside.plist");
        fs::rename(&main_plist, &outside_plist).unwrap();
        std::os::unix::fs::symlink(&outside_plist, &main_plist).unwrap();
        assert!(!verify_bundle_components(&main_contents));
    }

    #[test]
    fn claude_binding_npm_shim_and_concurrent_swap_race_protection() {
        let tmp = TempDir::new().expect("tempdir");
        let home = fs::canonicalize(tmp.path()).unwrap();
        let support = home.join("support");
        let binding = ClaudeBinding::new(&home, &support);

        make_executable(&binding.command, b"#!/bin/sh\n");
        fs::create_dir_all(binding.native.parent().unwrap()).unwrap();
        fs::create_dir_all(binding.package.parent().unwrap()).unwrap();
        fs::write(&binding.package, b"original-bin").unwrap();
        std::os::unix::fs::symlink(&binding.npm_target, &binding.native).unwrap();
        for (link, target) in binding.primary_links() {
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();
        }

        binding.schedule().unwrap();
        binding.apply(false).unwrap();
        assert!(binding.connected());
        assert_eq!(fs::read_link(&binding.native).unwrap(), binding.command);
        assert_eq!(binding.binary(), binding.package);
        assert_eq!(fs::read(&binding.package).unwrap(), b"original-bin");

        // Concurrent modification detection: replace_link refuses to clobber a
        // link whose current target does not match expected_old.
        let err = ClaudeBinding::replace_link(
            &binding.local_link,
            Path::new("/unexpected/old"),
            Path::new("/should/not/stick"),
        );
        assert!(matches!(err, Err(SetupError::BindingChanged(_))));
        assert_eq!(fs::read_link(&binding.local_link).unwrap(), binding.command);

        binding.apply(true).unwrap();
        assert_eq!(fs::read_link(&binding.native).unwrap(), binding.npm_target);
        assert_eq!(binding.binary(), binding.native);
    }

    #[test]
    fn inspect_setup_managed_mode_and_builtin_configured_states() {
        use crate::mihomo::write_proxy_mode;

        let tmp = TempDir::new().expect("tempdir");
        let home = fs::canonicalize(tmp.path()).unwrap();
        let apps = home.join("Applications");
        let support = home.join("Library/Application Support/ClashForClaude");
        fs::create_dir_all(&support).unwrap();
        fs::set_permissions(&support, fs::Permissions::from_mode(0o700)).unwrap();
        let main_contents = populate_valid_070_bundles(&apps, "0.7.0", "50");

        write_proxy_mode(&support, ProxyMode::BuiltinAppOnly, true).unwrap();

        let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let managed_port = tcp_listener.local_addr().unwrap().port();

        let mut ctx = SetupContext {
            home: home.clone(),
            support: support.clone(),
            app_contents: main_contents,
            uid: 501,
            configure_shortcut: false,
            santa_var_root: home.join("empty-var"),
            santa_ctl_path: home.join("missing-santactl"),
            santa_override: Some(SantaState::Missing),
            external_controller_socket: None,
            external_config_path: None,
            external_port: EXTERNAL_UPSTREAM_PORT,
            managed_port,
            managed_live_status: None,
        };

        // Managed mode selected, but no built-in config imported yet -> proxy="config", builtinConfigured=false.
        let r1 = inspect_setup(&ctx);
        assert!(r1.managed);
        assert!(!r1.builtin_configured);
        assert_eq!(r1.proxy, "config");

        // Commit a valid built-in config snapshot -> builtinConfigured=true, waiting on helper -> proxy="controller".
        let raw_cfg = serde_json::json!({
            "proxies": [{
                "name": "us-vless",
                "type": "vless",
                "server": "203.0.113.10",
                "port": 443,
                "uuid": "11111111-2222-4333-8444-555555555555",
                "tls": true,
                "servername": "edge.example.com"
            }],
            "proxy-groups": [{
                "name": "Entry",
                "type": "select",
                "proxies": ["us-vless"]
            }],
            "dns": {
                "proxy-server-nameserver": ["tcp://127.0.0.1:1"]
            }
        });
        ManagedConfigStore::new(&support)
            .commit_raw_config(&raw_cfg, None)
            .expect("commit valid managed config");

        let r2 = inspect_setup(&ctx);
        assert!(r2.managed);
        assert!(r2.builtin_configured);
        assert_eq!(r2.proxy, "controller");

        // Helper reports controller + route ready and loopback port is listening -> proxy="ok".
        ctx.managed_live_status = Some(ManagedProxyLiveStatus {
            controller_ok: true,
            route_ok: true,
        });
        let r3 = inspect_setup(&ctx);
        assert_eq!(r3.proxy, "ok");

        // Point at a port reserved by a bound-but-NOT-listening TCP socket so
        // no parallel test can transiently steal it AND connect() always returns
        // ECONNREFUSED -> proxy="listener" deterministically!
        drop(tcp_listener);
        let closed_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        assert!(closed_fd >= 0, "socket() failed");
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_port = 0;
        sin.sin_addr = libc::in_addr {
            s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
        };
        assert_eq!(
            unsafe {
                libc::bind(
                    closed_fd,
                    &sin as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            },
            0,
            "bind() failed"
        );
        let mut bound_sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut bound_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockname(
                    closed_fd,
                    &mut bound_sin as *mut libc::sockaddr_in as *mut libc::sockaddr,
                    &mut bound_len,
                )
            },
            0,
            "getsockname() failed"
        );
        ctx.managed_port = u16::from_be(bound_sin.sin_port);
        let r4 = inspect_setup(&ctx);
        unsafe {
            libc::close(closed_fd);
        }
        assert_eq!(r4.proxy, "listener");
    }

    #[test]
    fn santa_extension_and_santactl_readonly_parsers() {
        let active = "*\t*\tZMCG7MLDV9\tcom.northpolesec.santa.daemon (1/2)\tSanta\t[activated enabled]";
        let pending = "\t\tZMCG7MLDV9\tcom.northpolesec.santa.daemon (1/2)\tSanta\t[activated waiting for user]";

        // Reject spoofed team ID, network extension, and spoofed daemon prefix.
        for fake in [
            active.replace("ZMCG7MLDV9", "ZMCG7MLDV8"),
            active.replace("santa.daemon", "santa.netd"),
            active.replace("santa.daemon", "santa.daemon.fake"),
        ] {
            assert_eq!(
                parse_santa_extension_state(&fake),
                SantaExtensionState::Unknown
            );
        }

        assert_eq!(
            parse_santa_extension_state(pending),
            SantaExtensionState::Pending
        );
        assert_eq!(
            parse_santa_extension_state(&format!("{pending}\n{active}")),
            SantaExtensionState::Enabled
        );

        let monitor_ok = r#"{"daemon":{"mode":"Monitor","static_rules":false},"sync":{"server":"","enabled":false},"rule_types":{"binary_rules":0,"cdhash_rules":0,"signingid_rules":14}}"#;
        let parsed = parse_santactl_status_json(monitor_ok).expect("Monitor clean status");
        assert_eq!(parsed.mode, "Monitor");
        assert_eq!(parsed.signingid_rules, 14);
        assert_eq!(
            classify_santa_status(SantaExtensionState::Enabled, Ok(parsed.clone())),
            SantaState::Ready
        );
        assert_eq!(
            classify_santa_status(SantaExtensionState::Pending, Ok(parsed)),
            SantaState::Extension
        );
        assert_eq!(
            classify_santa_status(SantaExtensionState::Enabled, Err(SantaStatusError::Unavailable)),
            SantaState::Service
        );
        assert_eq!(
            classify_santa_status(SantaExtensionState::Unknown, Err(SantaStatusError::Unavailable)),
            SantaState::Unknown
        );

        // Lockdown mode, sync server, static rules, or binary/cdhash rules -> Conflict.
        for conflicting in [
            r#"{"daemon":{"mode":"Lockdown"},"rule_types":{"binary_rules":0,"cdhash_rules":0}}"#,
            r#"{"daemon":{"mode":"Monitor","static_rules":true},"rule_types":{"binary_rules":0,"cdhash_rules":0}}"#,
            r#"{"daemon":{"mode":"Monitor"},"sync":{"server":"https://sync.corp"},"rule_types":{"binary_rules":0,"cdhash_rules":0}}"#,
            r#"{"daemon":{"mode":"Monitor"},"rule_types":{"binary_rules":1,"cdhash_rules":0}}"#,
            r#"{"daemon":{"mode":"Monitor"},"rule_types":{"binary_rules":0,"cdhash_rules":2}}"#,
        ] {
            assert_eq!(
                parse_santactl_status_json(conflicting),
                Err(SantaStatusError::Conflict)
            );
            assert_eq!(
                classify_santa_status(
                    SantaExtensionState::Enabled,
                    parse_santactl_status_json(conflicting)
                ),
                SantaState::Conflict
            );
        }

        // Missing or untrusted santactl path never executes Santa.
        let tmp = TempDir::new().unwrap();
        assert_eq!(
            inspect_santa_at(&tmp.path().join("nonexistent-santactl")),
            SantaState::Missing
        );
        let fake_ctl = tmp.path().join("santactl");
        make_executable(&fake_ctl, b"#!/bin/sh\nexit 0\n");
        assert_eq!(inspect_santa_at(&fake_ctl), SantaState::Untrusted);
    }

    #[test]
    fn inspect_setup_zero_python_zero_ruby_end_to_end_json() {
        let tmp = TempDir::new().expect("tempdir");
        let home = fs::canonicalize(tmp.path()).unwrap();
        let apps = home.join("Applications");
        let support = home.join("Library/Application Support/ClashForClaude");
        fs::create_dir_all(&support).unwrap();
        let main_contents = populate_valid_070_bundles(&apps, "0.7.0", "50");

        // Spin up a local loopback listener & local Unix mock controller for external mode.
        let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp_listener.local_addr().unwrap().port();
        let sock_path = home.join("verge-mock.sock");
        let unix_listener = UnixListener::bind(&sock_path).unwrap();

        let server_thread = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = unix_listener.accept().unwrap();
                let mut req_buf = [0u8; 1024];
                let n = stream.read(&mut req_buf).unwrap();
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let body = if req.starts_with("GET /configs ") {
                    r#"{"mode":"rule","tun":{"enable":true}}"#.to_string()
                } else {
                    serde_json::json!({
                        "proxies": {
                            "ClaudeGroup": {
                                "type": "Selector",
                                "all": ["US-Node"],
                                "now": "US-Node"
                            },
                            "US-Node": {
                                "type": "VLESS"
                            }
                        }
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let yaml_path = home.join("clash-verge.yaml");
        fs::write(
            &yaml_path,
            format!(
                "listeners:\n  - name: claude-only\n    type: mixed\n    listen: 127.0.0.1\n    port: {port}\n    proxy: ClaudeGroup\n"
            ),
        )
        .unwrap();

        let var_root = home.join("fake-var");
        fs::create_dir_all(var_root.join("ClashMonitor-501")).unwrap();
        fs::create_dir_all(support.join("DesktopUpdates/current")).unwrap();

        let ctx = SetupContext {
            home: home.clone(),
            support: support.clone(),
            app_contents: main_contents,
            uid: 501,
            configure_shortcut: true,
            santa_var_root: var_root,
            santa_ctl_path: home.join("unused-santactl"),
            santa_override: Some(SantaState::Ready),
            external_controller_socket: Some(sock_path),
            external_config_path: Some(yaml_path),
            external_port: port,
            managed_port: MANAGED_UPSTREAM_PORT,
            managed_live_status: None,
        };

        let json = inspect_setup_json(&ctx);
        server_thread.join().unwrap();
        drop(tcp_listener);

        assert_eq!(json["proxy"], "ok");
        assert_eq!(json["managed"], false);
        assert_eq!(json["cli"], "ok");
        assert_eq!(json["santa"], "ready");
        assert_eq!(json["enrolled"], true);
        assert_eq!(json["desktopManaged"], true);
        assert_eq!(json["checks"], true);
        assert_eq!(json["builtinConfigured"], false);

        // Verify exact camelCase key set expected by Swift `SetupReport` + `builtinConfigured`.
        let keys: HashSet<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let expected_keys: HashSet<&str> = [
            "proxy",
            "managed",
            "cli",
            "santa",
            "enrolled",
            "desktopManaged",
            "checks",
            "builtinConfigured",
        ]
        .into_iter()
        .collect();
        assert_eq!(keys, expected_keys);

        // Verify DIRECT target in external route is rejected cleanly.
        let bad_listeners = vec![serde_json::json!({
            "type": "mixed",
            "listen": "127.0.0.1",
            "port": 7893,
            "proxy": "MixedGroup"
        })];
        let bad_proxies: Map<String, Value> = serde_json::from_value(serde_json::json!({
            "MixedGroup": {
                "type": "Selector",
                "all": ["DIRECT"],
                "now": "DIRECT"
            }
        }))
        .unwrap();
        assert!(validate_external_entry(&bad_listeners, &bad_proxies, 7893).is_err());
    }
}

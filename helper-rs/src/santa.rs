//! Native Rust Santa policy auditing, macOS `codesign` verification for Santa
//! and Anthropic Claude binaries, and atomic published-CLI staging/rollback.
//!
//! Zero Python, zero YAML crates, and zero `std::time::Instant` usage: all
//! monotonic timestamps and deadlines use `libc::clock_gettime(CLOCK_MONOTONIC)`
//! via [`crate::ffi::monotonic_now_ns`] as exact integer nanoseconds
//! (`MonotonicNs`), which continues advancing across macOS system sleep.

use crate::ffi::{claude_identity, monotonic_now_ns};
use libc::{c_char, c_int, c_uint};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{CString, OsStr};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Canonical Constants
// ---------------------------------------------------------------------------

/// Integer monotonic timestamp or duration in nanoseconds (`CLOCK_MONOTONIC`).
pub type MonotonicNs = u64;

/// Nanoseconds per second.
pub const NS_PER_SEC: u64 = 1_000_000_000;

/// Nanoseconds per millisecond.
pub const NS_PER_MS: u64 = 1_000_000;

/// Official Anthropic Apple Developer Team Identifier (`Sources/status.c`,
/// `Sources/santa_policy.py`).
pub const ANTHROPIC_TEAM: &str = "Q6L2SF6YDW";

/// Official North Pole Security (Santa) Apple Developer Team Identifier
/// (`Sources/santa_policy.py`).
pub const SANTA_TEAM: &str = "ZMCG7MLDV9";

/// Expected code-signing identifier for `santactl`.
pub const SANTA_CTL_IDENTIFIER: &str = "com.northpolesec.santa.ctl";

/// Default filesystem path to the official Santa CLI binary.
pub const DEFAULT_SANTACTL_PATH: &str = "/Applications/Santa.app/Contents/MacOS/santactl";

/// Absolute path to macOS `codesign(1)`.
pub const CODESIGN_PATH: &str = "/usr/bin/codesign";

/// Pinned signing identifier for Claude Code CLI.
pub const CLAUDE_CLI_IDENTIFIER: &str = "com.anthropic.claude-code";

/// Pinned signing identifier for Claude Desktop.
pub const CLAUDE_DESKTOP_IDENTIFIER: &str = "com.anthropic.claudefordesktop";

/// Comment tag applied to Clash Monitor managed Santa rules.
pub const SANTA_RULE_TAG: &str = "Clash Monitor Claude v1";

/// User-facing custom denial message embedded in Clash Monitor Santa rules.
pub const SANTA_CUSTOM_MSG: &str = "请通过 Clash Monitor 或 claude-guard 启动 Claude。";

/// All 14 pinned Anthropic Claude signing identifiers matching
/// `Sources/status.c::cm_claude_identity` and `Sources/santa_policy.py::IDENTITIES`.
pub const CLAUDE_SIGNING_IDENTITIES: [&str; 14] = [
    "com.anthropic.claude-code",
    "com.anthropic.claudefordesktop",
    "com.anthropic.claudefordesktop.helper",
    "com.anthropic.claude.ios-sim",
    "chrome-native-host",
    "app-cu-helper",
    "claude-ssh-askpass",
    "permission-fixer",
    "disclaimer",
    "chrome_crashpad_handler",
    "ShipIt",
    "app_shim_loader",
    "spawn-helper",
    "github-mcp-server",
];

/// Minimum accepted login user UID (`Sources/santa_policy.py::root`).
pub const MIN_USER_UID: u32 = 500;

/// Exclusive upper bound on accepted login user UID (`Sources/santa_policy.py::root`).
pub const MAX_USER_UID_EXCLUSIVE: u32 = 2500;

/// Offset added to user UID to form the isolated protected GID (`60000 + uid`).
pub const PROTECTED_GID_BASE: u32 = 60_000;

/// Background Santa audit interval (15 seconds, matching `santa_policy.py::Auditor`).
pub const SANTA_AUDIT_INTERVAL_NS: MonotonicNs = 15 * NS_PER_SEC;

/// Maximum age before a cached Santa sample is treated as stale (32 seconds,
/// matching `santa_policy.py::Auditor.sample`).
pub const SANTA_SAMPLE_MAX_AGE_NS: MonotonicNs = 32 * NS_PER_SEC;

/// Subprocess timeout for `santactl` and `santactl` codesign checks (8 seconds).
pub const SANTACTL_TIMEOUT_NS: MonotonicNs = 8 * NS_PER_SEC;

/// Subprocess timeout for Anthropic `codesign` verification (20 seconds).
pub const ANTHROPIC_CODESIGN_TIMEOUT_NS: MonotonicNs = 20 * NS_PER_SEC;

/// Maximum captured stdout/stderr bytes per subprocess invocation (4 MiB).
pub const MAX_CMD_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum JSON payload accepted from `santactl status --json` or rule exports (8 MiB).
pub const MAX_SANTA_JSON_BYTES: usize = 8 * 1024 * 1024;

/// Maximum rule rows accepted from a single `santactl rule --export`.
pub const MAX_EXPORTED_RULES: usize = 100_000;

/// Relative path to the executable inside a published `claude.app` CLI bundle.
pub const PUBLISHED_BUNDLE_EXE_REL: &str = "Contents/MacOS/claude";

/// Files cloned when staging a published `claude.app` bundle.
/// `Contents/CodeResources` is optional (matching `Sources/claude_published.py::FILES`).
pub const PUBLISHED_BUNDLE_FILES: [(&str, bool); 4] = [
    ("Contents/MacOS/claude", true),
    ("Contents/Info.plist", true),
    ("Contents/_CodeSignature/CodeResources", true),
    ("Contents/CodeResources", false),
];

/// File name for a standalone published native CLI binary.
pub const PUBLISHED_NATIVE_EXE_NAME: &str = "claude.exe";

/// Relative home path for the managed native CLI binary (`claude_published.py::NATIVE`).
pub const NATIVE_CLI_HOME_REL: &str =
    ".quixu/cli-packages/claude/node_modules/@anthropic-ai/claude-code/bin/claude.exe";

/// Relative executable path inside `Claude.app` (`santa_policy.py::MAIN`).
pub const DESKTOP_MAIN_REL: &str = "Claude.app/Contents/MacOS/Claude";

/// Exact permissions for published CLI executables: root `rwx`, protected group `r-x`,
/// other users `r--` (readable by `tccd` for macOS privacy attribution, never directly
/// executable by ordinary users).
pub const PUBLISHED_EXE_MODE: u32 = 0o754;

/// Exact permissions for published CLI metadata files (`Info.plist`, `CodeResources`).
pub const PUBLISHED_META_MODE: u32 = 0o644;

/// Exact permissions for published read-only directories.
pub const PUBLISHED_DIR_MODE: u32 = 0o755;

/// Exact permissions for the private per-user Santa execution directory.
pub const SANTA_ROOT_MODE: u32 = 0o770;

/// Absolute path to macOS `plutil(1)`.
pub const PLUTIL_PATH: &str = "/usr/bin/plutil";

/// Absolute path to macOS `zipinfo(1)`.
pub const ZIPINFO_PATH: &str = "/usr/bin/zipinfo";

/// Absolute path to macOS `ditto(1)`.
pub const DITTO_PATH: &str = "/usr/bin/ditto";

/// Absolute path to macOS `lipo(1)`.
pub const LIPO_PATH: &str = "/usr/bin/lipo";

/// Absolute path to macOS `spctl(8)`.
pub const SPCTL_PATH: &str = "/usr/sbin/spctl";

/// Maximum accepted `Claude.app/Contents/Info.plist` size (2 MiB, matching `desktop_update.py`).
pub const MAX_DESKTOP_INFO_PLIST_BYTES: u64 = 2 << 20;

/// Maximum accepted `DesktopUpdates/*/release.json` size (1024 bytes, matching `desktop_update.py`).
pub const MAX_DESKTOP_RELEASE_JSON_BYTES: u64 = 1024;

/// Maximum accepted `DesktopUpdates/*/Claude.zip` size (768 MiB, matching `desktop_update.py`).
pub const MAX_DESKTOP_ARCHIVE_BYTES: u64 = 768 << 20;

/// Maximum number of entries permitted inside `Claude.zip` (`desktop_update.py`).
pub const MAX_DESKTOP_ZIP_ENTRIES: usize = 50_000;

/// Maximum allowed size of a staged CLI executable (600 MiB, matching `claude_published.py`).
pub const MAX_PUBLISHED_EXE_BYTES: u64 = 600 << 20;

/// Maximum allowed size of a staged bundle metadata file (1 MiB, matching `claude_published.py`).
pub const MAX_PUBLISHED_META_BYTES: u64 = 1 << 20;

/// Backup directory name preserving the displaced original bundle during atomic swap.
pub const ORIGINAL_BACKUP_NAME: &str = ".clash-monitor-original";

/// Prefix used when archiving an older backup via `RENAME_EXCL`.
pub const PREVIOUS_ARCHIVE_PREFIX: &str = ".clash-monitor-previous-";

// Darwin kernel flags verified against MacOSX SDK `<sys/fcntl.h>`, `<sys/clonefile.h>`,
// and `<sys/stdio.h>`.
const O_NOFOLLOW_ANY: c_int = 0x2000_0000;
const CLONE_NOOWNERCOPY: u32 = 0x0002;
const RENAME_SWAP: c_uint = 0x0000_0002;
const RENAME_EXCL: c_uint = 0x0000_0004;

const CLEAN_ENV_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
const CLEAN_ENV_HOME: &str = "/var/root";

extern "C" {
    fn fclonefileat(srcfd: c_int, dst_dirfd: c_int, dst: *const c_char, flags: u32) -> c_int;
    fn renamex_np(from: *const c_char, to: *const c_char, flags: c_uint) -> c_int;
}

// ---------------------------------------------------------------------------
// Error & Conflict Types
// ---------------------------------------------------------------------------

/// Santa policy conflict that Clash Monitor must respect and never overwrite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyConflict {
    /// Santa daemon is not operating in `Monitor` mode (e.g. `Lockdown` or `Standalone`).
    NonMonitorMode { observed: String },
    /// Santa has static rules configured by external administration.
    StaticRulesConfigured,
    /// Santa is connected to a cloud sync server or has sync enabled.
    CloudSyncEnabled { server: Option<String> },
    /// Higher-priority `BINARY` rules exist (precedence above `SIGNINGID`).
    ConflictingBinaryRules { count: u64 },
    /// Higher-priority `CDHASH` rules exist (precedence above `SIGNINGID`).
    ConflictingCdHashRules { count: u64 },
    /// An existing `SIGNINGID` rule for one of the 14 Claude identifiers differs
    /// in policy, CEL expression, comment tag, or is duplicated.
    ConflictingSigningIdRule { identifier: String, reason: String },
}

impl fmt::Display for PolicyConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonMonitorMode { observed } => {
                write!(f, "Santa 不是 Monitor 模式，保留原策略（当前: {observed}）")
            }
            Self::StaticRulesConfigured => {
                f.write_str("Santa 受外部策略管理（存在静态规则），保留原策略")
            }
            Self::CloudSyncEnabled { server } => match server.as_deref() {
                Some(s) if !s.is_empty() => {
                    write!(f, "Santa 受外部策略管理（已启用同步服务器: {s}），保留原策略")
                }
                _ => f.write_str("Santa 受外部策略管理（已启用云端同步），保留原策略"),
            },
            Self::ConflictingBinaryRules { count } => {
                write!(
                    f,
                    "发现优先级更高的 Santa 文件策略（binary_rules={count}），需要重新核验"
                )
            }
            Self::ConflictingCdHashRules { count } => {
                write!(
                    f,
                    "发现优先级更高的 Santa 文件策略（cdhash_rules={count}），需要重新核验"
                )
            }
            Self::ConflictingSigningIdRule { identifier, reason } => {
                write!(f, "发现不同的 Santa 规则，未覆盖 {identifier}（{reason}）")
            }
        }
    }
}

impl std::error::Error for PolicyConflict {}

/// Errors produced by Santa verification, Anthropic codesign checking, and
/// published CLI staging/rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SantaError {
    InvalidUid(u32),
    InvalidPath(String),
    SymlinkNotAllowed(String),
    InvalidOwnershipOrMode(String),
    CodeSignFailed(String),
    UntrustedTeam {
        expected: &'static str,
        observed: String,
    },
    DisallowedIdentifier(String),
    FingerprintChanged(String),
    CommandFailed(String),
    CommandTimedOut(String),
    MalformedStatus(String),
    MalformedRules(String),
    PolicyConflict(PolicyConflict),
    IncompleteRules {
        verified: usize,
        expected: usize,
    },
    DigestMismatch {
        expected: String,
        observed: String,
    },
    StateChanged(String),
    RollbackFailed {
        primary: String,
        rollback: String,
    },
    Io(String),
}

impl fmt::Display for SantaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUid(uid) => write!(f, "用户编号异常: {uid}"),
            Self::InvalidPath(msg) => write!(f, "路径异常: {msg}"),
            Self::SymlinkNotAllowed(msg) => write!(f, "拒绝符号链接重定向: {msg}"),
            Self::InvalidOwnershipOrMode(msg) => write!(f, "所有权或权限异常: {msg}"),
            Self::CodeSignFailed(msg) => write!(f, "代码签名验证失败: {msg}"),
            Self::UntrustedTeam { expected, observed } => {
                write!(f, "签名 TeamIdentifier 不匹配（期望 {expected}，实际 {observed}）")
            }
            Self::DisallowedIdentifier(id) => {
                write!(f, "签名标识符不在允许的 Claude 14 项白名单中: {id}")
            }
            Self::FingerprintChanged(msg) => {
                write!(f, "验证或切换期间文件发生变化，已拒绝: {msg}")
            }
            Self::CommandFailed(msg) => write!(f, "外部命令失败: {msg}"),
            Self::CommandTimedOut(msg) => write!(f, "外部命令超时: {msg}"),
            Self::MalformedStatus(msg) => {
                write!(f, "Santa 状态解析失败，请检查端点安全扩展和完全磁盘访问权限: {msg}")
            }
            Self::MalformedRules(msg) => write!(f, "Santa 规则列表解析失败: {msg}"),
            Self::PolicyConflict(conflict) => fmt::Display::fmt(conflict, f),
            Self::IncompleteRules { verified, expected } => {
                write!(
                    f,
                    "Santa 的 Claude 启动限制不完整（已核验 {verified}/{expected} 条）"
                )
            }
            Self::DigestMismatch { expected, observed } => {
                write!(f, "CLI SHA-256 摘要不匹配（期望 {expected}，实际 {observed}）")
            }
            Self::StateChanged(msg) => write!(f, "复核期间状态发生变化: {msg}"),
            Self::RollbackFailed { primary, rollback } => {
                write!(f, "操作失败（{primary}）且回滚失败（{rollback}）")
            }
            Self::Io(msg) => write!(f, "文件系统操作失败: {msg}"),
        }
    }
}

impl std::error::Error for SantaError {}

impl From<PolicyConflict> for SantaError {
    fn from(value: PolicyConflict) -> Self {
        Self::PolicyConflict(value)
    }
}

impl From<io::Error> for SantaError {
    fn from(err: io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

// ---------------------------------------------------------------------------
// Allowlist & Per-User Santa Directory Helpers
// ---------------------------------------------------------------------------

/// Return the static pinned signing identifier if `identifier` matches one of
/// the 14 allowed Anthropic Claude identifiers (exact, case-sensitive match).
pub fn pinned_claude_identifier(identifier: &str) -> Option<&'static str> {
    CLAUDE_SIGNING_IDENTITIES
        .iter()
        .copied()
        .find(|&allowed| allowed == identifier)
}

/// Return `true` iff `identifier` is one of the 14 pinned Claude signing
/// identifiers matching `Sources/status.c::cm_claude_identity` and
/// `Sources/santa_policy.py::IDENTITIES`.
pub fn is_allowed_claude_identifier(identifier: &str) -> bool {
    pinned_claude_identifier(identifier).is_some()
}

/// Return `true` iff `(team, identifier)` belongs to Anthropic (`Q6L2SF6YDW`)
/// and `identifier` is in the 14-item pinned allowlist (also cross-checked
/// against statically linked `Sources/status.c::cm_claude_identity`).
pub fn is_allowed_anthropic_identity(team: &str, identifier: &str) -> bool {
    team == ANTHROPIC_TEAM
        && is_allowed_claude_identifier(identifier)
        && claude_identity(team, identifier)
}

/// Validate that `uid` lies in the permitted interactive user range `[500, 2500)`.
pub fn validate_uid(uid: u32) -> Result<u32, SantaError> {
    if !(MIN_USER_UID..MAX_USER_UID_EXCLUSIVE).contains(&uid) {
        return Err(SantaError::InvalidUid(uid));
    }
    Ok(uid)
}

/// Compute the isolated protected group ID (`60000 + uid`) for a valid user UID.
pub fn protected_gid(uid: u32) -> Result<u32, SantaError> {
    let uid = validate_uid(uid)?;
    Ok(PROTECTED_GID_BASE + uid)
}

/// Return `/private/var/ClashMonitor-<uid>`.
pub fn santa_root(uid: u32) -> Result<PathBuf, SantaError> {
    let uid = validate_uid(uid)?;
    Ok(PathBuf::from(format!("/private/var/ClashMonitor-{uid}")))
}

/// Return `/private/var/ClashMonitor-<uid>-verified-cli`.
pub fn santa_public_root(uid: u32) -> Result<PathBuf, SantaError> {
    let uid = validate_uid(uid)?;
    Ok(PathBuf::from(format!(
        "/private/var/ClashMonitor-{uid}-verified-cli"
    )))
}

/// Return `true` iff `/private/var/ClashMonitor-<uid>` exists (without following
/// symlinks, matching `santa_policy.py::configured`).
pub fn is_santa_configured(uid: u32) -> bool {
    match santa_root(uid) {
        Ok(path) => fs::symlink_metadata(path).is_ok(),
        Err(_) => false,
    }
}

/// Validate `/private/var/ClashMonitor-<uid>`: real directory (no symlink
/// components), `root:(60000+uid)`, exact mode `0o770`.
pub fn validate_root_dir(uid: u32) -> Result<PathBuf, SantaError> {
    let path = santa_root(uid)?;
    let expected_gid = protected_gid(uid)?;
    validate_directory_strict(&path, 0, Some(expected_gid), SANTA_ROOT_MODE)?;
    Ok(path)
}

/// Validate `/private/var/ClashMonitor-<uid>-verified-cli`: real directory (no
/// symlink components), root-owned, exact mode `0o755`.
pub fn validate_public_dir(uid: u32) -> Result<PathBuf, SantaError> {
    let path = santa_public_root(uid)?;
    validate_directory_strict(&path, 0, None, PUBLISHED_DIR_MODE)?;
    Ok(path)
}

/// Legacy single-root CEL expression used for `com.anthropic.claude-code` before
/// the read-only `-verified-cli` directory was introduced (supported only when
/// `migrate == true`).
pub fn legacy_cli_cel_expr(uid: u32) -> Result<String, SantaError> {
    let root = santa_root(uid)?;
    Ok(format!(
        "euid == {uid} && path.startsWith(\"{}/\")",
        root.display()
    ))
}

/// Expected Santa rule definition generated for each of the 14 Claude signing
/// identifiers (`Sources/santa_policy.py::rules`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SantaRuleSpec {
    pub rule_type: String,
    pub identifier: String,
    pub policy: String,
    pub cel_expr: String,
    pub comment: String,
    pub custom_msg: String,
}

/// Build the exact 14 Santa `SIGNINGID` + `CEL` rule specifications for `uid`.
pub fn expected_santa_rules(uid: u32) -> Result<Vec<SantaRuleSpec>, SantaError> {
    let root = santa_root(uid)?;
    let public = santa_public_root(uid)?;
    let private_expr = format!("euid == {uid} && path.startsWith(\"{}/\")", root.display());
    let cli_expr = format!(
        "euid == {uid} && (path.startsWith(\"{}/\") || path.startsWith(\"{}/\"))",
        root.display(),
        public.display()
    );
    Ok(CLAUDE_SIGNING_IDENTITIES
        .iter()
        .map(|&identity| SantaRuleSpec {
            rule_type: "SIGNINGID".to_owned(),
            identifier: format!("{ANTHROPIC_TEAM}:{identity}"),
            policy: "CEL".to_owned(),
            cel_expr: if identity == CLAUDE_CLI_IDENTIFIER {
                cli_expr.clone()
            } else {
                private_expr.clone()
            },
            comment: SANTA_RULE_TAG.to_owned(),
            custom_msg: SANTA_CUSTOM_MSG.to_owned(),
        })
        .collect())
}

// ---------------------------------------------------------------------------
// Low-Level Darwin No-Follow Filesystem & Subprocess Helpers
// ---------------------------------------------------------------------------

/// Validate basic absolute path invariants before passing to syscalls or
/// subprocesses (non-empty, absolute, no `..`, no interior NUL bytes).
fn validate_absolute_path_syntax(path: &Path) -> Result<CString, SantaError> {
    if path.as_os_str().is_empty() {
        return Err(SantaError::InvalidPath("empty path".to_owned()));
    }
    if !path.is_absolute() {
        return Err(SantaError::InvalidPath(format!(
            "path must be absolute: {}",
            path.display()
        )));
    }
    if path
        .as_os_str()
        .as_bytes()
        .iter()
        .any(|&b| b == b'\n' || b == b'\r')
    {
        return Err(SantaError::InvalidPath(
            "path must not contain CR/LF characters".to_owned(),
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(SantaError::InvalidPath(format!(
                "path must not contain '..': {}",
                path.display()
            )));
        }
    }
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| SantaError::InvalidPath("path contains interior NUL byte".to_owned()))
}

fn path_to_cstring(path: &Path) -> Result<CString, SantaError> {
    if path.as_os_str().is_empty() {
        return Err(SantaError::InvalidPath("empty path".to_owned()));
    }
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| SantaError::InvalidPath("path contains interior NUL byte".to_owned()))
}

/// Open a path read-only without following symlinks at the final component or
/// any ancestor component (`O_NOFOLLOW_ANY`, strict superset of `O_NOFOLLOW` on
/// Darwin; note XNU rejects combining `O_NOFOLLOW | O_NOFOLLOW_ANY` with `EINVAL`).
fn open_nofollow_fd(path: &Path, directory_only: bool) -> Result<OwnedFd, SantaError> {
    let c_path = validate_absolute_path_syntax(path)?;
    let mut flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | O_NOFOLLOW_ANY;
    if directory_only {
        flags |= libc::O_DIRECTORY;
    }
    // SAFETY: `c_path` is a valid NUL-terminated path string; `open` returns
    // either a new file descriptor >= 0 or -1 with `errno` set.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(SantaError::SymlinkNotAllowed(path.display().to_string()));
        }
        return Err(SantaError::Io(format!("{}: {}", path.display(), err)));
    }
    // SAFETY: `fd` is a newly opened, valid file descriptor owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat_fd(fd: RawFd, path: &Path) -> Result<libc::stat, SantaError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is valid writable memory of type `libc::stat`.
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        return Err(SantaError::Io(format!(
            "fstat {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(st)
}

fn validate_directory_strict(
    path: &Path,
    expected_uid: u32,
    expected_gid: Option<u32>,
    expected_mode: u32,
) -> Result<(), SantaError> {
    let fd = open_nofollow_fd(path, true)?;
    let st = fstat_fd(fd.as_raw_fd(), path)?;
    let mode = u32::from(st.st_mode);
    if (mode & u32::from(libc::S_IFMT)) != u32::from(libc::S_IFDIR) {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "{} is not a directory",
            path.display()
        )));
    }
    if st.st_uid != expected_uid {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "{} uid {} != expected {}",
            path.display(),
            st.st_uid,
            expected_uid
        )));
    }
    if let Some(gid) = expected_gid {
        if st.st_gid != gid {
            return Err(SantaError::InvalidOwnershipOrMode(format!(
                "{} gid {} != expected {}",
                path.display(),
                st.st_gid,
                gid
            )));
        }
    }
    let perm = mode & 0o7777;
    if perm != expected_mode {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "{} mode {:04o} != expected {:04o}",
            path.display(),
            perm,
            expected_mode
        )));
    }
    let canonical = fs::canonicalize(path)?;
    if canonical != path {
        return Err(SantaError::SymlinkNotAllowed(format!(
            "{} resolved to {}",
            path.display(),
            canonical.display()
        )));
    }
    Ok(())
}

/// Snapshot of kernel inode/timestamp identity used to detect TOCTOU file
/// swaps during signature verification or atomic bundle exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileFingerprint {
    pub dev: i32,
    pub ino: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: i64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

impl FileFingerprint {
    /// Build a fingerprint from an already-validated `libc::stat` of a regular
    /// file (rejecting non-regular files and setuid/setgid bits).
    pub fn from_regular_stat(st: &libc::stat, path: &Path) -> Result<Self, SantaError> {
        let mode = u32::from(st.st_mode);
        if (mode & u32::from(libc::S_IFMT)) != u32::from(libc::S_IFREG) {
            return Err(SantaError::InvalidOwnershipOrMode(format!(
                "拒绝非普通文件: {}",
                path.display()
            )));
        }
        if (mode & 0o6000) != 0 {
            return Err(SantaError::InvalidOwnershipOrMode(format!(
                "拒绝具有 setuid/setgid 特殊权限的文件: {}",
                path.display()
            )));
        }
        Ok(Self {
            dev: st.st_dev,
            ino: st.st_ino,
            mode,
            uid: st.st_uid,
            gid: st.st_gid,
            size: st.st_size,
            mtime_sec: st.st_mtime,
            mtime_nsec: st.st_mtime_nsec,
            ctime_sec: st.st_ctime,
            ctime_nsec: st.st_ctime_nsec,
        })
    }

    /// Open `path` with `O_NOFOLLOW | O_NOFOLLOW_ANY` and capture a regular-file
    /// fingerprint.
    pub fn capture_nofollow(path: &Path) -> Result<Self, SantaError> {
        let fd = open_nofollow_fd(path, false)?;
        let st = fstat_fd(fd.as_raw_fd(), path)?;
        Self::from_regular_stat(&st, path)
    }
}

/// Generate `bytes * 2` lowercase hex characters using macOS CSPRNG
/// (`libc::arc4random_buf`).
fn random_hex(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    // SAFETY: `raw` is a valid writable buffer of length `bytes`; macOS
    // `arc4random_buf` is infallible and requires no initialization.
    unsafe {
        libc::arc4random_buf(raw.as_mut_ptr().cast::<libc::c_void>(), raw.len());
    }
    hex_encode(&raw)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Return `true` iff `s` is a canonical 64-character lowercase hexadecimal
/// SHA-256 string (`^[0-9a-f]{64}$`).
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Compute lowercase hex SHA-256 of a regular file opened with
/// `O_NOFOLLOW | O_NOFOLLOW_ANY`.
pub fn sha256_file(path: &Path) -> Result<String, SantaError> {
    let fd = open_nofollow_fd(path, false)?;
    let st = fstat_fd(fd.as_raw_fd(), path)?;
    FileFingerprint::from_regular_stat(&st, path)?;
    let mut file = File::from(fd);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

/// Atomically exchange two filesystem entries on Darwin via
/// `renamex_np(left, right, RENAME_SWAP)`.
pub fn atomic_swap(left: &Path, right: &Path) -> Result<(), SantaError> {
    let c_left = validate_absolute_path_syntax(left)?;
    let c_right = validate_absolute_path_syntax(right)?;
    // SAFETY: Both C strings are valid NUL-terminated paths.
    let rc = unsafe { renamex_np(c_left.as_ptr(), c_right.as_ptr(), RENAME_SWAP) };
    if rc != 0 {
        return Err(SantaError::Io(format!(
            "renamex_np(RENAME_SWAP, {}, {}) failed: {}",
            left.display(),
            right.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Atomically rename `src` to `dst` failing with `EEXIST` if `dst` already
/// exists (`renamex_np(src, dst, RENAME_EXCL)`).
pub fn atomic_rename_excl(src: &Path, dst: &Path) -> Result<(), SantaError> {
    let c_src = validate_absolute_path_syntax(src)?;
    let c_dst = validate_absolute_path_syntax(dst)?;
    // SAFETY: Both C strings are valid NUL-terminated paths.
    let rc = unsafe { renamex_np(c_src.as_ptr(), c_dst.as_ptr(), RENAME_EXCL) };
    if rc != 0 {
        return Err(SantaError::Io(format!(
            "renamex_np(RENAME_EXCL, {}, {}) failed: {}",
            src.display(),
            dst.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Private `0o700` temporary directory created via CSPRNG naming and
/// `mkdir(0o700)` (`EEXIST` retry loop), automatically removed on `Drop`.
struct SecureTempDir {
    path: PathBuf,
    keep: bool,
}

impl SecureTempDir {
    fn create_in(parent: &Path, prefix: &str) -> Result<Self, SantaError> {
        validate_absolute_path_syntax(parent)?;
        for _ in 0..32 {
            let candidate = parent.join(format!("{prefix}{}", random_hex(12)));
            let c_path = path_to_cstring(&candidate)?;
            // SAFETY: `c_path` is a valid NUL-terminated path; mode `0o700`
            // restricts visibility strictly to the creating user (root in prod).
            let rc = unsafe { libc::mkdir(c_path.as_ptr(), 0o700) };
            if rc == 0 {
                // Ensure umask did not loosen or tighten unexpectedly.
                let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700));
                return Ok(Self {
                    path: candidate,
                    keep: false,
                });
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EEXIST) {
                continue;
            }
            return Err(SantaError::Io(format!(
                "mkdir {}: {}",
                candidate.display(),
                err
            )));
        }
        Err(SantaError::Io(format!(
            "failed to allocate unique temporary directory under {}",
            parent.display()
        )))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SecureTempDir {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Captured output of a clean-environment child command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.exit_code == Some(0)
    }

    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < limit {
                    let take = n.min(limit - out.len());
                    out.extend_from_slice(&chunk[..take]);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

/// Run an executable with a completely sanitized environment (`env_clear()`,
/// fixed `PATH`/`HOME`/`LC_ALL`, zero `DYLD_*`), bounded output capture, and a
/// `CLOCK_MONOTONIC` deadline.
fn run_clean_command_with_timeout(
    program: &Path,
    args: &[&OsStr],
    timeout_ns: MonotonicNs,
) -> Result<CommandOutput, SantaError> {
    validate_absolute_path_syntax(program)?;
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", CLEAN_ENV_PATH)
        .env("HOME", CLEAN_ENV_HOME)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for arg in args {
        cmd.arg(arg);
    }

    let mut child = cmd.spawn().map_err(|e| {
        SantaError::CommandFailed(format!("failed to spawn {}: {e}", program.display()))
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        stdout_pipe
            .map(|r| read_bounded(r, MAX_CMD_OUTPUT_BYTES))
            .unwrap_or_default()
    });
    let err_handle = thread::spawn(move || {
        stderr_pipe
            .map(|r| read_bounded(r, MAX_CMD_OUTPUT_BYTES))
            .unwrap_or_default()
    });

    let deadline_ns = monotonic_now_ns().saturating_add(timeout_ns);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if monotonic_now_ns() >= deadline_ns {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(SantaError::CommandTimedOut(format!(
                        "{} exceeded {} ms",
                        program.display(),
                        timeout_ns / NS_PER_MS
                    )));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(SantaError::CommandFailed(format!(
                    "wait {} failed: {err}",
                    program.display()
                )));
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok(CommandOutput {
        exit_code: status.code(),
        stdout,
        stderr,
    })
}

// ---------------------------------------------------------------------------
// macOS `codesign` Metadata Parsing & Verification
// ---------------------------------------------------------------------------

/// Parsed fields from `/usr/bin/codesign -dv --verbose=4`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodesignMetadata {
    pub identifier: String,
    pub team_id: String,
    pub cdhash: Option<String>,
}

/// Cryptographically verified code-signature summary returned by
/// [`validate_santactl`] and [`verify_anthropic_binary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCodeSignature {
    pub path: PathBuf,
    pub team_id: String,
    pub identifier: String,
    pub cdhash: Option<String>,
}

/// Parse `Identifier=`, `TeamIdentifier=`, and optional `CDHash=` lines from
/// `codesign -dv --verbose=4` stderr output.
///
/// Fails closed if `Identifier` or `TeamIdentifier` is missing, empty,
/// `"not set"`, or appears more than once.
pub fn parse_codesign_metadata(stderr: &str) -> Result<CodesignMetadata, SantaError> {
    let mut identifier: Option<String> = None;
    let mut team_id: Option<String> = None;
    let mut cdhash: Option<String> = None;

    for raw_line in stderr.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(val) = line.strip_prefix("Identifier=") {
            if identifier.is_some() {
                return Err(SantaError::CodeSignFailed(
                    "duplicate Identifier line in codesign output".to_owned(),
                ));
            }
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return Err(SantaError::CodeSignFailed(
                    "empty Identifier in codesign output".to_owned(),
                ));
            }
            identifier = Some(trimmed.to_owned());
        } else if let Some(val) = line.strip_prefix("TeamIdentifier=") {
            if team_id.is_some() {
                return Err(SantaError::CodeSignFailed(
                    "duplicate TeamIdentifier line in codesign output".to_owned(),
                ));
            }
            let trimmed = val.trim();
            if trimmed.is_empty() || trimmed == "not set" {
                return Err(SantaError::CodeSignFailed(format!(
                    "missing or unset TeamIdentifier ({trimmed:?})"
                )));
            }
            team_id = Some(trimmed.to_owned());
        } else if let Some(val) = line.strip_prefix("CDHash=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() && cdhash.is_none() {
                cdhash = Some(trimmed.to_owned());
            }
        }
    }

    let identifier = identifier.ok_or_else(|| {
        SantaError::CodeSignFailed("Identifier field missing from codesign output".to_owned())
    })?;
    let team_id = team_id.ok_or_else(|| {
        SantaError::CodeSignFailed("TeamIdentifier field missing from codesign output".to_owned())
    })?;

    Ok(CodesignMetadata {
        identifier,
        team_id,
        cdhash,
    })
}

fn codesign_requirement(team_id: &str, identifier: &str) -> String {
    format!(
        "anchor apple generic and certificate leaf[subject.OU] = \"{team_id}\" and identifier \"{identifier}\""
    )
}

/// Inspect raw `libc::stat` metadata for a `santactl` executable:
/// regular file, non-setuid/setgid, root-owned (`uid == 0`), non-writable by
/// group/others (`mode & 0o022 == 0`), and owner-executable (`mode & 0o100 != 0`).
pub fn validate_santactl_file_stat(st: &libc::stat, path: &Path) -> Result<FileFingerprint, SantaError> {
    let fp = FileFingerprint::from_regular_stat(st, path)?;
    if st.st_uid != 0 {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "santactl {} must be root-owned (uid={})",
            path.display(),
            st.st_uid
        )));
    }
    if (fp.mode & 0o022) != 0 {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "santactl {} must not be group/other writable (mode={:04o})",
            path.display(),
            fp.mode & 0o7777
        )));
    }
    if (fp.mode & 0o100) == 0 {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "santactl {} is not owner-executable (mode={:04o})",
            path.display(),
            fp.mode & 0o7777
        )));
    }
    Ok(fp)
}

/// Inspect raw `libc::stat` metadata for one of `santactl`'s 3 enclosing bundle
/// parent directories (`MacOS`, `Contents`, `Santa.app`): directory, root-owned,
/// non-writable by group/others (`mode & 0o022 == 0`).
pub fn validate_root_non_writable_dir_stat(st: &libc::stat, path: &Path) -> Result<(), SantaError> {
    let mode = u32::from(st.st_mode);
    if (mode & u32::from(libc::S_IFMT)) != u32::from(libc::S_IFDIR) {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "Santa 父目录不是目录: {}",
            path.display()
        )));
    }
    if st.st_uid != 0 {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "Santa 安装目录必须归 root 所有: {} (uid={})",
            path.display(),
            st.st_uid
        )));
    }
    if (mode & 0o022) != 0 {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "Santa 安装目录不可对组或其他用户可写: {} (mode={:04o})",
            path.display(),
            mode & 0o7777
        )));
    }
    Ok(())
}

/// Validate `santactl` at `path`:
/// 1. Opens with `O_NOFOLLOW | O_NOFOLLOW_ANY` (rejecting direct or ancestor symlinks).
/// 2. Verifies regular file, root-owned (`uid == 0`), non-setuid/setgid,
///    non-writable by group/others (`mode & 0o022 == 0`), owner-executable.
/// 3. Verifies the 3 immediate parent directories (`MacOS`, `Contents`, `Santa.app`,
///    mirroring `santa_policy.py::validate_tool` while allowing macOS `/Applications`
///    `0775 root:admin`) are root-owned, non-symlink, and non-writable by group/others.
/// 4. Runs `/usr/bin/codesign --verify --deep --strict -R=<req>` pinning
///    `TeamIdentifier=ZMCG7MLDV9` and `identifier "com.northpolesec.santa.ctl"`,
///    and cross-checks `codesign -dv --verbose=4` metadata.
/// 5. Re-checks file fingerprint post-verification to prevent TOCTOU swaps.
pub fn validate_santactl(path: &Path) -> Result<VerifiedCodeSignature, SantaError> {
    validate_santactl_with_codesign(path, run_codesign_verify_and_inspect)
}

fn run_codesign_verify_and_inspect(
    path: &Path,
    deep: bool,
    requirement: &str,
    timeout_ns: MonotonicNs,
) -> Result<CodesignMetadata, SantaError> {
    let codesign = Path::new(CODESIGN_PATH);
    let req_arg = format!("-R={requirement}");
    let mut verify_args: Vec<&OsStr> = vec![OsStr::new("--verify")];
    if deep {
        verify_args.push(OsStr::new("--deep"));
    }
    verify_args.push(OsStr::new("--strict"));
    verify_args.push(OsStr::new(&req_arg));
    verify_args.push(OsStr::new("--"));
    verify_args.push(path.as_os_str());

    let verify_out = run_clean_command_with_timeout(codesign, &verify_args, timeout_ns)?;
    if !verify_out.success() {
        let detail = verify_out.stderr_lossy();
        let brief = detail.trim();
        return Err(SantaError::CodeSignFailed(if brief.is_empty() {
            format!(
                "codesign --verify rejected {} (rc={:?})",
                path.display(),
                verify_out.exit_code
            )
        } else {
            format!("codesign --verify rejected {}: {}", path.display(), brief)
        }));
    }

    let inspect_args: [&OsStr; 4] = [
        OsStr::new("-dv"),
        OsStr::new("--verbose=4"),
        OsStr::new("--"),
        path.as_os_str(),
    ];
    let inspect_out = run_clean_command_with_timeout(codesign, &inspect_args, timeout_ns)?;
    if !inspect_out.success() {
        return Err(SantaError::CodeSignFailed(format!(
            "codesign -dv failed on {} (rc={:?})",
            path.display(),
            inspect_out.exit_code
        )));
    }
    parse_codesign_metadata(&inspect_out.stderr_lossy())
}

fn run_codesign_inspect_only(
    path: &Path,
    timeout_ns: MonotonicNs,
) -> Result<CodesignMetadata, SantaError> {
    let codesign = Path::new(CODESIGN_PATH);
    let inspect_args: [&OsStr; 4] = [
        OsStr::new("-dv"),
        OsStr::new("--verbose=4"),
        OsStr::new("--"),
        path.as_os_str(),
    ];
    let inspect_out = run_clean_command_with_timeout(codesign, &inspect_args, timeout_ns)?;
    if !inspect_out.success() {
        let detail = inspect_out.stderr_lossy();
        let brief = detail.trim();
        return Err(SantaError::CodeSignFailed(if brief.is_empty() {
            format!(
                "codesign -dv failed on {} (rc={:?})",
                path.display(),
                inspect_out.exit_code
            )
        } else {
            format!("codesign -dv failed on {}: {}", path.display(), brief)
        }));
    }
    parse_codesign_metadata(&inspect_out.stderr_lossy())
}

/// Maximum accepted size of `santactl` Mach-O executable when staging (64 MiB).
const MAX_SANTACTL_BINARY_BYTES: usize = 64 * 1024 * 1024;

/// Root-only staged copy of `santactl` residing inside a `0700` temp directory
/// under `/private/var/root` (`0500 root:wheel`), cryptographically verified
/// via `codesign --verify --strict -R=<ZMCG7MLDV9+com.northpolesec.santa.ctl>`
/// AFTER staging from an open `O_NOFOLLOW_ANY` FD so an unprivileged `admin`
/// user renaming `/Applications/Santa.app` can NEVER win a validate-then-exec
/// LPE race.
pub struct StagedSantactl {
    _dir: SecureTempDir,
    staged_path: PathBuf,
    verified: VerifiedCodeSignature,
}

impl StagedSantactl {
    pub fn path(&self) -> &Path {
        &self.staged_path
    }

    pub fn verified(&self) -> &VerifiedCodeSignature {
        &self.verified
    }
}

fn stage_fd_into_dir(
    src_fd: OwnedFd,
    dst_dir: &Path,
    dst_name: &str,
    max_bytes: usize,
) -> Result<PathBuf, SantaError> {
    let dst_dir_fd = open_nofollow_fd(dst_dir, true)?;
    let c_name = CString::new(dst_name)
        .map_err(|_| SantaError::InvalidPath("invalid staged filename".to_owned()))?;
    let staged_path = dst_dir.join(dst_name);

    // Prefer atomic APFS copy-on-write clone directly from the open source FD
    // (`CLONE_NOOWNERCOPY` so staged file is owned by our euid, never attacker).
    // SAFETY: `src_fd` and `dst_dir_fd` are valid FDs; `c_name` is a single component.
    let clone_rc = unsafe {
        fclonefileat(
            src_fd.as_raw_fd(),
            dst_dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            CLONE_NOOWNERCOPY,
        )
    };
    if clone_rc != 0 {
        // Fallback: stream exact bytes from the ALREADY-OPEN `src_fd` into a new
        // exclusive file (`O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, `0o700`).
        // SAFETY: `dst_dir_fd` is valid; `c_name` is a single component.
        let raw_dst = unsafe {
            libc::openat(
                dst_dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o700 as libc::c_uint,
            )
        };
        if raw_dst < 0 {
            return Err(SantaError::Io(format!(
                "openat staged {}: {}",
                staged_path.display(),
                io::Error::last_os_error()
            )));
        }
        // SAFETY: Newly opened unique FD.
        let mut dst_file = File::from(unsafe { OwnedFd::from_raw_fd(raw_dst) });
        let mut src_file = File::from(src_fd);
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0usize;
        loop {
            let n = match src_file.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(SantaError::Io(format!("read source santactl failed: {e}"))),
            };
            if n == 0 {
                break;
            }
            total = total.saturating_add(n);
            if total > max_bytes {
                return Err(SantaError::InvalidOwnershipOrMode(format!(
                    "santactl binary exceeds {max_bytes} byte staging cap"
                )));
            }
            dst_file
                .write_all(&buf[..n])
                .map_err(|e| SantaError::Io(format!("write staged santactl failed: {e}")))?;
        }
        dst_file.sync_all()?;
    } else {
        drop(src_fd);
    }

    // Lock down permissions on the staged binary (`0o500`, `root:wheel` when root).
    let staged_fd = open_nofollow_fd(&staged_path, false)?;
    // SAFETY: `geteuid` is read-only; `fchown`/`fchmod`/`fsync` operate on valid `staged_fd`.
    unsafe {
        if libc::geteuid() == 0 && libc::fchown(staged_fd.as_raw_fd(), 0, 0) != 0 {
            return Err(SantaError::Io(format!(
                "fchown staged santactl failed: {}",
                io::Error::last_os_error()
            )));
        }
        if libc::fchmod(staged_fd.as_raw_fd(), 0o500) != 0 {
            return Err(SantaError::Io(format!(
                "fchmod(0500) staged santactl failed: {}",
                io::Error::last_os_error()
            )));
        }
        let _ = libc::fsync(staged_fd.as_raw_fd());
    }
    Ok(staged_path)
}

/// Stage `santactl` from an open `O_NOFOLLOW_ANY` FD into a `0700` root-only
/// staging directory under `/private/var/root`, run `codesign --verify --strict`
/// on that root-only copy (pinning `ZMCG7MLDV9` + `com.northpolesec.santa.ctl`),
/// and return the tamper-proof [`StagedSantactl`] handle for execution.
pub fn stage_and_validate_santactl(path: &Path) -> Result<StagedSantactl, SantaError> {
    stage_and_validate_santactl_with(
        path,
        Path::new("/private/var/root"),
        true,
        run_codesign_verify_and_inspect,
    )
}

fn stage_and_validate_santactl_with<F>(
    path: &Path,
    stage_base: &Path,
    require_root_source: bool,
    codesign_fn: F,
) -> Result<StagedSantactl, SantaError>
where
    F: FnOnce(&Path, bool, &str, MonotonicNs) -> Result<CodesignMetadata, SantaError>,
{
    let fd = open_nofollow_fd(path, false)?;
    let st = fstat_fd(fd.as_raw_fd(), path)?;
    if require_root_source {
        let _ = validate_santactl_file_stat(&st, path)?;
    } else {
        let _ = FileFingerprint::from_regular_stat(&st, path)?;
    }
    let size = usize::try_from(st.st_size).unwrap_or(usize::MAX);
    if size == 0 || size > MAX_SANTACTL_BINARY_BYTES {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "santactl size {} outside 1..={MAX_SANTACTL_BINARY_BYTES}",
            st.st_size
        )));
    }

    let canonical = fs::canonicalize(path)?;
    if canonical != path {
        return Err(SantaError::SymlinkNotAllowed(format!(
            "{} resolved to {}",
            path.display(),
            canonical.display()
        )));
    }

    if require_root_source {
        // Check enclosing parent directories (MacOS, Contents, Santa.app).
        for ancestor in path.ancestors().skip(1).take(3) {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            let dir_fd = open_nofollow_fd(ancestor, true)?;
            let dir_st = fstat_fd(dir_fd.as_raw_fd(), ancestor)?;
            validate_root_non_writable_dir_stat(&dir_st, ancestor)?;
        }
    }

    // Clone/copy directly from the ALREADY-OPEN `fd` into root-only staging dir.
    let temp = SecureTempDir::create_in(stage_base, ".cm-santactl-")?;
    let staged_path = stage_fd_into_dir(fd, temp.path(), "santactl", MAX_SANTACTL_BINARY_BYTES)?;

    // Verify cryptographic signature strictly on the root-only staged copy!
    let req = codesign_requirement(SANTA_TEAM, SANTA_CTL_IDENTIFIER);
    let meta = codesign_fn(&staged_path, false, &req, SANTACTL_TIMEOUT_NS)?;
    if meta.team_id != SANTA_TEAM {
        return Err(SantaError::UntrustedTeam {
            expected: SANTA_TEAM,
            observed: meta.team_id,
        });
    }
    if meta.identifier != SANTA_CTL_IDENTIFIER {
        return Err(SantaError::CodeSignFailed(format!(
            "unexpected santactl identifier: {} (expected {})",
            meta.identifier, SANTA_CTL_IDENTIFIER
        )));
    }

    let verified = VerifiedCodeSignature {
        path: staged_path.clone(),
        team_id: meta.team_id,
        identifier: meta.identifier,
        cdhash: meta.cdhash,
    };
    Ok(StagedSantactl {
        _dir: temp,
        staged_path,
        verified,
    })
}

fn validate_santactl_with_codesign<F>(
    path: &Path,
    codesign_fn: F,
) -> Result<VerifiedCodeSignature, SantaError>
where
    F: FnOnce(&Path, bool, &str, MonotonicNs) -> Result<CodesignMetadata, SantaError>,
{
    let fd = open_nofollow_fd(path, false)?;
    let st = fstat_fd(fd.as_raw_fd(), path)?;
    let before = validate_santactl_file_stat(&st, path)?;
    drop(fd);

    let canonical = fs::canonicalize(path)?;
    if canonical != path {
        return Err(SantaError::SymlinkNotAllowed(format!(
            "{} resolved to {}",
            path.display(),
            canonical.display()
        )));
    }

    // Check up to 3 enclosing parent directories (MacOS, Contents, Santa.app),
    // matching `Sources/santa_policy.py::validate_tool`.
    for ancestor in path.ancestors().skip(1).take(3) {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        let dir_fd = open_nofollow_fd(ancestor, true)?;
        let dir_st = fstat_fd(dir_fd.as_raw_fd(), ancestor)?;
        validate_root_non_writable_dir_stat(&dir_st, ancestor)?;
    }

    let req = codesign_requirement(SANTA_TEAM, SANTA_CTL_IDENTIFIER);
    let meta = codesign_fn(path, true, &req, SANTACTL_TIMEOUT_NS)?;
    if meta.team_id != SANTA_TEAM {
        return Err(SantaError::UntrustedTeam {
            expected: SANTA_TEAM,
            observed: meta.team_id,
        });
    }
    if meta.identifier != SANTA_CTL_IDENTIFIER {
        return Err(SantaError::CodeSignFailed(format!(
            "unexpected santactl identifier: {} (expected {})",
            meta.identifier, SANTA_CTL_IDENTIFIER
        )));
    }

    // Re-check file fingerprint after codesign to block TOCTOU swaps.
    let after_fd = open_nofollow_fd(path, false)?;
    let after_st = fstat_fd(after_fd.as_raw_fd(), path)?;
    let after = validate_santactl_file_stat(&after_st, path)?;
    if after != before {
        return Err(SantaError::FingerprintChanged(path.display().to_string()));
    }

    Ok(VerifiedCodeSignature {
        path: path.to_path_buf(),
        team_id: meta.team_id,
        identifier: meta.identifier,
        cdhash: meta.cdhash,
    })
}

/// Validate an Anthropic Claude executable or `.app` bundle at `path`:
/// 1. Opens with `O_NOFOLLOW | O_NOFOLLOW_ANY` (rejecting symlink redirections
///    and setuid/setgid executables).
/// 2. Extracts `TeamIdentifier` and `Identifier` via `/usr/bin/codesign -dv --verbose=4`,
///    verifying `TeamIdentifier == "Q6L2SF6YDW"` and `Identifier` is in the
///    exact 14-item `CLAUDE_SIGNING_IDENTITIES` allowlist (and `cm_claude_identity`).
/// 3. Cryptographically validates via `/usr/bin/codesign --verify --strict`
///    (plus `--deep` for `.app` bundles / Claude Desktop) with `-R=` pinning
///    `anchor apple generic`, `certificate leaf[subject.OU] = "Q6L2SF6YDW"`,
///    and the pinned `identifier`.
/// 4. For regular files, re-verifies `FileFingerprint` after `codesign` to
///    reject mid-check replacement.
pub fn verify_anthropic_binary(path: &Path) -> Result<VerifiedCodeSignature, SantaError> {
    verify_anthropic_binary_impl(
        path,
        None,
        run_codesign_inspect_only,
        run_codesign_verify_and_inspect,
    )
}

/// Same as [`verify_anthropic_binary`], additionally requiring the verified
/// signing identifier to equal `expected_identifier` (which itself must be in
/// the 14-item allowlist).
pub fn verify_anthropic_binary_with_expected(
    path: &Path,
    expected_identifier: &str,
) -> Result<VerifiedCodeSignature, SantaError> {
    let pinned = pinned_claude_identifier(expected_identifier)
        .ok_or_else(|| SantaError::DisallowedIdentifier(expected_identifier.to_owned()))?;
    verify_anthropic_binary_impl(
        path,
        Some(pinned),
        run_codesign_inspect_only,
        run_codesign_verify_and_inspect,
    )
}

/// Structural fingerprint of an `.app` bundle (directory metadata plus regular-file
/// fingerprints of `Info.plist`, `CodeResources`, `Contents/MacOS/*`, and
/// `Contents/Resources/app.asar`) used to detect mid-verification tampering of
/// bundle resources/frameworks in user-writable directories.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BundleFingerprint {
    entries: Vec<(String, (i32, u64, u32, i64, i64, i64, i64, i64))>,
}

fn capture_bundle_fingerprint(app: &Path) -> Result<BundleFingerprint, SantaError> {
    let mut entries = Vec::new();
    let record_stat = |label: String, st: &libc::stat, out: &mut Vec<_>| {
        out.push((
            label,
            (
                st.st_dev,
                st.st_ino,
                u32::from(st.st_mode),
                st.st_size,
                st.st_mtime,
                st.st_mtime_nsec,
                st.st_ctime,
                st.st_ctime_nsec,
            ),
        ));
    };

    // Fingerprint key bundle directories without following symlinks.
    for rel in [
        "",
        "Contents",
        "Contents/MacOS",
        "Contents/Resources",
        "Contents/Frameworks",
        "Contents/_CodeSignature",
    ] {
        let p = if rel.is_empty() {
            app.to_path_buf()
        } else {
            app.join(rel)
        };
        match open_nofollow_fd(&p, true) {
            Ok(fd) => {
                let st = fstat_fd(fd.as_raw_fd(), &p)?;
                record_stat(format!("dir:{rel}"), &st, &mut entries);
            }
            Err(SantaError::Io(_)) if !rel.is_empty() => {}
            Err(e) => return Err(e),
        }
    }

    // Fingerprint critical sealed bundle files (`Info.plist`, `CodeResources`, `app.asar`).
    for rel in [
        "Contents/Info.plist",
        "Contents/_CodeSignature/CodeResources",
        "Contents/Resources/app.asar",
    ] {
        let p = app.join(rel);
        match open_nofollow_fd(&p, false) {
            Ok(fd) => {
                let st = fstat_fd(fd.as_raw_fd(), &p)?;
                let _ = FileFingerprint::from_regular_stat(&st, &p)?;
                record_stat(format!("file:{rel}"), &st, &mut entries);
            }
            Err(SantaError::Io(_)) => {}
            Err(e) => return Err(e),
        }
    }

    // Fingerprint every executable entry under `Contents/MacOS/`.
    let macos_dir = app.join("Contents/MacOS");
    if let Ok(read_dir) = fs::read_dir(&macos_dir) {
        let mut names: Vec<String> = Vec::new();
        for ent in read_dir.flatten() {
            if let Some(name) = ent.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        names.sort();
        for name in names {
            let p = macos_dir.join(&name);
            let fd = open_nofollow_fd(&p, false)?;
            let st = fstat_fd(fd.as_raw_fd(), &p)?;
            let _ = FileFingerprint::from_regular_stat(&st, &p)?;
            record_stat(format!("macos:{name}"), &st, &mut entries);
        }
    }

    Ok(BundleFingerprint { entries })
}

fn verify_anthropic_binary_impl<FI, FV>(
    path: &Path,
    expected_identifier: Option<&'static str>,
    inspect_fn: FI,
    verify_fn: FV,
) -> Result<VerifiedCodeSignature, SantaError>
where
    FI: FnOnce(&Path, MonotonicNs) -> Result<CodesignMetadata, SantaError>,
    FV: FnOnce(&Path, bool, &str, MonotonicNs) -> Result<CodesignMetadata, SantaError>,
{
    let fd = open_nofollow_fd(path, false)?;
    let st = fstat_fd(fd.as_raw_fd(), path)?;
    let ftype = u32::from(st.st_mode) & u32::from(libc::S_IFMT);
    let (is_bundle, before_fp, before_bundle_fp) = if ftype == u32::from(libc::S_IFREG) {
        (false, Some(FileFingerprint::from_regular_stat(&st, path)?), None)
    } else if ftype == u32::from(libc::S_IFDIR) {
        if path.extension() != Some(OsStr::new("app")) {
            return Err(SantaError::InvalidPath(format!(
                "directory target must be a .app bundle: {}",
                path.display()
            )));
        }
        drop(fd);
        let bfp = capture_bundle_fingerprint(path)?;
        (true, None, Some(bfp))
    } else {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "unsupported file type for Anthropic verification: {}",
            path.display()
        )));
    };

    let canonical = fs::canonicalize(path)?;
    if canonical != path {
        return Err(SantaError::SymlinkNotAllowed(format!(
            "{} resolved to {}",
            path.display(),
            canonical.display()
        )));
    }

    let pinned_id: &'static str = if let Some(exp) = expected_identifier {
        exp
    } else {
        let prelim = inspect_fn(path, ANTHROPIC_CODESIGN_TIMEOUT_NS)?;
        if prelim.team_id != ANTHROPIC_TEAM {
            return Err(SantaError::UntrustedTeam {
                expected: ANTHROPIC_TEAM,
                observed: prelim.team_id,
            });
        }
        let Some(pinned) = pinned_claude_identifier(&prelim.identifier) else {
            return Err(SantaError::DisallowedIdentifier(prelim.identifier));
        };
        if !is_allowed_anthropic_identity(&prelim.team_id, pinned) {
            return Err(SantaError::DisallowedIdentifier(prelim.identifier));
        }
        pinned
    };

    let deep = is_bundle || pinned_id == CLAUDE_DESKTOP_IDENTIFIER;
    let req = codesign_requirement(ANTHROPIC_TEAM, pinned_id);
    let verified = verify_fn(path, deep, &req, ANTHROPIC_CODESIGN_TIMEOUT_NS)?;
    if verified.team_id != ANTHROPIC_TEAM {
        return Err(SantaError::UntrustedTeam {
            expected: ANTHROPIC_TEAM,
            observed: verified.team_id,
        });
    }
    if verified.identifier != pinned_id || !is_allowed_anthropic_identity(&verified.team_id, &verified.identifier) {
        return Err(SantaError::DisallowedIdentifier(verified.identifier));
    }

    if let Some(before) = before_fp {
        let after = FileFingerprint::capture_nofollow(path)?;
        if after != before {
            return Err(SantaError::FingerprintChanged(path.display().to_string()));
        }
    }
    if let Some(before_bundle) = before_bundle_fp {
        let after_bundle = capture_bundle_fingerprint(path)?;
        if after_bundle != before_bundle {
            return Err(SantaError::FingerprintChanged(path.display().to_string()));
        }
    }

    Ok(VerifiedCodeSignature {
        path: path.to_path_buf(),
        team_id: verified.team_id,
        identifier: verified.identifier,
        cdhash: verified.cdhash,
    })
}

/// Stage and cryptographically verify `Claude.app` inside the root-owned Santa
/// protected directory `/private/var/ClashMonitor-<uid>/Claude.app` (`0770 root:60000+uid`)
/// matching `Sources/claude_runtime.py::stage_desktop`.
///
/// Cloning and running `codesign --verify --deep --strict` inside the protected
/// root ensures ordinary unprivileged processes (`uid:staff`) cannot tamper with
/// `Contents/Resources/app.asar` or `Contents/Frameworks/` between verification
/// and `execve`.
pub fn stage_verified_desktop_bundle(
    uid: u32,
    source_binary: Option<&Path>,
) -> Result<PathBuf, SantaError> {
    let root_dir = santa_root(uid)?;
    validate_root_dir(uid)?;
    stage_verified_desktop_bundle_in(&root_dir, source_binary, verify_desktop_binary)
}

fn stage_verified_desktop_bundle_in<F>(
    root_dir: &Path,
    source_binary: Option<&Path>,
    verify_fn: F,
) -> Result<PathBuf, SantaError>
where
    F: Fn(&Path) -> Result<VerifiedCodeSignature, SantaError>,
{
    let dest_main = root_dir.join(DESKTOP_MAIN_REL);

    // Acquire exclusive non-blocking lock on `<root_dir>/.desktop-lock`.
    let lock_path = root_dir.join(".desktop-lock");
    let c_lock = validate_absolute_path_syntax(&lock_path)?;
    // SAFETY: Single validated path; `O_NOFOLLOW | O_CLOEXEC`.
    let raw_lock = unsafe {
        libc::open(
            c_lock.as_ptr(),
            libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_lock < 0 {
        return Err(SantaError::Io(format!(
            "open .desktop-lock failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: Newly opened unique FD.
    let lock_fd = unsafe { OwnedFd::from_raw_fd(raw_lock) };
    if unsafe { libc::flock(lock_fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(SantaError::Io(format!(
            "flock .desktop-lock failed: {}",
            io::Error::last_os_error()
        )));
    }

    let Some(src_bin) = source_binary else {
        verify_fn(&dest_main)?;
        return Ok(dest_main);
    };

    // If caller already points at the protected staged copy, verify it in place.
    if src_bin == dest_main {
        verify_fn(&dest_main)?;
        return Ok(dest_main);
    }

    // Verify source before cloning, then clone via `/bin/cp -cRP` into protected staging
    // directory and re-verify INSIDE protected storage before atomic swap/install.
    verify_fn(src_bin)?;
    let src_app = desktop_app_from_main(src_bin)?;
    clone_verified_app_into_root(root_dir, src_app, verify_fn)
}

fn desktop_app_from_main(binary: &Path) -> Result<&Path, SantaError> {
    let app = binary
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or_else(|| SantaError::InvalidPath("Claude Desktop 主程序路径异常".to_owned()))?;
    let expected = app
        .parent()
        .ok_or_else(|| SantaError::InvalidPath("Claude Desktop 主程序路径异常".to_owned()))?
        .join(DESKTOP_MAIN_REL);
    if binary != expected {
        return Err(SantaError::InvalidPath(format!(
            "Claude Desktop 主程序路径异常: {}",
            binary.display()
        )));
    }
    Ok(app)
}

fn clone_verified_app_into_root<F>(
    root_dir: &Path,
    src_app: &Path,
    verify_fn: F,
) -> Result<PathBuf, SantaError>
where
    F: Fn(&Path) -> Result<VerifiedCodeSignature, SantaError>,
{
    let dest_app = root_dir.join("Claude.app");
    let dest_main = root_dir.join(DESKTOP_MAIN_REL);
    let stage_dir = SecureTempDir::create_in(root_dir, ".cm-desktop-stage-")?;
    let staged_app = stage_dir.path().join("Claude.app");
    let staged_main = stage_dir.path().join(DESKTOP_MAIN_REL);

    let cp_args: [&OsStr; 3] = [
        OsStr::new("-cRP"),
        src_app.as_os_str(),
        staged_app.as_os_str(),
    ];
    let cp_out = run_clean_command_with_timeout(Path::new("/bin/cp"), &cp_args, 25 * NS_PER_SEC)?;
    if !cp_out.success() {
        return Err(SantaError::CommandFailed(format!(
            "克隆 Claude.app 到 Santa 保护目录失败 (rc={:?})",
            cp_out.exit_code
        )));
    }

    // Cryptographically verify the copy INSIDE the root-protected directory!
    verify_fn(&staged_main)?;

    if fs::symlink_metadata(&dest_app).is_ok() {
        let c_from = path_to_cstring(&staged_app)?;
        let c_to = path_to_cstring(&dest_app)?;
        // SAFETY: Atomic swap of verified staged bundle into `<root_dir>/Claude.app`;
        // the displaced previous bundle moves into `stage_dir` and is cleaned up on drop.
        if unsafe { renamex_np(c_from.as_ptr(), c_to.as_ptr(), RENAME_SWAP) } != 0 {
            return Err(SantaError::Io(format!(
                "atomic swap of Claude.app failed: {}",
                io::Error::last_os_error()
            )));
        }
    } else {
        fs::rename(&staged_app, &dest_app)?;
    }

    Ok(dest_main)
}

fn parse_desktop_semver(version: &str) -> Result<(u64, u64, u64), SantaError> {
    let mut parts = version.split('.');
    let Some(a) = parts.next() else {
        return Err(SantaError::InvalidPath("无法确认 Claude Desktop 版本号".to_owned()));
    };
    let Some(b) = parts.next() else {
        return Err(SantaError::InvalidPath("无法确认 Claude Desktop 版本号".to_owned()));
    };
    let Some(c) = parts.next() else {
        return Err(SantaError::InvalidPath("无法确认 Claude Desktop 版本号".to_owned()));
    };
    if parts.next().is_some() {
        return Err(SantaError::InvalidPath("无法确认 Claude Desktop 版本号".to_owned()));
    }
    let parse_part = |part: &str| -> Result<u64, SantaError> {
        if part.is_empty()
            || part.len() > 9
            || !part.bytes().all(|ch| ch.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return Err(SantaError::InvalidPath("无法确认 Claude Desktop 版本号".to_owned()));
        }
        part.parse::<u64>()
            .map_err(|_| SantaError::InvalidPath("无法确认 Claude Desktop 版本号".to_owned()))
    };
    Ok((parse_part(a)?, parse_part(b)?, parse_part(c)?))
}

/// Read and validate `CFBundleShortVersionString` from `<app_dir>/Contents/Info.plist`
/// via `/usr/bin/plutil -convert json -o -`, verifying `CFBundleIdentifier`,
/// `CFBundleExecutable`, no-symlink path invariants, and strict `X.Y.Z` semver.
pub fn read_desktop_bundle_version(app_dir: &Path) -> Result<String, SantaError> {
    validate_absolute_path_syntax(app_dir)?;
    let info = app_dir.join("Contents/Info.plist");
    let fd = open_nofollow_fd(&info, false)?;
    let st = fstat_fd(fd.as_raw_fd(), &info)?;
    let before = FileFingerprint::from_regular_stat(&st, &info)?;
    if st.st_size <= 0 || (st.st_size as u64) > MAX_DESKTOP_INFO_PLIST_BYTES {
        return Err(SantaError::InvalidPath("应用版本信息路径异常".to_owned()));
    }
    let canonical = fs::canonicalize(&info)?;
    if canonical != info {
        return Err(SantaError::SymlinkNotAllowed(info.display().to_string()));
    }

    let plutil_args: [&OsStr; 5] = [
        OsStr::new("-convert"),
        OsStr::new("json"),
        OsStr::new("-o"),
        OsStr::new("-"),
        info.as_os_str(),
    ];
    let out = run_clean_command_with_timeout(
        Path::new(PLUTIL_PATH),
        &plutil_args,
        SANTACTL_TIMEOUT_NS,
    )?;
    if !out.success() {
        return Err(SantaError::CommandFailed(format!(
            "plutil failed for {}: {}",
            info.display(),
            out.stderr_lossy().trim()
        )));
    }

    let after = FileFingerprint::capture_nofollow(&info)?;
    if after != before {
        return Err(SantaError::FingerprintChanged(info.display().to_string()));
    }

    let parsed: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        SantaError::MalformedStatus(format!("invalid Info.plist JSON from plutil: {e}"))
    })?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| SantaError::InvalidPath("Info.plist root must be a dictionary".to_owned()))?;
    let bundle_id = obj
        .get("CFBundleIdentifier")
        .and_then(Value::as_str)
        .unwrap_or("");
    let executable = obj
        .get("CFBundleExecutable")
        .and_then(Value::as_str)
        .unwrap_or("");
    if bundle_id != CLAUDE_DESKTOP_IDENTIFIER || executable != "Claude" {
        return Err(SantaError::InvalidPath("下载的应用不是 Claude Desktop".to_owned()));
    }
    let version = obj
        .get("CFBundleShortVersionString")
        .and_then(Value::as_str)
        .ok_or_else(|| SantaError::InvalidPath("无法确认 Claude Desktop 版本号".to_owned()))?;
    parse_desktop_semver(version)?;
    Ok(version.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DesktopUpdateReceipt {
    version: String,
    sha256: String,
    rollback_from: Option<String>,
}

fn read_desktop_update_receipt(
    updates_dir: &Path,
    slot: &str,
    expected_uid: Option<u32>,
) -> Result<Option<DesktopUpdateReceipt>, SantaError> {
    if !matches!(slot, "current" | "pending" | "previous") {
        return Err(SantaError::InvalidPath(format!("未知的更新位置: {slot}")));
    }
    let slot_dir = updates_dir.join(slot);
    if let Err(err) = fs::symlink_metadata(&slot_dir) {
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(SantaError::Io(format!("{}: {err}", slot_dir.display())));
    }

    let slot_fd = open_nofollow_fd(&slot_dir, true)?;
    let slot_st = fstat_fd(slot_fd.as_raw_fd(), &slot_dir)?;
    let slot_mode = u32::from(slot_st.st_mode);
    if (slot_mode & u32::from(libc::S_IFMT)) != u32::from(libc::S_IFDIR) {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "更新目录含异常路径，未覆盖: {}",
            slot_dir.display()
        )));
    }
    if let Some(uid) = expected_uid {
        if slot_st.st_uid != uid {
            return Err(SantaError::InvalidOwnershipOrMode(format!(
                "更新目录所有者异常: {}",
                slot_dir.display()
            )));
        }
    }
    if (slot_mode & 0o077) != 0 {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "更新目录权限异常: {}",
            slot_dir.display()
        )));
    }

    for entry in fs::read_dir(&slot_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let ftype = entry.file_type()?;
        if (name != OsStr::new("release.json") && name != OsStr::new("Claude.zip"))
            || !ftype.is_file()
        {
            return Err(SantaError::InvalidPath(format!(
                "更新目录含异常路径，未覆盖: {}",
                entry.path().display()
            )));
        }
    }

    let release_path = slot_dir.join("release.json");
    let release_fd = open_nofollow_fd(&release_path, false)?;
    let release_st = fstat_fd(release_fd.as_raw_fd(), &release_path)?;
    FileFingerprint::from_regular_stat(&release_st, &release_path)?;
    if release_st.st_size <= 0 || (release_st.st_size as u64) > MAX_DESKTOP_RELEASE_JSON_BYTES {
        return Err(SantaError::MalformedStatus("更新记录无效，请重新下载".to_owned()));
    }

    let archive_path = slot_dir.join("Claude.zip");
    let archive_fd = open_nofollow_fd(&archive_path, false)?;
    let archive_st = fstat_fd(archive_fd.as_raw_fd(), &archive_path)?;
    FileFingerprint::from_regular_stat(&archive_st, &archive_path)?;
    if archive_st.st_size <= 0 || (archive_st.st_size as u64) > MAX_DESKTOP_ARCHIVE_BYTES {
        return Err(SantaError::MalformedStatus("更新记录无效，请重新下载".to_owned()));
    }
    drop(archive_fd);

    let mut raw = Vec::new();
    let release_file = File::from(release_fd);
    release_file
        .take(MAX_DESKTOP_RELEASE_JSON_BYTES + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_DESKTOP_RELEASE_JSON_BYTES {
        return Err(SantaError::MalformedStatus("更新记录无效，请重新下载".to_owned()));
    }

    let parsed: Value = serde_json::from_slice(&raw)
        .map_err(|_| SantaError::MalformedStatus("更新记录无效，请重新下载".to_owned()))?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| SantaError::MalformedStatus("更新记录无效，请重新下载".to_owned()))?;

    let version = obj
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| SantaError::MalformedStatus("更新记录无效，请重新下载".to_owned()))?;
    parse_desktop_semver(version)?;

    let sha256 = obj
        .get("sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| SantaError::MalformedStatus("更新记录无效，请重新下载".to_owned()))?;
    if !is_valid_sha256_hex(sha256) {
        return Err(SantaError::MalformedStatus("更新记录无效，请重新下载".to_owned()));
    }

    let rollback_from = match obj.get("rollbackFrom") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if !is_valid_sha256_hex(s) {
                return Err(SantaError::MalformedStatus("更新记录无效，请重新下载".to_owned()));
            }
            Some(s.clone())
        }
        Some(_) => {
            return Err(SantaError::MalformedStatus("更新记录无效，请重新下载".to_owned()));
        }
    };

    Ok(Some(DesktopUpdateReceipt {
        version: version.to_owned(),
        sha256: sha256.to_owned(),
        rollback_from,
    }))
}

fn is_requested_rollback(
    current: Option<&DesktopUpdateReceipt>,
    pending: Option<&DesktopUpdateReceipt>,
    previous: Option<&DesktopUpdateReceipt>,
) -> bool {
    let (Some(curr), Some(pend), Some(prev)) = (current, pending, previous) else {
        return false;
    };
    pend.rollback_from.as_deref() == Some(curr.sha256.as_str())
        && prev.rollback_from.is_none()
        && prev.version == pend.version
        && prev.sha256 == pend.sha256
}

fn validate_desktop_zip_entries(archive: &Path) -> Result<(), SantaError> {
    let args: [&OsStr; 2] = [OsStr::new("-1"), archive.as_os_str()];
    let out = run_clean_command_with_timeout(Path::new(ZIPINFO_PATH), &args, 15 * NS_PER_SEC)?;
    if !out.success() {
        return Err(SantaError::CommandFailed(format!(
            "zipinfo failed for {}: {}",
            archive.display(),
            out.stderr_lossy().trim()
        )));
    }
    if out.stdout.len() >= MAX_CMD_OUTPUT_BYTES {
        return Err(SantaError::InvalidPath("安装包条目列表超出大小限制".to_owned()));
    }
    let text = std::str::from_utf8(&out.stdout)
        .map_err(|_| SantaError::InvalidPath("安装包包含非 UTF-8 路径".to_owned()))?;
    let mut count = 0usize;
    for raw_line in text.lines() {
        let entry = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if entry.is_empty()
            || entry.contains('\\')
            || entry.contains(':')
            || entry.contains('\0')
        {
            return Err(SantaError::InvalidPath(format!(
                "安装包包含异常路径: {entry}"
            )));
        }
        let trimmed = entry.strip_suffix('/').unwrap_or(entry);
        let mut parts = trimmed.split('/');
        if parts.next() != Some("Claude.app") {
            return Err(SantaError::InvalidPath(format!(
                "安装包包含非 Claude.app 前缀路径: {entry}"
            )));
        }
        if parts.any(|p| p.is_empty() || p == "." || p == "..") {
            return Err(SantaError::InvalidPath(format!(
                "安装包包含异常路径组件: {entry}"
            )));
        }
        count += 1;
        if count > MAX_DESKTOP_ZIP_ENTRIES {
            return Err(SantaError::InvalidPath("安装包展开条目数过多".to_owned()));
        }
    }
    if count == 0 {
        return Err(SantaError::InvalidPath("安装包为空".to_owned()));
    }
    Ok(())
}

fn verify_unpacked_bundle_tree(app_dir: &Path) -> Result<(), SantaError> {
    let meta = fs::symlink_metadata(app_dir)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(SantaError::InvalidPath("解压后的 Claude.app 不是目录".to_owned()));
    }
    let canonical_root = fs::canonicalize(app_dir)?;
    let mut stack = vec![app_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                let target = fs::canonicalize(&path).map_err(|_| {
                    SantaError::SymlinkNotAllowed(format!("损坏或越界符号链接: {}", path.display()))
                })?;
                if !target.starts_with(&canonical_root) {
                    return Err(SantaError::SymlinkNotAllowed(format!(
                        "安装包链接超出应用目录: {}",
                        path.display()
                    )));
                }
            } else if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let mode = entry.metadata()?.mode();
                if (mode & 0o6000) != 0 {
                    return Err(SantaError::InvalidOwnershipOrMode(format!(
                        "安装包包含 setuid/setgid 文件: {}",
                        path.display()
                    )));
                }
            } else {
                return Err(SantaError::InvalidOwnershipOrMode(format!(
                    "安装包含有特殊文件: {}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

fn verify_desktop_arch_and_gatekeeper(app_dir: &Path, main_bin: &Path) -> Result<(), SantaError> {
    let lipo_args: [&OsStr; 3] = [
        main_bin.as_os_str(),
        OsStr::new("-verify_arch"),
        OsStr::new("arm64"),
    ];
    let lipo_out =
        run_clean_command_with_timeout(Path::new(LIPO_PATH), &lipo_args, 10 * NS_PER_SEC)?;
    if !lipo_out.success() {
        return Err(SantaError::CommandFailed("此版本不支持 Apple 芯片".to_owned()));
    }

    let spctl_args: [&OsStr; 4] = [
        OsStr::new("--assess"),
        OsStr::new("--type"),
        OsStr::new("execute"),
        app_dir.as_os_str(),
    ];
    let spctl_out =
        run_clean_command_with_timeout(Path::new(SPCTL_PATH), &spctl_args, 15 * NS_PER_SEC)?;
    if !spctl_out.success() {
        return Err(SantaError::CommandFailed(
            "macOS 未通过此版本的安全评估，已保留原版".to_owned(),
        ));
    }
    Ok(())
}

/// Select the active Claude Desktop source across `support_dir/DesktopUpdates`
/// (`current`, `pending`, `previous`, including `requested_rollback`), validate
/// and unpack any managed zip archive in a private temp directory, verify
/// Anthropic signature + `arm64` slice + Gatekeeper `spctl`, clone into
/// `/private/var/ClashMonitor-<uid>/Claude.app`, and return `(staged_main, version)`.
///
/// Falls back cleanly to `installed_binary` or an already-staged mirror when
/// no managed `DesktopUpdates` slot applies.
pub fn stage_verified_desktop_with_updates(
    uid: u32,
    support_dir: &Path,
    installed_binary: Option<&Path>,
) -> Result<(PathBuf, String), SantaError> {
    let root_dir = validate_root_dir(uid)?;
    validate_absolute_path_syntax(support_dir)?;
    stage_verified_desktop_with_updates_in(
        Some(uid),
        &root_dir,
        support_dir,
        installed_binary,
        read_desktop_bundle_version,
        verify_desktop_binary,
        verify_desktop_arch_and_gatekeeper,
    )
}

fn stage_verified_desktop_with_updates_in<RV, VD, VA>(
    expected_uid: Option<u32>,
    root_dir: &Path,
    support_dir: &Path,
    installed_binary: Option<&Path>,
    read_version_fn: RV,
    verify_desktop_fn: VD,
    verify_arch_gatekeeper_fn: VA,
) -> Result<(PathBuf, String), SantaError>
where
    RV: Fn(&Path) -> Result<String, SantaError>,
    VD: Fn(&Path) -> Result<VerifiedCodeSignature, SantaError> + Copy,
    VA: Fn(&Path, &Path) -> Result<(), SantaError>,
{
    let dest_app = root_dir.join("Claude.app");
    let dest_main = root_dir.join(DESKTOP_MAIN_REL);

    // Acquire exclusive non-blocking lock on `<root_dir>/.desktop-lock`.
    let lock_path = root_dir.join(".desktop-lock");
    let c_lock = validate_absolute_path_syntax(&lock_path)?;
    // SAFETY: Single validated path; `O_NOFOLLOW | O_CLOEXEC`.
    let raw_lock = unsafe {
        libc::open(
            c_lock.as_ptr(),
            libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_lock < 0 {
        return Err(SantaError::Io(format!(
            "open .desktop-lock failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: Newly opened unique FD.
    let lock_fd = unsafe { OwnedFd::from_raw_fd(raw_lock) };
    if unsafe { libc::flock(lock_fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(SantaError::Io(format!(
            "flock .desktop-lock failed: {}",
            io::Error::last_os_error()
        )));
    }

    let updates_dir = support_dir.join("DesktopUpdates");
    let (_updates_lock_fd, active, pending, previous) = match fs::symlink_metadata(&updates_dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => (None, None, None, None),
        Err(err) => {
            return Err(SantaError::Io(format!(
                "{}: {err}",
                updates_dir.display()
            )))
        }
        Ok(_) => {
            let dir_fd = open_nofollow_fd(&updates_dir, true)?;
            let st = fstat_fd(dir_fd.as_raw_fd(), &updates_dir)?;
            let mode = u32::from(st.st_mode);
            if (mode & u32::from(libc::S_IFMT)) != u32::from(libc::S_IFDIR) {
                return Err(SantaError::InvalidOwnershipOrMode(format!(
                    "更新目录权限或路径异常: {}",
                    updates_dir.display()
                )));
            }
            if let Some(uid) = expected_uid {
                if st.st_uid != uid {
                    return Err(SantaError::InvalidOwnershipOrMode(format!(
                        "更新目录权限或路径异常: {}",
                        updates_dir.display()
                    )));
                }
            }
            if (mode & 0o077) != 0 {
                return Err(SantaError::InvalidOwnershipOrMode(format!(
                    "更新目录权限或路径异常: {}",
                    updates_dir.display()
                )));
            }
            let canonical = fs::canonicalize(&updates_dir)?;
            if canonical != updates_dir {
                return Err(SantaError::SymlinkNotAllowed(updates_dir.display().to_string()));
            }
            if unsafe { libc::flock(dir_fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(SantaError::Io(format!(
                    "flock DesktopUpdates failed: {}",
                    io::Error::last_os_error()
                )));
            }
            let active = read_desktop_update_receipt(&updates_dir, "current", expected_uid)?;
            let pending = read_desktop_update_receipt(&updates_dir, "pending", expected_uid)?;
            let previous = read_desktop_update_receipt(&updates_dir, "previous", expected_uid)?;
            (Some(dir_fd), active, pending, previous)
        }
    };

    let rollback = is_requested_rollback(active.as_ref(), pending.as_ref(), previous.as_ref());
    let (slot_name, saved) = match (active.as_ref(), pending.as_ref()) {
        (active_opt, Some(pend))
            if rollback
                || active_opt.is_none()
                || parse_desktop_semver(&pend.version)?
                    > parse_desktop_semver(&active_opt.unwrap().version)? =>
        {
            ("pending", Some(pend))
        }
        (active_opt, _) => ("current", active_opt),
    };

    let effective_installed = installed_binary.filter(|p| *p != dest_main.as_path());
    let installed_info = if let Some(inst_bin) = effective_installed {
        let inst_app = desktop_app_from_main(inst_bin)?;
        let inst_ver = read_version_fn(inst_app)?;
        let inst_sem = parse_desktop_semver(&inst_ver)?;
        Some((inst_bin, inst_app, inst_ver, inst_sem))
    } else {
        None
    };

    let base = installed_info.as_ref().map(|x| x.3);
    let saved_sem = match saved {
        Some(s) => Some(parse_desktop_semver(&s.version)?),
        None => None,
    };
    let preferred = match (base, saved_sem) {
        (Some(b), Some(s)) => Some(b.max(s)),
        (Some(b), None) => Some(b),
        (None, Some(s)) => Some(s),
        (None, None) => None,
    };

    // 1. Existing up-to-date mirror inside protected root (when not rolling back).
    if !rollback && fs::symlink_metadata(&dest_app).is_ok() {
        let mirror_ver = read_version_fn(&dest_app)?;
        let running = parse_desktop_semver(&mirror_ver)?;
        if base.map_or(true, |b| running > b)
            && preferred.map_or(true, |p| running >= p)
        {
            verify_desktop_fn(&dest_main)?;
            return Ok((dest_main, mirror_ver));
        }
    }

    // 2. Installed system/user app already matches preferred version (and not rolling back).
    if !rollback {
        if let Some((inst_bin, inst_app, inst_ver, inst_sem)) = installed_info {
            if preferred == Some(inst_sem) {
                verify_desktop_fn(inst_bin)?;
                let staged = clone_verified_app_into_root(root_dir, inst_app, verify_desktop_fn)?;
                return Ok((staged, inst_ver));
            }
        }
    }

    // 3. Managed DesktopUpdates archive (current, pending upgrade, or requested rollback).
    let Some(saved) = saved else {
        return Err(SantaError::InvalidPath(
            "未找到已验证的 Claude Desktop，请先安全更新".to_owned(),
        ));
    };

    let archive_path = updates_dir.join(slot_name).join("Claude.zip");
    let before_fp = FileFingerprint::capture_nofollow(&archive_path)?;
    let actual_sha256 = sha256_file(&archive_path)?;
    if actual_sha256 != saved.sha256 {
        return Err(SantaError::DigestMismatch {
            expected: saved.sha256.clone(),
            observed: actual_sha256,
        });
    }
    let after_fp = FileFingerprint::capture_nofollow(&archive_path)?;
    let rechecked = read_desktop_update_receipt(&updates_dir, slot_name, expected_uid)?;
    if after_fp != before_fp || rechecked.as_ref() != Some(saved) {
        return Err(SantaError::StateChanged(
            "安装包已变动，请重新安全更新".to_owned(),
        ));
    }

    validate_desktop_zip_entries(&archive_path)?;

    let unpack_dir = SecureTempDir::create_in(&updates_dir, ".cm-desktop-unpack-")?;
    let ditto_args: [&OsStr; 4] = [
        OsStr::new("-x"),
        OsStr::new("-k"),
        archive_path.as_os_str(),
        unpack_dir.path().as_os_str(),
    ];
    let ditto_out =
        run_clean_command_with_timeout(Path::new(DITTO_PATH), &ditto_args, 30 * NS_PER_SEC)?;
    if !ditto_out.success() {
        return Err(SantaError::CommandFailed(format!(
            "ditto 解压 Claude.zip 失败: {}",
            ditto_out.stderr_lossy().trim()
        )));
    }

    let unpacked_app = unpack_dir.path().join("Claude.app");
    let unpacked_main = unpack_dir.path().join(DESKTOP_MAIN_REL);
    verify_unpacked_bundle_tree(&unpacked_app)?;

    let actual_ver = read_version_fn(&unpacked_app)?;
    if actual_ver != saved.version {
        return Err(SantaError::InvalidPath(format!(
            "安装包版本与官方发布版本不一致: 期望 {}, 实际 {actual_ver}",
            saved.version
        )));
    }

    verify_desktop_fn(&unpacked_main)?;
    verify_arch_gatekeeper_fn(&unpacked_app, &unpacked_main)?;

    let staged = clone_verified_app_into_root(root_dir, &unpacked_app, verify_desktop_fn)?;
    Ok((staged, saved.version.clone()))
}

/// Verify Claude Desktop's main executable (`.../Claude.app/Contents/MacOS/Claude`)
/// by bracketing `--deep --strict` verification of the enclosing `Claude.app`
/// bundle with regular-file fingerprint checks (`Sources/claude_runtime.py::verify_desktop`).
pub fn verify_desktop_binary(binary: &Path) -> Result<VerifiedCodeSignature, SantaError> {
    validate_absolute_path_syntax(binary)?;
    let app = binary
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or_else(|| SantaError::InvalidPath("Claude Desktop 主程序路径异常".to_owned()))?;
    let expected = app
        .parent()
        .ok_or_else(|| SantaError::InvalidPath("Claude Desktop 主程序路径异常".to_owned()))?
        .join(DESKTOP_MAIN_REL);
    if binary != expected {
        return Err(SantaError::InvalidPath(format!(
            "Claude Desktop 主程序路径异常: {}",
            binary.display()
        )));
    }
    let before = FileFingerprint::capture_nofollow(binary)?;
    let canonical = fs::canonicalize(binary)?;
    if canonical != binary {
        return Err(SantaError::SymlinkNotAllowed(binary.display().to_string()));
    }
    let verified = verify_anthropic_binary_with_expected(app, CLAUDE_DESKTOP_IDENTIFIER)?;
    let after = FileFingerprint::capture_nofollow(binary)?;
    if after != before {
        return Err(SantaError::FingerprintChanged(
            "Claude Desktop 验证期间发生更新，已拒绝启动".to_owned(),
        ));
    }
    Ok(verified)
}

// ---------------------------------------------------------------------------
// Santa Status & Rule List JSON Parsing and Policy Conflict Detection
// ---------------------------------------------------------------------------

/// Parsed `daemon` section from `santactl status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SantaDaemonStatus {
    pub mode: String,
    pub driver_connected: Option<bool>,
    pub has_static_rules: bool,
}

/// Parsed `sync` section from `santactl status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SantaSyncStatus {
    pub enabled: bool,
    pub server: Option<String>,
}

/// Parsed `rule_types` counters from `santactl status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SantaRuleCounts {
    pub binary_rules: u64,
    pub cdhash_rules: u64,
    pub signingid_rules: u64,
    pub certificate_rules: u64,
    pub compiler_rules: u64,
    pub transitive_rules: u64,
    pub teamid_rules: u64,
}

/// Parsed top-level structure of `santactl status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SantaStatus {
    pub daemon: SantaDaemonStatus,
    pub sync: SantaSyncStatus,
    pub rule_types: Option<SantaRuleCounts>,
}

/// Parsed rule entry from `santactl rule --export`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SantaRule {
    pub rule_type: String,
    pub identifier: String,
    pub policy: String,
    pub cel_expr: Option<String>,
    pub comment: Option<String>,
    pub custom_msg: Option<String>,
}

/// Result produced by [`SantaAuditor`] for inclusion in `cm-helper` heartbeats
/// and status snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SantaSample {
    pub ok: bool,
    pub detail: String,
    pub rules_verified: usize,
}

fn value_is_truthy_flag(v: Option<&Value>, field: &str) -> Result<bool, SantaError> {
    match v {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                Ok(u != 0)
            } else if let Some(i) = n.as_i64() {
                Ok(i != 0)
            } else {
                Err(SantaError::MalformedStatus(format!(
                    "{field} must be boolean or integer"
                )))
            }
        }
        Some(Value::String(s)) => Ok(!s.trim().is_empty()),
        Some(Value::Array(arr)) => Ok(!arr.is_empty()),
        Some(Value::Object(obj)) => Ok(!obj.is_empty()),
    }
}

fn parse_required_u64(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<u64, SantaError> {
    let val = obj
        .get(key)
        .ok_or_else(|| SantaError::MalformedStatus(format!("missing rule_types.{key}")))?;
    val.as_u64()
        .ok_or_else(|| SantaError::MalformedStatus(format!("rule_types.{key} must be non-negative integer")))
}

fn parse_optional_u64(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<u64, SantaError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(val) => val.as_u64().ok_or_else(|| {
            SantaError::MalformedStatus(format!("rule_types.{key} must be non-negative integer"))
        }),
    }
}

/// Parse `santactl status --json` output with strict type validation and size
/// bounds.
pub fn parse_status_json(raw: &str) -> Result<SantaStatus, SantaError> {
    if raw.len() > MAX_SANTA_JSON_BYTES {
        return Err(SantaError::MalformedStatus(format!(
            "status JSON exceeds {} bytes",
            MAX_SANTA_JSON_BYTES
        )));
    }
    let root: Value = serde_json::from_str(raw)
        .map_err(|e| SantaError::MalformedStatus(format!("invalid JSON: {e}")))?;
    let root_obj = root
        .as_object()
        .ok_or_else(|| SantaError::MalformedStatus("top-level status must be JSON object".to_owned()))?;

    let daemon_obj = root_obj
        .get("daemon")
        .and_then(Value::as_object)
        .ok_or_else(|| SantaError::MalformedStatus("missing daemon object".to_owned()))?;

    let mode = daemon_obj
        .get("mode")
        .and_then(Value::as_str)
        .ok_or_else(|| SantaError::MalformedStatus("daemon.mode must be a string".to_owned()))?
        .to_owned();

    let driver_connected = match daemon_obj.get("driver_connected") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return Err(SantaError::MalformedStatus(
                "daemon.driver_connected must be boolean".to_owned(),
            ));
        }
    };

    let has_static_rules = value_is_truthy_flag(daemon_obj.get("static_rules"), "daemon.static_rules")?;

    let sync = match root_obj.get("sync") {
        None | Some(Value::Null) => SantaSyncStatus::default(),
        Some(Value::Object(sync_obj)) => {
            let enabled = value_is_truthy_flag(sync_obj.get("enabled"), "sync.enabled")?;
            let server = match sync_obj.get("server") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => {
                    if s.is_empty() {
                        None
                    } else {
                        Some(s.clone())
                    }
                }
                Some(_) => {
                    return Err(SantaError::MalformedStatus(
                        "sync.server must be string or null".to_owned(),
                    ));
                }
            };
            SantaSyncStatus { enabled, server }
        }
        Some(_) => {
            return Err(SantaError::MalformedStatus(
                "sync must be a JSON object".to_owned(),
            ));
        }
    };

    let rule_types = match root_obj.get("rule_types") {
        None | Some(Value::Null) => None,
        Some(Value::Object(rt_obj)) => Some(SantaRuleCounts {
            binary_rules: parse_required_u64(rt_obj, "binary_rules")?,
            cdhash_rules: parse_required_u64(rt_obj, "cdhash_rules")?,
            signingid_rules: parse_required_u64(rt_obj, "signingid_rules")?,
            certificate_rules: parse_optional_u64(rt_obj, "certificate_rules")?,
            compiler_rules: parse_optional_u64(rt_obj, "compiler_rules")?,
            transitive_rules: parse_optional_u64(rt_obj, "transitive_rules")?,
            teamid_rules: parse_optional_u64(rt_obj, "teamid_rules")?,
        }),
        Some(_) => {
            return Err(SantaError::MalformedStatus(
                "rule_types must be a JSON object".to_owned(),
            ));
        }
    };

    Ok(SantaStatus {
        daemon: SantaDaemonStatus {
            mode,
            driver_connected,
            has_static_rules,
        },
        sync,
        rule_types,
    })
}

fn optional_rule_string(
    map: &HashMap<String, &Value>,
    key: &str,
) -> Result<Option<String>, SantaError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(SantaError::MalformedRules(format!(
            "rule field '{key}' must be string or null"
        ))),
    }
}

/// Parse `santactl rule --export` JSON output (`{"rules": [...]}`).
///
/// Keys inside each rule object are matched case-insensitively (matching
/// `santa_policy.py::exported`), while rejecting case-colliding duplicate keys
/// inside the same rule object.
pub fn parse_rules_json(raw: &str) -> Result<Vec<SantaRule>, SantaError> {
    if raw.len() > MAX_SANTA_JSON_BYTES {
        return Err(SantaError::MalformedRules(format!(
            "rules JSON exceeds {} bytes",
            MAX_SANTA_JSON_BYTES
        )));
    }
    let root: Value = serde_json::from_str(raw)
        .map_err(|e| SantaError::MalformedRules(format!("invalid JSON: {e}")))?;
    let rules_arr = root
        .as_object()
        .and_then(|obj| obj.get("rules"))
        .and_then(Value::as_array)
        .ok_or_else(|| SantaError::MalformedRules("missing top-level 'rules' array".to_owned()))?;

    if rules_arr.len() > MAX_EXPORTED_RULES {
        return Err(SantaError::MalformedRules(format!(
            "rule count {} exceeds cap {}",
            rules_arr.len(),
            MAX_EXPORTED_RULES
        )));
    }

    let mut out = Vec::with_capacity(rules_arr.len());
    for (idx, item) in rules_arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            SantaError::MalformedRules(format!("rule[{idx}] must be a JSON object"))
        })?;
        let mut lower: HashMap<String, &Value> = HashMap::with_capacity(obj.len());
        for (k, v) in obj {
            let lk = k.to_ascii_lowercase();
            if lower.insert(lk.clone(), v).is_some() {
                return Err(SantaError::MalformedRules(format!(
                    "rule[{idx}] has duplicate case-insensitive key '{lk}'"
                )));
            }
        }
        let rule_type = optional_rule_string(&lower, "rule_type")?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SantaError::MalformedRules(format!("rule[{idx}] missing rule_type")))?;
        let identifier = optional_rule_string(&lower, "identifier")?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SantaError::MalformedRules(format!("rule[{idx}] missing identifier")))?;
        let policy = optional_rule_string(&lower, "policy")?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SantaError::MalformedRules(format!("rule[{idx}] missing policy")))?;
        let cel_expr = optional_rule_string(&lower, "cel_expr")?;
        let comment = optional_rule_string(&lower, "comment")?;
        let custom_msg = optional_rule_string(&lower, "custom_msg")?;

        out.push(SantaRule {
            rule_type,
            identifier,
            policy,
            cel_expr,
            comment,
            custom_msg,
        });
    }
    Ok(out)
}

/// Detect policy conflicts in a parsed `santactl status --json` snapshot.
pub fn check_status_conflicts(status: &SantaStatus) -> Result<(), SantaError> {
    if status.daemon.driver_connected == Some(false) {
        return Err(SantaError::MalformedStatus(
            "daemon.driver_connected is false".to_owned(),
        ));
    }
    if status.daemon.mode != "Monitor" {
        return Err(SantaError::PolicyConflict(PolicyConflict::NonMonitorMode {
            observed: status.daemon.mode.clone(),
        }));
    }
    if status.daemon.has_static_rules {
        return Err(SantaError::PolicyConflict(
            PolicyConflict::StaticRulesConfigured,
        ));
    }
    if status.sync.enabled || status.sync.server.is_some() {
        return Err(SantaError::PolicyConflict(
            PolicyConflict::CloudSyncEnabled {
                server: status.sync.server.clone(),
            },
        ));
    }
    if let Some(counts) = &status.rule_types {
        if counts.binary_rules > 0 {
            return Err(SantaError::PolicyConflict(
                PolicyConflict::ConflictingBinaryRules {
                    count: counts.binary_rules,
                },
            ));
        }
        if counts.cdhash_rules > 0 {
            return Err(SantaError::PolicyConflict(
                PolicyConflict::ConflictingCdHashRules {
                    count: counts.cdhash_rules,
                },
            ));
        }
    }
    Ok(())
}

/// Scan an exported rule list for any higher-priority `BINARY` or `CDHASH` rules
/// (which override `SIGNINGID` rules in Santa's evaluation hierarchy).
pub fn check_rules_for_higher_priority_conflicts(rules: &[SantaRule]) -> Result<(), PolicyConflict> {
    let mut binary_count: u64 = 0;
    let mut cdhash_count: u64 = 0;
    for rule in rules {
        if rule.rule_type.eq_ignore_ascii_case("BINARY") {
            binary_count = binary_count.saturating_add(1);
        } else if rule.rule_type.eq_ignore_ascii_case("CDHASH") {
            cdhash_count = cdhash_count.saturating_add(1);
        }
    }
    if binary_count > 0 {
        return Err(PolicyConflict::ConflictingBinaryRules {
            count: binary_count,
        });
    }
    if cdhash_count > 0 {
        return Err(PolicyConflict::ConflictingCdHashRules {
            count: cdhash_count,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SantaAuditor
// ---------------------------------------------------------------------------

/// Native Rust Santa policy auditor.
///
/// Mirrors `Sources/santa_policy.py::Auditor` without Python, tracking sample
/// staleness strictly on `CLOCK_MONOTONIC` (`MonotonicNs`, `u64` nanoseconds).
#[derive(Debug, Clone)]
pub struct SantaAuditor {
    uid: u32,
    santactl_path: PathBuf,
    last_checked_ns: Option<MonotonicNs>,
    last_sample: SantaSample,
}

impl SantaAuditor {
    /// Create an auditor for `uid` using the default official `santactl` path.
    pub fn new(uid: u32) -> Result<Self, SantaError> {
        Self::with_santactl_path(uid, PathBuf::from(DEFAULT_SANTACTL_PATH))
    }

    /// Create an auditor with an explicit `santactl` path.
    pub fn with_santactl_path(uid: u32, santactl_path: PathBuf) -> Result<Self, SantaError> {
        validate_uid(uid)?;
        validate_absolute_path_syntax(&santactl_path)?;
        Ok(Self {
            uid,
            santactl_path,
            last_checked_ns: None,
            last_sample: SantaSample {
                ok: false,
                detail: "等待核验 Santa 规则".to_owned(),
                rules_verified: 0,
            },
        })
    }

    pub fn uid(&self) -> u32 {
        self.uid
    }

    pub fn santactl_path(&self) -> &Path {
        &self.santactl_path
    }

    /// Return missing Claude rules from `rules`, failing closed with
    /// [`PolicyConflict::ConflictingSigningIdRule`] if any existing rule for a
    /// pinned Claude identifier has a different policy, CEL expression, comment
    /// tag, or duplicate entry.
    ///
    /// Unrelated `SIGNINGID` rules (for non-Claude identifiers) are ignored and
    /// never modified. When `migrate == true`, a legacy single-root
    /// `com.anthropic.claude-code` rule tagged with [`SANTA_RULE_TAG`] is
    /// treated as upgradeable (left in the returned missing list).
    pub fn find_missing_rules(
        &self,
        rules: &[SantaRule],
        migrate: bool,
    ) -> Result<Vec<SantaRuleSpec>, SantaError> {
        let expected = expected_santa_rules(self.uid)?;
        let legacy_cli_expr = legacy_cli_cel_expr(self.uid)?;
        let cli_full_id = format!("{ANTHROPIC_TEAM}:{CLAUDE_CLI_IDENTIFIER}");

        let mut remaining: BTreeMap<String, SantaRuleSpec> = expected
            .into_iter()
            .map(|spec| (spec.identifier.clone(), spec))
            .collect();
        let mut matched: HashSet<String> = HashSet::new();
        let mut saw_legacy_cli = false;

        for row in rules {
            if !row.rule_type.eq_ignore_ascii_case("SIGNINGID") {
                continue;
            }
            if matched.contains(&row.identifier) {
                return Err(SantaError::PolicyConflict(
                    PolicyConflict::ConflictingSigningIdRule {
                        identifier: row.identifier.clone(),
                        reason: "duplicate SIGNINGID rule".to_owned(),
                    },
                ));
            }
            if !remaining.contains_key(&row.identifier) {
                continue;
            }
            if migrate
                && row.identifier == cli_full_id
                && row.policy.eq_ignore_ascii_case("CEL")
                && row.comment.as_deref() == Some(SANTA_RULE_TAG)
                && row.cel_expr.as_deref() == Some(legacy_cli_expr.as_str())
            {
                if saw_legacy_cli {
                    return Err(SantaError::PolicyConflict(
                        PolicyConflict::ConflictingSigningIdRule {
                            identifier: row.identifier.clone(),
                            reason: "duplicate legacy SIGNINGID rule".to_owned(),
                        },
                    ));
                }
                saw_legacy_cli = true;
                continue;
            }
            let spec = remaining.remove(&row.identifier).expect("key checked above");
            if !row.policy.eq_ignore_ascii_case("CEL") {
                return Err(SantaError::PolicyConflict(
                    PolicyConflict::ConflictingSigningIdRule {
                        identifier: row.identifier.clone(),
                        reason: format!("policy={} != CEL", row.policy),
                    },
                ));
            }
            if row.cel_expr.as_deref() != Some(spec.cel_expr.as_str()) {
                return Err(SantaError::PolicyConflict(
                    PolicyConflict::ConflictingSigningIdRule {
                        identifier: row.identifier.clone(),
                        reason: "cel_expr mismatch".to_owned(),
                    },
                ));
            }
            if row.comment.as_deref() != Some(SANTA_RULE_TAG) {
                return Err(SantaError::PolicyConflict(
                    PolicyConflict::ConflictingSigningIdRule {
                        identifier: row.identifier.clone(),
                        reason: "comment tag mismatch".to_owned(),
                    },
                ));
            }
            matched.insert(row.identifier.clone());
        }

        // Preserve canonical CLAUDE_SIGNING_IDENTITIES order in the output.
        let mut missing = Vec::with_capacity(remaining.len());
        for &identity in &CLAUDE_SIGNING_IDENTITIES {
            let full_id = format!("{ANTHROPIC_TEAM}:{identity}");
            if let Some(spec) = remaining.remove(&full_id) {
                missing.push(spec);
            }
        }
        Ok(missing)
    }

    /// Evaluate parsed `santactl status --json` and rule list into a
    /// [`SantaSample`]. Pure and side-effect free (ideal for unit tests).
    pub fn evaluate(&self, status: &SantaStatus, rules: &[SantaRule]) -> SantaSample {
        if let Err(err) = check_status_conflicts(status) {
            return SantaSample {
                ok: false,
                detail: truncate_detail(&err.to_string()),
                rules_verified: 0,
            };
        }

        let Some(counts) = &status.rule_types else {
            return SantaSample {
                ok: false,
                detail: truncate_detail(
                    &SantaError::MalformedStatus("missing rule_types".to_owned()).to_string(),
                ),
                rules_verified: 0,
            };
        };

        if let Err(conflict) = check_rules_for_higher_priority_conflicts(rules) {
            return SantaSample {
                ok: false,
                detail: truncate_detail(&conflict.to_string()),
                rules_verified: 0,
            };
        }

        let expected_total = CLAUDE_SIGNING_IDENTITIES.len();
        let missing = match self.find_missing_rules(rules, false) {
            Ok(m) => m,
            Err(err) => {
                return SantaSample {
                    ok: false,
                    detail: truncate_detail(&err.to_string()),
                    rules_verified: 0,
                };
            }
        };

        let verified = expected_total.saturating_sub(missing.len());
        if counts.signingid_rules < (expected_total as u64) || !missing.is_empty() {
            let detail = if missing.is_empty() {
                format!(
                    "Santa 状态与规则计数不一致（signingid_rules={} < {}）",
                    counts.signingid_rules, expected_total
                )
            } else {
                SantaError::IncompleteRules {
                    verified,
                    expected: expected_total,
                }
                .to_string()
            };
            return SantaSample {
                ok: false,
                detail: truncate_detail(&detail),
                rules_verified: if missing.is_empty() { 0 } else { verified },
            };
        }

        SantaSample {
            ok: true,
            detail: format!("已核验 {expected_total} 条 Claude 签名规则"),
            rules_verified: expected_total,
        }
    }

    /// Parse raw JSON outputs from `santactl status --json` and
    /// `santactl rule --export` and evaluate them into a [`SantaSample`].
    pub fn evaluate_json(&self, status_json: &str, rules_json: &str) -> SantaSample {
        let status = match parse_status_json(status_json) {
            Ok(s) => s,
            Err(err) => {
                return SantaSample {
                    ok: false,
                    detail: truncate_detail(&err.to_string()),
                    rules_verified: 0,
                };
            }
        };
        if let Err(err) = check_status_conflicts(&status) {
            return SantaSample {
                ok: false,
                detail: truncate_detail(&err.to_string()),
                rules_verified: 0,
            };
        }
        let rules = match parse_rules_json(rules_json) {
            Ok(r) => r,
            Err(err) => {
                return SantaSample {
                    ok: false,
                    detail: truncate_detail(&err.to_string()),
                    rules_verified: 0,
                };
            }
        };
        self.evaluate(&status, &rules)
    }

    /// Record an evaluated sample along with its `CLOCK_MONOTONIC` timestamp.
    pub fn record_sample(&mut self, sample: SantaSample, checked_at_ns: MonotonicNs) {
        self.last_checked_ns = Some(checked_at_ns);
        self.last_sample = sample;
    }

    /// Return the latest sample given an explicit `configured` flag and
    /// `CLOCK_MONOTONIC` timestamp `now_ns`.
    ///
    /// - Returns `None` when Santa is not configured for `uid`.
    /// - Fails closed with a stale error when `now_ns < stamp_ns` (clock skew)
    ///   or `now_ns - stamp_ns >= SANTA_SAMPLE_MAX_AGE_NS` (`32s`).
    pub fn sample_if_active(&self, configured: bool, now_ns: MonotonicNs) -> Option<SantaSample> {
        if !configured {
            return None;
        }
        if let Some(stamp_ns) = self.last_checked_ns {
            if now_ns < stamp_ns || now_ns - stamp_ns >= SANTA_SAMPLE_MAX_AGE_NS {
                return Some(SantaSample {
                    ok: false,
                    detail: "Santa 规则核验超时".to_owned(),
                    rules_verified: 0,
                });
            }
        }
        Some(self.last_sample.clone())
    }

    /// Return the latest sample using live [`is_santa_configured`] and `now_ns`.
    pub fn latest_sample(&self, now_ns: MonotonicNs) -> Option<SantaSample> {
        self.sample_if_active(is_santa_configured(self.uid), now_ns)
    }

    fn run_santactl_at(&self, binary: &Path, args: &[&OsStr]) -> Result<String, SantaError> {
        let out = run_clean_command_with_timeout(binary, args, SANTACTL_TIMEOUT_NS)?;
        if !out.success() {
            let err_text = if !out.stderr.is_empty() {
                out.stderr_lossy()
            } else {
                out.stdout_lossy()
            };
            let trimmed: String = err_text.trim().chars().take(300).collect();
            return Err(SantaError::CommandFailed(format!(
                "Santa 命令失败: {trimmed}"
            )));
        }
        Ok(out.stdout_lossy())
    }

    fn export_rules_live_with(&self, staged_santactl: &Path) -> Result<Vec<SantaRule>, SantaError> {
        // Never persist exports to user-readable locations or log exported rules.
        let temp = SecureTempDir::create_in(Path::new("/private/var/root"), ".cm-santa-export-")?;
        let export_path = temp.path().join("rules.json");
        let args: [&OsStr; 3] = [
            OsStr::new("rule"),
            OsStr::new("--export"),
            export_path.as_os_str(),
        ];
        self.run_santactl_at(staged_santactl, &args)?;
        let export_fd = open_nofollow_fd(&export_path, false)?;
        let mut raw_bytes = Vec::new();
        File::from(export_fd)
            .take((MAX_SANTA_JSON_BYTES + 1) as u64)
            .read_to_end(&mut raw_bytes)?;
        if raw_bytes.len() > MAX_SANTA_JSON_BYTES {
            return Err(SantaError::MalformedRules(format!(
                "rules JSON exceeds {MAX_SANTA_JSON_BYTES} bytes"
            )));
        }
        let raw = String::from_utf8(raw_bytes)
            .map_err(|_| SantaError::MalformedRules("rules JSON is not valid UTF-8".to_owned()))?;
        parse_rules_json(&raw)
    }

    /// Perform a full live Santa audit (requires root and configured Santa
    /// directories): validates root/public directories, stages `santactl` from
    /// an open `O_NOFOLLOW_ANY` FD into root-only `/private/var/root` and verifies
    /// `ZMCG7MLDV9` + `com.northpolesec.santa.ctl` on the staged copy, queries
    /// `status --json` and `rule --export` strictly via that staged copy, and
    /// returns the evaluated [`SantaSample`].
    pub fn audit_live(&self) -> Result<SantaSample, SantaError> {
        validate_root_dir(self.uid)?;
        validate_public_dir(self.uid)?;
        let staged = stage_and_validate_santactl(&self.santactl_path)?;
        self.audit_live_with_staged(staged.path())
    }

    fn audit_live_with_staged(&self, staged_santactl: &Path) -> Result<SantaSample, SantaError> {
        let status_raw =
            self.run_santactl_at(staged_santactl, &[OsStr::new("status"), OsStr::new("--json")])?;
        let status = parse_status_json(&status_raw)?;
        check_status_conflicts(&status)?;

        let counts = status
            .rule_types
            .as_ref()
            .ok_or_else(|| SantaError::MalformedStatus("missing rule_types".to_owned()))?;

        let rules = if counts.signingid_rules == 0 {
            Vec::new()
        } else {
            self.export_rules_live_with(staged_santactl)?
        };

        Ok(self.evaluate(&status, &rules))
    }

    /// Execute [`Self::audit_live`], record the sample with `CLOCK_MONOTONIC`,
    /// and return it (converting any error into `SantaSample { ok: false, .. }`).
    pub fn audit_once_and_record(&mut self) -> SantaSample {
        let sample = match self.audit_live() {
            Ok(s) => s,
            Err(err) => SantaSample {
                ok: false,
                detail: truncate_detail(&err.to_string()),
                rules_verified: 0,
            },
        };
        self.record_sample(sample.clone(), monotonic_now_ns());
        sample
    }

    /// Additive installation of Clash Monitor's 14 `SIGNINGID` + `CEL` rules
    /// (`Sources/santa_policy.py::install`). Stages `santactl` into root-only
    /// `/private/var/root` before executing any subcommand, never uses `--clean`,
    /// `--clean-all`, or team-wide rules, and refuses to overwrite conflicting policies.
    pub fn install_rules(&self) -> Result<SantaSample, SantaError> {
        // SAFETY: POSIX `geteuid` takes no pointers and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return Err(SantaError::InvalidOwnershipOrMode(
                "仅允许 root 身份配置 Santa 规则".to_owned(),
            ));
        }
        let console_meta = fs::metadata("/dev/console")?;
        if console_meta.uid() != self.uid {
            return Err(SantaError::InvalidOwnershipOrMode(
                "只支持当前登录用户".to_owned(),
            ));
        }

        let staged = stage_and_validate_santactl(&self.santactl_path)?;
        let status_raw = self.run_santactl_at(
            staged.path(),
            &[OsStr::new("status"), OsStr::new("--json")],
        )?;
        let status = parse_status_json(&status_raw)?;
        check_status_conflicts(&status)?;

        let counts = status
            .rule_types
            .as_ref()
            .ok_or_else(|| SantaError::MalformedStatus("missing rule_types".to_owned()))?;
        let rows = if counts.signingid_rules == 0 {
            Vec::new()
        } else {
            self.export_rules_live_with(staged.path())?
        };
        check_rules_for_higher_priority_conflicts(&rows)?;
        let to_add = self.find_missing_rules(&rows, true)?;

        let root_dir = santa_root(self.uid)?;
        let gid = protected_gid(self.uid)?;
        if fs::symlink_metadata(&root_dir).is_err() {
            create_dir_strict(&root_dir, 0o700)?;
            chown_path_nofollow(&root_dir, 0, gid)?;
            fs::set_permissions(&root_dir, fs::Permissions::from_mode(SANTA_ROOT_MODE))?;
        }
        validate_root_dir(self.uid)?;

        let public_dir = santa_public_root(self.uid)?;
        if fs::symlink_metadata(&public_dir).is_err() {
            create_dir_strict(&public_dir, 0o700)?;
            chown_path_nofollow(&public_dir, 0, 0)?;
            fs::set_permissions(&public_dir, fs::Permissions::from_mode(PUBLISHED_DIR_MODE))?;
        }
        validate_public_dir(self.uid)?;

        if !to_add.is_empty() {
            let temp = SecureTempDir::create_in(Path::new("/private/var/root"), ".cm-santa-add-")?;
            let add_path = temp.path().join("add.json");
            let payload = serde_json::json!({ "rules": to_add });
            fs::write(
                &add_path,
                serde_json::to_vec(&payload).map_err(|e| SantaError::Io(e.to_string()))?,
            )?;
            fs::set_permissions(&add_path, fs::Permissions::from_mode(0o600))?;
            // Additive import ONLY: never pass --clean or --clean-all.
            self.run_santactl_at(
                staged.path(),
                &[
                    OsStr::new("rule"),
                    OsStr::new("--import"),
                    add_path.as_os_str(),
                ],
            )?;
        }

        let sample = self.audit_live_with_staged(staged.path())?;
        if !sample.ok {
            return Err(SantaError::IncompleteRules {
                verified: sample.rules_verified,
                expected: CLAUDE_SIGNING_IDENTITIES.len(),
            });
        }
        Ok(sample)
    }

    /// Spawn a detached background auditor thread (outside the time-critical
    /// 750ms PF heartbeat loop).
    ///
    /// - Runs `audit_live()` **COMPLETELY OUTSIDE** the shared `Mutex` so slow
    ///   or hung `santactl`/`codesign` subprocesses NEVER stall `sample()` or
    ///   defeat the 32s monotonic staleness fail-closed check.
    /// - Dynamically detects mid-session Santa enrollment even if Santa was not
    ///   yet configured when `cm-helper serve` started.
    pub fn spawn_background(uid: u32) -> Result<SantaAuditorHandle, SantaError> {
        let local_auditor = SantaAuditor::new(uid)?;
        let initial_configured = is_santa_configured(uid);
        let shared = Arc::new(Mutex::new(SantaSharedState {
            ever_configured: initial_configured,
            auditor: SantaAuditor::new(uid)?,
        }));

        let bg = Arc::clone(&shared);
        thread::Builder::new()
            .name("cm-santa-auditor".to_owned())
            .spawn(move || {
                let mut ever_configured = initial_configured;
                loop {
                    let configured = is_santa_configured(uid);
                    if configured {
                        ever_configured = true;
                    }
                    if ever_configured {
                        // Execute all blocking subprocesses OUTSIDE the mutex!
                        let sample = match local_auditor.audit_live() {
                            Ok(s) => s,
                            Err(err) => SantaSample {
                                ok: false,
                                detail: truncate_detail(&err.to_string()),
                                rules_verified: 0,
                            },
                        };
                        let checked_ns = monotonic_now_ns();
                        if let Ok(mut guard) = bg.lock() {
                            guard.ever_configured = true;
                            guard.auditor.record_sample(sample, checked_ns);
                        }
                        thread::sleep(Duration::from_nanos(SANTA_AUDIT_INTERVAL_NS));
                    } else {
                        // Re-check periodically so mid-session Santa enrollment is picked up.
                        thread::sleep(Duration::from_secs(5));
                    }
                }
            })
            .map_err(|e| SantaError::Io(format!("failed to spawn santa auditor thread: {e}")))?;

        Ok(SantaAuditorHandle {
            uid,
            inner: shared,
        })
    }
}

#[derive(Debug)]
struct SantaSharedState {
    ever_configured: bool,
    auditor: SantaAuditor,
}

/// Thread-safe handle to a background [`SantaAuditor`].
///
/// The internal `Mutex` is NEVER held across subprocess or filesystem I/O,
/// guaranteeing instant lock-free-like `sample()` evaluation and accurate 32s
/// monotonic staleness detection even when `santactl` hangs.
#[derive(Debug, Clone)]
pub struct SantaAuditorHandle {
    uid: u32,
    inner: Arc<Mutex<SantaSharedState>>,
}

impl SantaAuditorHandle {
    /// Non-blocking snapshot of the latest Santa audit sample evaluated at
    /// `CLOCK_MONOTONIC` now.
    pub fn sample(&self) -> Option<SantaSample> {
        let now_ns = monotonic_now_ns();
        self.sample_at(now_ns)
    }

    /// Snapshot evaluated at an explicit `CLOCK_MONOTONIC` timestamp `now_ns`.
    pub fn sample_at(&self, now_ns: MonotonicNs) -> Option<SantaSample> {
        match self.inner.lock() {
            Ok(guard) => {
                let active = guard.ever_configured || is_santa_configured(self.uid);
                guard.auditor.sample_if_active(active, now_ns)
            }
            Err(_) => Some(SantaSample {
                ok: false,
                detail: "Santa 审计锁异常".to_owned(),
                rules_verified: 0,
            }),
        }
    }
}

fn truncate_detail(s: &str) -> String {
    s.chars().take(240).collect()
}

fn create_dir_strict(path: &Path, mode: u32) -> Result<(), SantaError> {
    let c_path = validate_absolute_path_syntax(path)?;
    // SAFETY: `c_path` is valid NUL-terminated path; `mkdir` fails on EEXIST.
    let rc = unsafe { libc::mkdir(c_path.as_ptr(), mode as libc::mode_t) };
    if rc != 0 {
        return Err(SantaError::Io(format!(
            "mkdir {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn chown_path_nofollow(path: &Path, uid: u32, gid: u32) -> Result<(), SantaError> {
    let c_path = validate_absolute_path_syntax(path)?;
    // SAFETY: `lchown` never follows a final symlink component.
    let rc = unsafe { libc::lchown(c_path.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(SantaError::Io(format!(
            "lchown {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Published CLI Atomic Staging & Safe Rollback Helper
// ---------------------------------------------------------------------------

/// Whether a published Claude Code CLI artifact is a `.app` bundle or a
/// standalone native executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublishedKind {
    /// `claude.app/Contents/MacOS/claude` + sealed `Info.plist` & `CodeResources`.
    Bundle,
    /// Standalone `claude.exe` binary.
    Native,
}

impl PublishedKind {
    /// Relative executable path underneath `<public_root>/<sha256>/`.
    pub const fn relative_executable_path(self) -> &'static str {
        match self {
            Self::Bundle => "claude.app/Contents/MacOS/claude",
            Self::Native => PUBLISHED_NATIVE_EXE_NAME,
        }
    }
}

/// Configuration for [`PublishedCliStager`].
///
/// Use [`PublishedStagePolicy::production`] in `cm-helper` (root-owned `0:60000+uid`,
/// `0754` executables, `/private/var/root` staging dir, real Anthropic `codesign`
/// verification). Tests can use [`PublishedStagePolicy::for_testing`] to exercise
/// `0754` permissions, `O_NOFOLLOW`, SHA-256 directory naming, atomic staging,
/// and rollback without root or network access.
#[derive(Debug, Clone)]
pub struct PublishedStagePolicy {
    pub uid: u32,
    pub protected_gid: u32,
    pub public_root: PathBuf,
    pub staging_parent: PathBuf,
    pub enforce_root_ownership: bool,
}

impl PublishedStagePolicy {
    /// Production policy anchored at `/private/var/ClashMonitor-<uid>-verified-cli`
    /// and `/private/var/root`.
    pub fn production(uid: u32) -> Result<Self, SantaError> {
        let public_root = santa_public_root(uid)?;
        let gid = protected_gid(uid)?;
        Ok(Self {
            uid,
            protected_gid: gid,
            public_root,
            staging_parent: PathBuf::from("/private/var/root"),
            enforce_root_ownership: true,
        })
    }

    /// Unprivileged test policy enforcing `0754`/`0644`/`0755` modes, `O_NOFOLLOW`,
    /// SHA-256 directory naming, and atomic rollback inside a caller-owned
    /// `/private/tmp/...` sandbox.
    pub fn for_testing(
        uid: u32,
        public_root: PathBuf,
        staging_parent: PathBuf,
    ) -> Result<Self, SantaError> {
        validate_absolute_path_syntax(&public_root)?;
        validate_absolute_path_syntax(&staging_parent)?;
        let gid = protected_gid(uid)?;
        Ok(Self {
            uid,
            protected_gid: gid,
            public_root,
            staging_parent,
            enforce_root_ownership: false,
        })
    }
}

/// Metadata returned upon successfully publishing a verified Claude Code CLI
/// release into `<public_root>/<sha256>/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedRelease {
    pub sha256: String,
    pub release_dir: PathBuf,
    pub executable_path: PathBuf,
    pub kind: PublishedKind,
    pub reused_existing: bool,
}

/// Validate a published CLI binary under `public_root`:
/// - Must be a regular file, no symlink anywhere in path (`O_NOFOLLOW_ANY`),
///   exact mode `0o754`.
/// - When `enforce_root_ownership == true`, requires `uid == 0`,
///   `gid == 60000 + uid`, and every enclosing directory up to `public_root`
///   to be root-owned `0o755`.
/// - When `enforce_root_ownership == false` (unprivileged test mode), still
///   enforces `0o754` on the executable, `0o755` on enclosing directories up to
///   `public_root`, and strict containment under `public_root`.
pub fn validate_published_binary(
    binary: &Path,
    policy: &PublishedStagePolicy,
) -> Result<PathBuf, SantaError> {
    let pub_root_canonical = fs::canonicalize(&policy.public_root)?;
    if pub_root_canonical != policy.public_root {
        return Err(SantaError::SymlinkNotAllowed(format!(
            "public_root {} resolved to {}",
            policy.public_root.display(),
            pub_root_canonical.display()
        )));
    }
    validate_public_dir_with_policy(policy)?;

    let fd = open_nofollow_fd(binary, false)?;
    let st = fstat_fd(fd.as_raw_fd(), binary)?;
    let fp = FileFingerprint::from_regular_stat(&st, binary)?;
    let perm = fp.mode & 0o7777;
    if perm != PUBLISHED_EXE_MODE {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "CLI 签名副本权限必须为 0754，实际 {:04o}: {}",
            perm,
            binary.display()
        )));
    }
    if policy.enforce_root_ownership
        && (st.st_uid != 0 || st.st_gid != policy.protected_gid)
    {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "CLI 签名副本属主必须为 0:{}，实际 {}:{}",
            policy.protected_gid, st.st_uid, st.st_gid
        )));
    }
    drop(fd);

    let canonical = fs::canonicalize(binary)?;
    if canonical != binary || !binary.starts_with(&policy.public_root) {
        return Err(SantaError::SymlinkNotAllowed(format!(
            "CLI 签名副本路径越界或重定向: {}",
            binary.display()
        )));
    }

    let mut reached_root = false;
    for ancestor in binary.ancestors().skip(1) {
        let dir_fd = open_nofollow_fd(ancestor, true)?;
        let dir_st = fstat_fd(dir_fd.as_raw_fd(), ancestor)?;
        let dir_perm = u32::from(dir_st.st_mode) & 0o7777;
        if dir_perm != PUBLISHED_DIR_MODE {
            return Err(SantaError::InvalidOwnershipOrMode(format!(
                "CLI 签名副本目录权限必须为 0755，实际 {:04o}: {}",
                dir_perm,
                ancestor.display()
            )));
        }
        if policy.enforce_root_ownership && dir_st.st_uid != 0 {
            return Err(SantaError::InvalidOwnershipOrMode(format!(
                "CLI 签名副本目录必须归 root 所有: {} (uid={})",
                ancestor.display(),
                dir_st.st_uid
            )));
        }
        if ancestor == policy.public_root {
            reached_root = true;
            break;
        }
    }
    if !reached_root {
        return Err(SantaError::InvalidPath(format!(
            "{} is not beneath {}",
            binary.display(),
            policy.public_root.display()
        )));
    }
    Ok(binary.to_path_buf())
}

fn validate_public_dir_with_policy(policy: &PublishedStagePolicy) -> Result<(), SantaError> {
    let fd = open_nofollow_fd(&policy.public_root, true)?;
    let st = fstat_fd(fd.as_raw_fd(), &policy.public_root)?;
    let mode = u32::from(st.st_mode);
    if (mode & u32::from(libc::S_IFMT)) != u32::from(libc::S_IFDIR) {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "{} is not a directory",
            policy.public_root.display()
        )));
    }
    let perm = mode & 0o7777;
    if perm != PUBLISHED_DIR_MODE {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "只读 CLI 目录权限必须为 0755，实际 {:04o}: {}",
            perm,
            policy.public_root.display()
        )));
    }
    if policy.enforce_root_ownership && st.st_uid != 0 {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "只读 CLI 目录必须归 root 所有: {} (uid={})",
            policy.public_root.display(),
            st.st_uid
        )));
    }
    Ok(())
}

/// Clone `source` into `dest` from an `O_NOFOLLOW | O_NOFOLLOW_ANY` file
/// descriptor (`fclonefileat` with `CLONE_NOFOLLOW | CLONE_NOOWNERCOPY`,
/// falling back to FD-to-FD streaming copy if cross-device or unsupported),
/// then apply strict `0754`/`0644` permissions and optional `0:60000+uid`
/// ownership before returning.
fn clone_staged_file(
    source: &Path,
    dest: &Path,
    policy: &PublishedStagePolicy,
    executable: bool,
) -> Result<(), SantaError> {
    let src_fd = open_nofollow_fd(source, false)?;
    let st = fstat_fd(src_fd.as_raw_fd(), source)?;
    let _fp = FileFingerprint::from_regular_stat(&st, source)?;

    if policy.enforce_root_ownership {
        let managed_file =
            executable && st.st_uid == 0 && st.st_gid == policy.protected_gid;
        if st.st_uid != policy.uid && !managed_file {
            return Err(SantaError::InvalidOwnershipOrMode(format!(
                "拒绝来源属主异常的 CLI 文件: {} (uid={}, gid={})",
                source.display(),
                st.st_uid,
                st.st_gid
            )));
        }
    }
    if !executable && st.st_nlink != 1 {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "拒绝多硬链接的 CLI 元数据文件: {} (nlink={})",
            source.display(),
            st.st_nlink
        )));
    }
    let max_bytes = if executable {
        MAX_PUBLISHED_EXE_BYTES
    } else {
        MAX_PUBLISHED_META_BYTES
    };
    if st.st_size < 0 || (st.st_size as u64) > max_bytes {
        return Err(SantaError::InvalidOwnershipOrMode(format!(
            "CLI 文件超出体积上限: {} ({} bytes > {} bytes)",
            source.display(),
            st.st_size,
            max_bytes
        )));
    }

    let dest_parent = dest
        .parent()
        .ok_or_else(|| SantaError::InvalidPath("staging destination missing parent".to_owned()))?;
    fs::create_dir_all(dest_parent)?;

    let dest_name = dest
        .file_name()
        .ok_or_else(|| SantaError::InvalidPath("staging destination missing filename".to_owned()))?;
    let c_dest_name = CString::new(dest_name.as_bytes())
        .map_err(|_| SantaError::InvalidPath("destination filename contains NUL".to_owned()))?;

    let dir_fd = open_nofollow_fd(dest_parent, true)?;
    // SAFETY: `src_fd` (opened with `O_NOFOLLOW_ANY`) and `dir_fd` (opened with
    // `O_DIRECTORY | O_NOFOLLOW_ANY`) are valid open descriptors and `c_dest_name`
    // is a NUL-terminated single-component filename. `CLONE_NOOWNERCOPY` matches
    // `Sources/claude_published.py::_clone`.
    let clone_rc = unsafe {
        fclonefileat(
            src_fd.as_raw_fd(),
            dir_fd.as_raw_fd(),
            c_dest_name.as_ptr(),
            CLONE_NOOWNERCOPY,
        )
    };
    drop(dir_fd);

    if clone_rc != 0 {
        let err = io::Error::last_os_error();
        let raw = err.raw_os_error();
        // Fall back to direct FD-to-FD copy ONLY if filesystem does not support
        // APFS clones or spans volumes (`EXDEV`/`ENOTSUP`).
        if matches!(raw, Some(libc::EXDEV) | Some(libc::ENOTSUP)) {
            let c_dest = validate_absolute_path_syntax(dest)?;
            let out_fd = unsafe {
                libc::open(
                    c_dest.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o600 as c_uint,
                )
            };
            if out_fd < 0 {
                return Err(SantaError::Io(format!(
                    "create staged {}: {}",
                    dest.display(),
                    io::Error::last_os_error()
                )));
            }
            // SAFETY: `out_fd` is newly created and owned exclusively here.
            let mut out_file = unsafe { File::from_raw_fd(out_fd) };
            let mut src_file = File::from(src_fd);
            let mut copied: u64 = 0;
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = src_file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                copied = copied.saturating_add(n as u64);
                if copied > max_bytes {
                    return Err(SantaError::InvalidOwnershipOrMode(format!(
                        "CLI 文件复制期间超出上限: {}",
                        source.display()
                    )));
                }
                out_file.write_all(&buf[..n])?;
            }
            out_file.flush()?;
        } else {
            return Err(SantaError::Io(format!(
                "fclonefileat {} -> {}: {err}",
                source.display(),
                dest.display()
            )));
        }
    }

    if policy.enforce_root_ownership {
        chown_path_nofollow(dest, 0, policy.protected_gid)?;
    }
    let target_mode = if executable {
        PUBLISHED_EXE_MODE
    } else {
        PUBLISHED_META_MODE
    };
    fs::set_permissions(dest, fs::Permissions::from_mode(target_mode))?;
    Ok(())
}

/// Validate that `link_path` is a symlink pointing specifically to
/// `<public_root>/<64-hex-sha256>/claude.app` (`Sources/claude_updates.py::linked_snapshot`).
pub fn validate_linked_snapshot_target(
    link_path: &Path,
    public_root: &Path,
) -> Result<(String, PathBuf), SantaError> {
    let meta = fs::symlink_metadata(link_path)?;
    if !meta.file_type().is_symlink() {
        return Err(SantaError::InvalidPath(format!(
            "{} is not a symlink",
            link_path.display()
        )));
    }
    let dest = fs::read_link(link_path)?;
    let is_claude_app = dest.file_name() == Some(OsStr::new("claude.app"));
    let hash_dir = dest.parent();
    let hash_name = hash_dir
        .and_then(Path::file_name)
        .and_then(OsStr::to_str)
        .unwrap_or("");
    let parent_root = hash_dir.and_then(Path::parent);
    if !is_claude_app || !is_valid_sha256_hex(hash_name) || parent_root != Some(public_root) {
        return Err(SantaError::SymlinkNotAllowed(format!(
            "内置 CLI 指向未知目录，未覆盖: {}",
            dest.display()
        )));
    }
    Ok((hash_name.to_owned(), dest))
}

/// Atomic staging, verification, linking, and rollback manager for published
/// read-only Claude Code CLI releases (`0754`, SHA-256 directory naming).
#[derive(Debug, Clone)]
pub struct PublishedCliStager {
    policy: PublishedStagePolicy,
}

impl PublishedCliStager {
    pub fn new(policy: PublishedStagePolicy) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> &PublishedStagePolicy {
        &self.policy
    }

    /// Stage `source` in an isolated `0o700` directory, verify its Anthropic
    /// `com.anthropic.claude-code` signature, compute its SHA-256 digest, and
    /// atomically publish into `<public_root>/<sha256>/`.
    ///
    /// On ANY error, the temporary staging directory is automatically removed
    /// and `<public_root>` remains completely untouched.
    pub fn stage_and_publish(
        &self,
        source: &Path,
        kind: PublishedKind,
        expected_sha256: Option<&str>,
    ) -> Result<PublishedRelease, SantaError> {
        self.stage_and_publish_with_hooks(
            source,
            kind,
            expected_sha256,
            |target| {
                verify_anthropic_binary_with_expected(target, CLAUDE_CLI_IDENTIFIER).map(|_| ())
            },
            || true,
        )
    }

    /// Testable core of [`Self::stage_and_publish`] accepting injectable
    /// signature verification and freshness (`still_current`) hooks while
    /// enforcing every `O_NOFOLLOW`, `0754`/`0644`/`0755`, SHA-256, and atomic
    /// staging/rollback invariant.
    pub fn stage_and_publish_with_hooks<FV, FC>(
        &self,
        source: &Path,
        kind: PublishedKind,
        expected_sha256: Option<&str>,
        mut verify_sig: FV,
        mut still_current: FC,
    ) -> Result<PublishedRelease, SantaError>
    where
        FV: FnMut(&Path) -> Result<(), SantaError>,
        FC: FnMut() -> bool,
    {
        validate_absolute_path_syntax(source)?;
        if let Some(exp) = expected_sha256 {
            if !is_valid_sha256_hex(exp) {
                return Err(SantaError::InvalidPath(format!(
                    "expected SHA-256 must be 64 lowercase hex chars: {exp}"
                )));
            }
        }
        validate_public_dir_with_policy(&self.policy)?;

        let temp = SecureTempDir::create_in(&self.policy.staging_parent, ".cm-publish-")?;
        let stage = temp.path().join("verified");
        create_dir_strict(&stage, 0o700)?;

        let staged_exe = match kind {
            PublishedKind::Bundle => {
                // Ensure source bundle itself is not a symlink.
                let bundle_fd = open_nofollow_fd(source, true)?;
                drop(bundle_fd);
                let bundle_root = stage.join("claude.app");
                for &(rel, required) in &PUBLISHED_BUNDLE_FILES {
                    let src_item = source.join(rel);
                    let dst_item = bundle_root.join(rel);
                    let is_exe = rel == PUBLISHED_BUNDLE_EXE_REL;
                    match clone_staged_file(&src_item, &dst_item, &self.policy, is_exe) {
                        Ok(()) => {}
                        Err(SantaError::Io(_)) if !required && fs::symlink_metadata(&src_item).is_err() => {
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                let exe = bundle_root.join(PUBLISHED_BUNDLE_EXE_REL);
                verify_sig(&bundle_root)?;
                verify_sig(&exe)?;
                exe
            }
            PublishedKind::Native => {
                let exe = stage.join(PUBLISHED_NATIVE_EXE_NAME);
                clone_staged_file(source, &exe, &self.policy, true)?;
                verify_sig(&exe)?;
                exe
            }
        };

        // Set staged directory permissions to 0755 (and root ownership in prod)
        // before atomic publication.
        for ancestor in staged_exe.ancestors().skip(1) {
            if self.policy.enforce_root_ownership {
                chown_path_nofollow(ancestor, 0, 0)?;
            }
            fs::set_permissions(ancestor, fs::Permissions::from_mode(PUBLISHED_DIR_MODE))?;
            if ancestor == stage {
                break;
            }
        }

        let key = sha256_file(&staged_exe)?;
        if let Some(exp) = expected_sha256 {
            if key != exp {
                return Err(SantaError::DigestMismatch {
                    expected: exp.to_owned(),
                    observed: key,
                });
            }
        }

        if !still_current() {
            return Err(SantaError::StateChanged(
                "复核期间检测到版本或保护状态变化".to_owned(),
            ));
        }

        validate_public_dir_with_policy(&self.policy)?;
        let target_dir = self.policy.public_root.join(&key);
        let rel_exe = staged_exe
            .strip_prefix(&stage)
            .map_err(|e| SantaError::InvalidPath(e.to_string()))?
            .to_path_buf();

        let mut reused_existing = false;
        if fs::symlink_metadata(&target_dir).is_err() {
            if let Err(rename_err) = fs::rename(&stage, &target_dir) {
                // Concurrent publish may have raced and created `target_dir`.
                if fs::symlink_metadata(&target_dir)
                    .map(|m| m.is_dir())
                    .unwrap_or(false)
                {
                    reused_existing = true;
                } else {
                    return Err(SantaError::Io(format!(
                        "atomic publish rename {} -> {}: {rename_err}",
                        stage.display(),
                        target_dir.display()
                    )));
                }
            }
        } else {
            // Confirm existing target is a real directory with no symlink components.
            let target_fd = open_nofollow_fd(&target_dir, true)?;
            drop(target_fd);
            reused_existing = true;
        }

        let installed_exe = target_dir.join(&rel_exe);
        let validated = match validate_published_binary(&installed_exe, &self.policy) {
            Ok(p) => p,
            Err(err) => {
                // If we just moved a brand-new directory in and validation failed,
                // roll it back so no invalid directory remains visible.
                if !reused_existing {
                    let _ = self.rollback_published_dir(&key);
                }
                return Err(err);
            }
        };

        if reused_existing {
            let observed = sha256_file(&validated)?;
            if observed != key {
                return Err(SantaError::DigestMismatch {
                    expected: key,
                    observed,
                });
            }
            let verify_target = match kind {
                PublishedKind::Bundle => target_dir.join("claude.app"),
                PublishedKind::Native => validated.clone(),
            };
            verify_sig(&verify_target)?;
        }

        Ok(PublishedRelease {
            sha256: key,
            release_dir: target_dir,
            executable_path: validated,
            kind,
            reused_existing,
        })
    }

    /// Look up an already-published verified CLI executable matching `source`'s
    /// SHA-256 digest, checking that `source` does not change while hashing.
    pub fn lookup_published(
        &self,
        source: &Path,
        kind: PublishedKind,
    ) -> Result<Option<PathBuf>, SantaError> {
        validate_absolute_path_syntax(source)?;
        if fs::symlink_metadata(&self.policy.public_root).is_err() {
            return Ok(None);
        }
        validate_public_dir_with_policy(&self.policy)?;
        let before = FileFingerprint::capture_nofollow(source)?;
        let digest = sha256_file(source)?;
        let after = FileFingerprint::capture_nofollow(source)?;
        if after != before {
            return Err(SantaError::FingerprintChanged(
                "CLI 在复核过程中发生变化".to_owned(),
            ));
        }
        let candidate = self
            .policy
            .public_root
            .join(&digest)
            .join(kind.relative_executable_path());
        if fs::symlink_metadata(&candidate).is_ok() {
            let validated = validate_published_binary(&candidate, &self.policy)?;
            Ok(Some(validated))
        } else {
            Ok(None)
        }
    }

    /// Atomically exchange a live bundle directory (`.../claude.app`) with a
    /// symlink pointing to the verified read-only bundle inside
    /// `<public_root>/<sha256>/claude.app`, preserving the displaced original
    /// at `.clash-monitor-original` (and archiving any older backup via
    /// `RENAME_EXCL`) with automatic rollback on post-swap mismatch.
    pub fn link_bundle_atomic<FV>(
        &self,
        bundle_dir: &Path,
        published_exe: &Path,
        mut verify_sig: FV,
    ) -> Result<(), SantaError>
    where
        FV: FnMut(&Path) -> Result<(), SantaError>,
    {
        self.link_bundle_atomic_with_post_hook(bundle_dir, published_exe, &mut verify_sig, |_| Ok(()))
    }

    /// Same as [`Self::link_bundle_atomic`] with an extra post-swap validation
    /// hook (used in tests to verify automatic atomic rollback on fault).
    pub fn link_bundle_atomic_with_post_hook<FV, FP>(
        &self,
        bundle_dir: &Path,
        published_exe: &Path,
        verify_sig: &mut FV,
        post_check: FP,
    ) -> Result<(), SantaError>
    where
        FV: FnMut(&Path) -> Result<(), SantaError>,
        FP: FnOnce(&Path) -> Result<(), SantaError>,
    {
        validate_absolute_path_syntax(bundle_dir)?;
        if bundle_dir.file_name() != Some(OsStr::new("claude.app")) {
            return Err(SantaError::InvalidPath(format!(
                "CLI 下载包目录名必须为 claude.app: {}",
                bundle_dir.display()
            )));
        }
        // Ensure `bundle_dir` is a real directory with no symlink components.
        let dir_fd = open_nofollow_fd(bundle_dir, true)?;
        drop(dir_fd);

        let validated_exe = validate_published_binary(published_exe, &self.policy)?;
        let published_app = validated_exe
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .ok_or_else(|| SantaError::InvalidPath("invalid published bundle path".to_owned()))?;
        let expected_hash = published_app
            .parent()
            .and_then(Path::file_name)
            .and_then(OsStr::to_str)
            .ok_or_else(|| SantaError::InvalidPath("missing SHA-256 parent directory".to_owned()))?;
        if !is_valid_sha256_hex(expected_hash) {
            return Err(SantaError::InvalidPath(format!(
                "published parent directory is not a SHA-256 digest: {expected_hash}"
            )));
        }

        let source_exe = bundle_dir.join(PUBLISHED_BUNDLE_EXE_REL);
        let before = FileFingerprint::capture_nofollow(&source_exe)?;
        verify_sig(&validated_exe)?;
        let observed_hash = sha256_file(&source_exe)?;
        if observed_hash != expected_hash {
            return Err(SantaError::DigestMismatch {
                expected: expected_hash.to_owned(),
                observed: observed_hash,
            });
        }

        let parent = bundle_dir
            .parent()
            .ok_or_else(|| SantaError::InvalidPath("bundle_dir missing parent".to_owned()))?;
        let saved = parent.join(ORIGINAL_BACKUP_NAME);
        if let Ok(saved_meta) = fs::symlink_metadata(&saved) {
            if saved_meta.file_type().is_symlink() || !saved_meta.is_dir() {
                return Err(SantaError::InvalidOwnershipOrMode(
                    "发现不匹配的原件，未覆盖".to_owned(),
                ));
            }
            let archive = parent.join(format!("{PREVIOUS_ARCHIVE_PREFIX}{}", random_hex(12)));
            atomic_rename_excl(&saved, &archive)?;
        }

        std::os::unix::fs::symlink(published_app, &saved)?;
        let cleanup_symlink = |p: &Path, expected_target: &Path| {
            if let Ok(m) = fs::symlink_metadata(p) {
                if m.file_type().is_symlink() {
                    if let Ok(t) = fs::read_link(p) {
                        if t == expected_target {
                            let _ = fs::remove_file(p);
                        }
                    }
                }
            }
        };

        if FileFingerprint::capture_nofollow(&source_exe)? != before {
            cleanup_symlink(&saved, published_app);
            return Err(SantaError::FingerprintChanged(
                "切换前 CLI 版本已变化".to_owned(),
            ));
        }

        if let Err(err) = atomic_swap(bundle_dir, &saved) {
            cleanup_symlink(&saved, published_app);
            return Err(err);
        }

        // Post-swap invariant verification with automatic atomic rollback.
        let post_result: Result<(), SantaError> = (|| {
            let saved_meta = fs::symlink_metadata(&saved)?;
            if saved_meta.file_type().is_symlink() || !saved_meta.is_dir() {
                return Err(SantaError::StateChanged(
                    "切换后备份目录异常".to_owned(),
                ));
            }
            if FileFingerprint::capture_nofollow(&saved.join(PUBLISHED_BUNDLE_EXE_REL))? != before {
                return Err(SantaError::FingerprintChanged(
                    "切换期间 CLI 版本已变化".to_owned(),
                ));
            }
            let link_target = fs::read_link(bundle_dir)?;
            if link_target != published_app {
                return Err(SantaError::StateChanged(
                    "切换后符号链接目标不匹配".to_owned(),
                ));
            }
            post_check(bundle_dir)
        })();

        if let Err(primary_err) = post_result {
            if fs::symlink_metadata(bundle_dir)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
                && fs::read_link(bundle_dir).ok().as_deref() == Some(published_app)
            {
                if let Err(rb_err) = atomic_swap(bundle_dir, &saved) {
                    return Err(SantaError::RollbackFailed {
                        primary: primary_err.to_string(),
                        rollback: rb_err.to_string(),
                    });
                }
            }
            cleanup_symlink(&saved, published_app);
            return Err(primary_err);
        }

        Ok(())
    }

    /// Safely roll back a linked bundle (`bundle_dir` symlink -> `<public_root>/<sha256>/claude.app`)
    /// by atomically swapping `.clash-monitor-original` back into place via
    /// `RENAME_SWAP` and removing the old symlink, restoring the original inode.
    pub fn rollback_bundle_link(&self, bundle_dir: &Path) -> Result<(), SantaError> {
        validate_absolute_path_syntax(bundle_dir)?;
        let (_hash, _dest) = validate_linked_snapshot_target(bundle_dir, &self.policy.public_root)?;
        let parent = bundle_dir
            .parent()
            .ok_or_else(|| SantaError::InvalidPath("bundle_dir missing parent".to_owned()))?;
        let saved = parent.join(ORIGINAL_BACKUP_NAME);
        let saved_meta = fs::symlink_metadata(&saved).map_err(|_| {
            SantaError::InvalidPath("缺少内置 CLI 原件，已停止恢复".to_owned())
        })?;
        if saved_meta.file_type().is_symlink() || !saved_meta.is_dir() {
            return Err(SantaError::InvalidOwnershipOrMode(
                "内置 CLI 原件目录异常，已停止恢复".to_owned(),
            ));
        }
        atomic_swap(bundle_dir, &saved)?;
        // `saved` now holds the displaced symlink; unlink only if it is a symlink.
        let displaced = fs::symlink_metadata(&saved)?;
        if displaced.file_type().is_symlink() {
            fs::remove_file(&saved)?;
        }
        Ok(())
    }

    /// Safely remove a specific published SHA-256 release directory from
    /// `public_root` by atomically renaming it out of sight first, preventing
    /// readers from ever seeing a half-deleted directory.
    pub fn rollback_published_dir(&self, sha256: &str) -> Result<bool, SantaError> {
        if !is_valid_sha256_hex(sha256) {
            return Err(SantaError::InvalidPath(format!(
                "refusing to rollback non-SHA-256 directory name: {sha256}"
            )));
        }
        validate_public_dir_with_policy(&self.policy)?;
        let target = self.policy.public_root.join(sha256);
        let meta = match fs::symlink_metadata(&target) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(SantaError::Io(err.to_string())),
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(SantaError::SymlinkNotAllowed(format!(
                "refusing to remove non-directory or symlink {}",
                target.display()
            )));
        }
        // Move atomically into a private staging temp dir before recursive removal.
        let graveyard = SecureTempDir::create_in(&self.policy.staging_parent, ".cm-rollback-")?;
        let moved = graveyard.path().join(sha256);
        fs::rename(&target, &moved)?;
        drop(graveyard);
        Ok(true)
    }

    /// Atomically promote `staged_dir` to `live_dir` (via `rename` on first
    /// install or `RENAME_SWAP` on upgrade), verify `live_dir` with `verify_live`,
    /// and automatically swap back to the previous release if verification fails.
    pub fn atomic_swap_release<FV>(
        staged_dir: &Path,
        live_dir: &Path,
        verify_live: FV,
    ) -> Result<(), SantaError>
    where
        FV: FnOnce(&Path) -> Result<(), SantaError>,
    {
        validate_absolute_path_syntax(staged_dir)?;
        validate_absolute_path_syntax(live_dir)?;
        let had_previous = fs::symlink_metadata(live_dir).is_ok();
        if had_previous {
            atomic_swap(staged_dir, live_dir)?;
        } else {
            atomic_rename_excl(staged_dir, live_dir)?;
        }

        if let Err(primary_err) = verify_live(live_dir) {
            let rb_res = if had_previous {
                atomic_swap(staged_dir, live_dir)
            } else {
                fs::rename(live_dir, staged_dir).map_err(|e| SantaError::Io(e.to_string()))
            };
            if let Err(rb_err) = rb_res {
                return Err(SantaError::RollbackFailed {
                    primary: primary_err.to_string(),
                    rollback: rb_err.to_string(),
                });
            }
            return Err(primary_err);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Unit Tests (No Root, No Network Required)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn test_tempdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("cm-santa-test-")
            .tempdir_in("/private/tmp")
            .expect("create tempdir under /private/tmp")
    }

    fn full_valid_status_json(signingid_rules: u64) -> String {
        serde_json::json!({
            "daemon": {
                "driver_connected": true,
                "mode": "Monitor",
                "static_rules": false
            },
            "rule_types": {
                "binary_rules": 0,
                "cdhash_rules": 0,
                "certificate_rules": 0,
                "compiler_rules": 0,
                "transitive_rules": 0,
                "teamid_rules": 0,
                "signingid_rules": signingid_rules
            },
            "sync": {
                "enabled": false,
                "server": ""
            }
        })
        .to_string()
    }

    fn full_valid_rules_json(uid: u32) -> String {
        let specs = expected_santa_rules(uid).expect("valid uid");
        serde_json::json!({ "rules": specs }).to_string()
    }

    fn make_stat_with(mode: u16, uid: u32, gid: u32, size: i64) -> libc::stat {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        st.st_dev = 1;
        st.st_ino = 42;
        st.st_mode = mode;
        st.st_nlink = 1;
        st.st_uid = uid;
        st.st_gid = gid;
        st.st_size = size;
        st
    }

    #[test]
    fn constants_and_14_pinned_identities_match_status_c_and_santa_policy() {
        assert_eq!(ANTHROPIC_TEAM, "Q6L2SF6YDW");
        assert_eq!(SANTA_TEAM, "ZMCG7MLDV9");
        assert_eq!(CLAUDE_SIGNING_IDENTITIES.len(), 14);

        let expected = [
            "com.anthropic.claude-code",
            "com.anthropic.claudefordesktop",
            "com.anthropic.claudefordesktop.helper",
            "com.anthropic.claude.ios-sim",
            "chrome-native-host",
            "app-cu-helper",
            "claude-ssh-askpass",
            "permission-fixer",
            "disclaimer",
            "chrome_crashpad_handler",
            "ShipIt",
            "app_shim_loader",
            "spawn-helper",
            "github-mcp-server",
        ];
        assert_eq!(CLAUDE_SIGNING_IDENTITIES, expected);

        let unique: HashSet<&str> = CLAUDE_SIGNING_IDENTITIES.iter().copied().collect();
        assert_eq!(unique.len(), 14);

        for &id in &CLAUDE_SIGNING_IDENTITIES {
            assert!(is_allowed_claude_identifier(id), "missing {id}");
            assert!(
                is_allowed_anthropic_identity(ANTHROPIC_TEAM, id),
                "FFI cm_claude_identity parity failed for {id}"
            );
            assert!(
                !is_allowed_anthropic_identity(SANTA_TEAM, id),
                "wrong team must be rejected for {id}"
            );
            assert!(!is_allowed_anthropic_identity("WRONGTEAM1", id));
        }

        // Case sensitivity and non-allowlisted Anthropic IDs must be rejected.
        assert!(!is_allowed_claude_identifier("shipit"));
        assert!(!is_allowed_claude_identifier("com.anthropic.unknown"));
        assert!(!is_allowed_claude_identifier(""));
        assert!(!is_allowed_anthropic_identity(
            ANTHROPIC_TEAM,
            "com.anthropic.unknown"
        ));
    }

    #[test]
    fn expected_rules_and_uid_boundaries_match_santa_policy() {
        for bad_uid in [0, 1, 499, 2500, 65534, u32::MAX] {
            assert!(matches!(
                expected_santa_rules(bad_uid),
                Err(SantaError::InvalidUid(_))
            ));
        }
        assert!(expected_santa_rules(500).is_ok());
        assert!(expected_santa_rules(2499).is_ok());

        let rules = expected_santa_rules(501).expect("uid 501 valid");
        assert_eq!(rules.len(), 14);
        for rule in &rules {
            assert_eq!(rule.rule_type, "SIGNINGID");
            assert!(rule.identifier.starts_with("Q6L2SF6YDW:"));
            assert_eq!(rule.policy, "CEL");
            assert_eq!(rule.comment, SANTA_RULE_TAG);
            assert_eq!(rule.custom_msg, SANTA_CUSTOM_MSG);
            if rule.identifier == "Q6L2SF6YDW:com.anthropic.claude-code" {
                assert_eq!(
                    rule.cel_expr,
                    "euid == 501 && (path.startsWith(\"/private/var/ClashMonitor-501/\") || path.startsWith(\"/private/var/ClashMonitor-501-verified-cli/\"))"
                );
            } else {
                assert_eq!(
                    rule.cel_expr,
                    "euid == 501 && path.startsWith(\"/private/var/ClashMonitor-501/\")"
                );
            }
        }
    }

    #[test]
    fn codesign_metadata_parser_validates_strictly() {
        let valid = "\
Executable=/Applications/Santa.app/Contents/MacOS/santactl
Identifier=com.northpolesec.santa.ctl
Format=Mach-O universal (x86_64 arm64)
CDHash=a505bd909ae8a9b06d7d8e38700e89aec8c5dd82
TeamIdentifier=ZMCG7MLDV9
Sealed Resources=none
";
        let meta = parse_codesign_metadata(valid).expect("valid codesign metadata");
        assert_eq!(meta.identifier, "com.northpolesec.santa.ctl");
        assert_eq!(meta.team_id, SANTA_TEAM);
        assert_eq!(
            meta.cdhash.as_deref(),
            Some("a505bd909ae8a9b06d7d8e38700e89aec8c5dd82")
        );

        // Unset TeamIdentifier (e.g. ad-hoc or Apple platform binary) fails closed.
        let unset = "Identifier=com.apple.true\nTeamIdentifier=not set\n";
        assert!(matches!(
            parse_codesign_metadata(unset),
            Err(SantaError::CodeSignFailed(_))
        ));

        // Duplicate TeamIdentifier or Identifier fails closed.
        let dup_team =
            "Identifier=com.anthropic.claude-code\nTeamIdentifier=Q6L2SF6YDW\nTeamIdentifier=EVIL123456\n";
        assert!(matches!(
            parse_codesign_metadata(dup_team),
            Err(SantaError::CodeSignFailed(_))
        ));

        let dup_id =
            "Identifier=com.anthropic.claude-code\nIdentifier=evil\nTeamIdentifier=Q6L2SF6YDW\n";
        assert!(matches!(
            parse_codesign_metadata(dup_id),
            Err(SantaError::CodeSignFailed(_))
        ));

        // Missing fields fail closed.
        assert!(parse_codesign_metadata("TeamIdentifier=Q6L2SF6YDW\n").is_err());
        assert!(parse_codesign_metadata("Identifier=com.anthropic.claude-code\n").is_err());
    }

    #[test]
    fn validate_santactl_stat_checks_root_mode_and_nofollow() {
        let fake_path = Path::new("/Applications/Santa.app/Contents/MacOS/santactl");

        // Good root-owned 0755 regular file passes stat check.
        let good = make_stat_with(libc::S_IFREG | 0o755, 0, 0, 1024);
        assert!(validate_santactl_file_stat(&good, fake_path).is_ok());

        // Non-root owner rejected.
        let non_root = make_stat_with(libc::S_IFREG | 0o755, 501, 20, 1024);
        assert!(matches!(
            validate_santactl_file_stat(&non_root, fake_path),
            Err(SantaError::InvalidOwnershipOrMode(_))
        ));

        // Group-writable (0775) and world-writable (0757) rejected.
        for bad_mode in [0o775u16, 0o757, 0o777, 0o764, 0o746] {
            let st = make_stat_with(libc::S_IFREG | bad_mode, 0, 0, 1024);
            assert!(
                matches!(
                    validate_santactl_file_stat(&st, fake_path),
                    Err(SantaError::InvalidOwnershipOrMode(_))
                ),
                "mode {bad_mode:04o} must be rejected"
            );
        }

        // Setuid / setgid rejected.
        for special in [0o4755u16, 0o2755, 0o6755] {
            let st = make_stat_with(libc::S_IFREG | special, 0, 0, 1024);
            assert!(validate_santactl_file_stat(&st, fake_path).is_err());
        }

        // Non-executable (0644) rejected.
        let non_exec = make_stat_with(libc::S_IFREG | 0o644, 0, 0, 1024);
        assert!(validate_santactl_file_stat(&non_exec, fake_path).is_err());

        // Non-regular (directory) rejected.
        let dir_st = make_stat_with(libc::S_IFDIR | 0o755, 0, 0, 64);
        assert!(validate_santactl_file_stat(&dir_st, fake_path).is_err());

        // Parent dir validator rejects non-root or group/other writable.
        assert!(validate_root_non_writable_dir_stat(&dir_st, Path::new("/Applications/Santa.app")).is_ok());
        let bad_dir_owner = make_stat_with(libc::S_IFDIR | 0o755, 501, 20, 64);
        assert!(validate_root_non_writable_dir_stat(&bad_dir_owner, Path::new("/Applications/Santa.app")).is_err());
        let bad_dir_mode = make_stat_with(libc::S_IFDIR | 0o775, 0, 0, 64);
        assert!(validate_root_non_writable_dir_stat(&bad_dir_mode, Path::new("/Applications/Santa.app")).is_err());

        // Real filesystem checks: symlink, ancestor symlink, and non-root file.
        let td = test_tempdir();
        let target = td.path().join("real-ctl");
        fs::write(&target, b"#!/bin/sh\n").expect("write file");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).expect("chmod");
        let link = td.path().join("link-ctl");
        symlink(&target, &link).expect("symlink");

        // Direct symlink rejected by O_NOFOLLOW.
        assert!(matches!(
            validate_santactl(&link),
            Err(SantaError::SymlinkNotAllowed(_))
        ));

        // Ancestor symlink rejected by O_NOFOLLOW_ANY.
        let real_dir = td.path().join("real-dir");
        fs::create_dir(&real_dir).expect("mkdir");
        let inner = real_dir.join("santactl");
        fs::write(&inner, b"x").expect("write");
        let dir_link = td.path().join("dir-link");
        symlink(&real_dir, &dir_link).expect("dir symlink");
        assert!(matches!(
            validate_santactl(&dir_link.join("santactl")),
            Err(SantaError::SymlinkNotAllowed(_))
        ));

        // Non-root real file rejected on ownership (when running as unprivileged user).
        if unsafe { libc::geteuid() } != 0 {
            assert!(matches!(
                validate_santactl(&target),
                Err(SantaError::InvalidOwnershipOrMode(_))
            ));
        }

        // Real root-owned Apple binary `/usr/bin/true` passes O_NOFOLLOW/stat/parent
        // checks and fails cryptographic `codesign` for TeamIdentifier=ZMCG7MLDV9!
        let err = validate_santactl(Path::new("/usr/bin/true"))
            .expect_err("/usr/bin/true must fail Santa team codesign");
        assert!(
            matches!(
                err,
                SantaError::CodeSignFailed(_) | SantaError::UntrustedTeam { .. }
            ),
            "unexpected error for /usr/bin/true: {err}"
        );

        // Injected codesign runner on `/usr/bin/true` exercises the full happy path
        // and wrong-team/wrong-id failure paths without root.
        let ok = validate_santactl_with_codesign(
            Path::new("/usr/bin/true"),
            |_p, deep, req, _t| {
                assert!(deep, "santactl verification must pass --deep");
                assert!(req.contains(SANTA_TEAM));
                assert!(req.contains(SANTA_CTL_IDENTIFIER));
                Ok(CodesignMetadata {
                    identifier: SANTA_CTL_IDENTIFIER.to_owned(),
                    team_id: SANTA_TEAM.to_owned(),
                    cdhash: Some("deadbeef".to_owned()),
                })
            },
        )
        .expect("injected santactl verification succeeds");
        assert_eq!(ok.team_id, SANTA_TEAM);
        assert_eq!(ok.identifier, SANTA_CTL_IDENTIFIER);

        let wrong_team = validate_santactl_with_codesign(
            Path::new("/usr/bin/true"),
            |_p, _deep, _req, _t| {
                Ok(CodesignMetadata {
                    identifier: SANTA_CTL_IDENTIFIER.to_owned(),
                    team_id: ANTHROPIC_TEAM.to_owned(),
                    cdhash: None,
                })
            },
        );
        assert!(matches!(
            wrong_team,
            Err(SantaError::UntrustedTeam {
                expected: SANTA_TEAM,
                ..
            })
        ));
    }

    #[test]
    fn verify_anthropic_binary_enforces_team_allowlist_and_toctou() {
        let td = test_tempdir();
        let bin = td.path().join("claude");
        fs::write(&bin, b"binary-v1").expect("write");
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod");

        // Relative path rejected.
        assert!(matches!(
            verify_anthropic_binary(Path::new("relative/claude")),
            Err(SantaError::InvalidPath(_))
        ));

        // Symlink rejected.
        let link = td.path().join("claude-link");
        symlink(&bin, &link).expect("symlink");
        assert!(matches!(
            verify_anthropic_binary(&link),
            Err(SantaError::SymlinkNotAllowed(_))
        ));

        // Real Apple-signed `/usr/bin/true` rejected (not Anthropic team).
        let apple_err = verify_anthropic_binary(Path::new("/usr/bin/true"))
            .expect_err("/usr/bin/true must fail Anthropic verification");
        assert!(
            matches!(
                apple_err,
                SantaError::CodeSignFailed(_) | SantaError::UntrustedTeam { .. }
            ),
            "unexpected error for /usr/bin/true: {apple_err}"
        );

        // All 14 pinned identifiers succeed with TeamIdentifier=Q6L2SF6YDW.
        for &id in &CLAUDE_SIGNING_IDENTITIES {
            let verified = verify_anthropic_binary_impl(
                &bin,
                None,
                |_p, _t| {
                    Ok(CodesignMetadata {
                        identifier: id.to_owned(),
                        team_id: ANTHROPIC_TEAM.to_owned(),
                        cdhash: Some("0123456789abcdef".to_owned()),
                    })
                },
                |_p, deep, req, _t| {
                    assert_eq!(deep, id == CLAUDE_DESKTOP_IDENTIFIER);
                    assert!(req.contains(ANTHROPIC_TEAM));
                    assert!(req.contains(id));
                    Ok(CodesignMetadata {
                        identifier: id.to_owned(),
                        team_id: ANTHROPIC_TEAM.to_owned(),
                        cdhash: Some("0123456789abcdef".to_owned()),
                    })
                },
            )
            .unwrap_or_else(|e| panic!("identifier {id} should verify: {e}"));
            assert_eq!(verified.team_id, ANTHROPIC_TEAM);
            assert_eq!(verified.identifier, id);
        }

        // Unknown identifier even with valid Anthropic team is rejected!
        let disallowed = verify_anthropic_binary_impl(
            &bin,
            None,
            |_p, _t| {
                Ok(CodesignMetadata {
                    identifier: "com.anthropic.unlisted-tool".to_owned(),
                    team_id: ANTHROPIC_TEAM.to_owned(),
                    cdhash: None,
                })
            },
            |_p, _deep, _req, _t| unreachable!("verify must not run for unlisted identifier"),
        );
        assert!(matches!(disallowed, Err(SantaError::DisallowedIdentifier(_))));

        // Wrong team even with allowed identifier is rejected!
        let bad_team = verify_anthropic_binary_impl(
            &bin,
            None,
            |_p, _t| {
                Ok(CodesignMetadata {
                    identifier: CLAUDE_CLI_IDENTIFIER.to_owned(),
                    team_id: "EVILTEAM99".to_owned(),
                    cdhash: None,
                })
            },
            |_p, _deep, _req, _t| unreachable!("verify must not run for wrong team"),
        );
        assert!(matches!(
            bad_team,
            Err(SantaError::UntrustedTeam {
                expected: ANTHROPIC_TEAM,
                ..
            })
        ));

        // Mid-verification file swap (TOCTOU) is caught by fingerprint check!
        let swap_src = td.path().join("claude-v2");
        fs::write(&swap_src, b"swapped-binary-v2").expect("write swap");
        let toctou = verify_anthropic_binary_impl(
            &bin,
            Some(CLAUDE_CLI_IDENTIFIER),
            |_p, _t| unreachable!(),
            |p, _deep, _req, _t| {
                fs::rename(&swap_src, p).expect("simulate atomic replacement mid-check");
                Ok(CodesignMetadata {
                    identifier: CLAUDE_CLI_IDENTIFIER.to_owned(),
                    team_id: ANTHROPIC_TEAM.to_owned(),
                    cdhash: None,
                })
            },
        );
        assert!(matches!(toctou, Err(SantaError::FingerprintChanged(_))));
    }

    #[test]
    fn santa_auditor_json_parser_happy_path_and_case_insensitive_rules() {
        let auditor = SantaAuditor::new(501).expect("auditor");
        let status_json = full_valid_status_json(14);
        let rules_json = full_valid_rules_json(501);

        let sample = auditor.evaluate_json(&status_json, &rules_json);
        assert!(sample.ok, "expected ok sample, got: {sample:?}");
        assert_eq!(sample.rules_verified, 14);
        assert_eq!(sample.detail, "已核验 14 条 Claude 签名规则");

        // Unrelated SIGNINGID rule + mixed-case keys are accepted cleanly.
        let mut specs = expected_santa_rules(501).expect("specs");
        let first = specs.remove(0);
        let mut mixed_rules: Vec<Value> = specs
            .into_iter()
            .map(|s| serde_json::to_value(s).unwrap())
            .collect();
        mixed_rules.push(serde_json::json!({
            "RULE_TYPE": "signingid",
            "Identifier": first.identifier,
            "Policy": "cel",
            "CEL_EXPR": first.cel_expr,
            "Comment": first.comment,
            "extra_santa_field": 123
        }));
        mixed_rules.push(serde_json::json!({
            "rule_type": "SIGNINGID",
            "identifier": "OTHERTEAM1:com.example.other",
            "policy": "ALLOWLIST",
            "comment": "unrelated admin rule"
        }));
        let mixed_json = serde_json::json!({ "rules": mixed_rules }).to_string();
        let sample2 = auditor.evaluate_json(&full_valid_status_json(15), &mixed_json);
        assert!(sample2.ok, "unrelated rule must be ignored: {sample2:?}");
        assert_eq!(sample2.rules_verified, 14);
    }

    #[test]
    fn santa_auditor_detects_all_policy_conflicts() {
        let auditor = SantaAuditor::new(501).expect("auditor");
        let valid_rules = full_valid_rules_json(501);

        // 1. Non-Monitor modes (Lockdown, Standalone, Unknown).
        for mode in ["Lockdown", "Standalone", "Unknown", ""] {
            let status_json = serde_json::json!({
                "daemon": { "mode": mode, "static_rules": 0 },
                "sync": { "server": "" },
                "rule_types": { "binary_rules": 0, "cdhash_rules": 0, "signingid_rules": 14 }
            })
            .to_string();
            let st = parse_status_json(&status_json).expect("parse status");
            assert!(matches!(
                check_status_conflicts(&st),
                Err(SantaError::PolicyConflict(PolicyConflict::NonMonitorMode { .. }))
            ));
            let sample = auditor.evaluate_json(&status_json, &valid_rules);
            assert!(!sample.ok);
            assert_eq!(sample.rules_verified, 0);
            assert!(sample.detail.contains("Monitor"));
        }

        // 2. Cloud sync enabled (via `sync.enabled: true` or non-empty `sync.server`).
        for sync_obj in [
            serde_json::json!({ "enabled": true, "server": "" }),
            serde_json::json!({ "enabled": false, "server": "https://santa.corp.example" }),
            serde_json::json!({ "server": "management" }),
        ] {
            let status_json = serde_json::json!({
                "daemon": { "mode": "Monitor", "static_rules": false },
                "sync": sync_obj,
                "rule_types": { "binary_rules": 0, "cdhash_rules": 0, "signingid_rules": 14 }
            })
            .to_string();
            let st = parse_status_json(&status_json).expect("parse status");
            assert!(matches!(
                check_status_conflicts(&st),
                Err(SantaError::PolicyConflict(PolicyConflict::CloudSyncEnabled { .. }))
            ));
            let sample = auditor.evaluate_json(&status_json, &valid_rules);
            assert!(!sample.ok);
            assert_eq!(sample.rules_verified, 0);
        }

        // 3. Static rules (boolean true, integer 1, or non-empty array).
        for static_val in [
            serde_json::json!(true),
            serde_json::json!(1),
            serde_json::json!(["rule1"]),
        ] {
            let status_json = serde_json::json!({
                "daemon": { "mode": "Monitor", "static_rules": static_val },
                "sync": { "enabled": false, "server": "" },
                "rule_types": { "binary_rules": 0, "cdhash_rules": 0, "signingid_rules": 14 }
            })
            .to_string();
            let st = parse_status_json(&status_json).expect("parse status");
            assert!(matches!(
                check_status_conflicts(&st),
                Err(SantaError::PolicyConflict(PolicyConflict::StaticRulesConfigured))
            ));
        }

        // 4. Higher-priority binary_rules / cdhash_rules in status.rule_types.
        for (bin_cnt, cd_cnt) in [(1, 0), (0, 2), (3, 1)] {
            let status_json = serde_json::json!({
                "daemon": { "mode": "Monitor", "static_rules": false },
                "rule_types": { "binary_rules": bin_cnt, "cdhash_rules": cd_cnt, "signingid_rules": 14 }
            })
            .to_string();
            let sample = auditor.evaluate_json(&status_json, &valid_rules);
            assert!(!sample.ok);
            assert_eq!(sample.rules_verified, 0);
            assert!(sample.detail.contains("优先级更高"));
        }

        // 5. Higher-priority BINARY / CDHASH rule present directly in rule list
        //    (even if status.rule_types reported 0).
        for higher_type in ["BINARY", "cdhash"] {
            let mut specs: Vec<Value> = expected_santa_rules(501)
                .unwrap()
                .into_iter()
                .map(|s| serde_json::to_value(s).unwrap())
                .collect();
            specs.push(serde_json::json!({
                "rule_type": higher_type,
                "identifier": "0".repeat(64),
                "policy": "ALLOWLIST"
            }));
            let rules_json = serde_json::json!({ "rules": specs }).to_string();
            let sample = auditor.evaluate_json(&full_valid_status_json(14), &rules_json);
            assert!(!sample.ok);
            assert_eq!(sample.rules_verified, 0);
            assert!(sample.detail.contains("优先级更高"));
        }

        // 6. Conflicting SIGNINGID rule (policy, cel_expr, comment, or duplicate).
        let base_rules = expected_santa_rules(501).unwrap();
        let conflict_variants: Vec<Vec<SantaRule>> = vec![
            // Wrong policy
            base_rules
                .iter()
                .enumerate()
                .map(|(i, s)| SantaRule {
                    rule_type: s.rule_type.clone(),
                    identifier: s.identifier.clone(),
                    policy: if i == 0 { "ALLOWLIST".to_owned() } else { s.policy.clone() },
                    cel_expr: Some(s.cel_expr.clone()),
                    comment: Some(s.comment.clone()),
                    custom_msg: Some(s.custom_msg.clone()),
                })
                .collect(),
            // Wrong cel_expr
            base_rules
                .iter()
                .enumerate()
                .map(|(i, s)| SantaRule {
                    rule_type: s.rule_type.clone(),
                    identifier: s.identifier.clone(),
                    policy: s.policy.clone(),
                    cel_expr: Some(if i == 0 { "true".to_owned() } else { s.cel_expr.clone() }),
                    comment: Some(s.comment.clone()),
                    custom_msg: Some(s.custom_msg.clone()),
                })
                .collect(),
            // Wrong comment tag
            base_rules
                .iter()
                .enumerate()
                .map(|(i, s)| SantaRule {
                    rule_type: s.rule_type.clone(),
                    identifier: s.identifier.clone(),
                    policy: s.policy.clone(),
                    cel_expr: Some(s.cel_expr.clone()),
                    comment: Some(if i == 0 { "someone else".to_owned() } else { s.comment.clone() }),
                    custom_msg: Some(s.custom_msg.clone()),
                })
                .collect(),
            // Duplicate Claude SIGNINGID rule
            {
                let mut rows: Vec<SantaRule> = base_rules
                    .iter()
                    .map(|s| SantaRule {
                        rule_type: s.rule_type.clone(),
                        identifier: s.identifier.clone(),
                        policy: s.policy.clone(),
                        cel_expr: Some(s.cel_expr.clone()),
                        comment: Some(s.comment.clone()),
                        custom_msg: Some(s.custom_msg.clone()),
                    })
                    .collect();
                rows.push(rows[0].clone());
                rows
            },
        ];

        let status = parse_status_json(&full_valid_status_json(14)).unwrap();
        for variant in conflict_variants {
            assert!(matches!(
                auditor.find_missing_rules(&variant, true),
                Err(SantaError::PolicyConflict(
                    PolicyConflict::ConflictingSigningIdRule { .. }
                ))
            ));
            let sample = auditor.evaluate(&status, &variant);
            assert!(!sample.ok);
            assert_eq!(sample.rules_verified, 0);
        }

        // 7. Legacy single-root CLI rule: rejected on audit (migrate=false),
        //    recognized as upgradeable on install (migrate=true).
        let legacy_rows: Vec<SantaRule> = base_rules
            .iter()
            .enumerate()
            .map(|(i, s)| SantaRule {
                rule_type: s.rule_type.clone(),
                identifier: s.identifier.clone(),
                policy: s.policy.clone(),
                cel_expr: Some(if i == 0 {
                    legacy_cli_cel_expr(501).unwrap()
                } else {
                    s.cel_expr.clone()
                }),
                comment: Some(s.comment.clone()),
                custom_msg: Some(s.custom_msg.clone()),
            })
            .collect();
        assert!(auditor.find_missing_rules(&legacy_rows, false).is_err());
        let to_migrate = auditor
            .find_missing_rules(&legacy_rows, true)
            .expect("legacy CLI rule should migrate");
        assert_eq!(to_migrate.len(), 1);
        assert_eq!(
            to_migrate[0].identifier,
            format!("{ANTHROPIC_TEAM}:{CLAUDE_CLI_IDENTIFIER}")
        );
    }

    #[test]
    fn santa_auditor_handles_missing_rules_malformed_json_and_monotonic_staleness() {
        let mut auditor = SantaAuditor::new(501).expect("auditor");

        // Missing 2 of 14 rules -> ok=false, rules_verified=12.
        let mut partial_specs = expected_santa_rules(501).unwrap();
        partial_specs.truncate(12);
        let partial_json = serde_json::json!({ "rules": partial_specs }).to_string();
        let sample = auditor.evaluate_json(&full_valid_status_json(12), &partial_json);
        assert!(!sample.ok);
        assert_eq!(sample.rules_verified, 12);
        assert!(sample.detail.contains("不完整"));

        // Contradictory status count (< 14) with 14 exported rules -> fail closed.
        let contradict = auditor.evaluate_json(&full_valid_status_json(10), &full_valid_rules_json(501));
        assert!(!contradict.ok);
        assert_eq!(contradict.rules_verified, 0);

        // Malformed status & rules JSON fail closed.
        assert!(parse_status_json("not json").is_err());
        assert!(parse_status_json("{}").is_err());
        assert!(parse_status_json(r#"{"daemon":{"mode":"Monitor"},"sync":"bad"}"#).is_err());
        assert!(
            parse_status_json(
                r#"{"daemon":{"mode":"Monitor","driver_connected":false},"rule_types":{"binary_rules":0,"cdhash_rules":0,"signingid_rules":14}}"#
            )
            .and_then(|s| check_status_conflicts(&s))
            .is_err()
        );
        assert!(parse_rules_json(r#"{"rules":"not-array"}"#).is_err());
        assert!(
            parse_rules_json(
                r#"{"rules":[{"rule_type":"SIGNINGID","RULE_TYPE":"BINARY","identifier":"a","policy":"CEL"}]}"#
            )
            .is_err()
        );

        // Monotonic clock staleness (using exact integer MonotonicNs).
        assert_eq!(auditor.sample_if_active(false, 100 * NS_PER_SEC), None);
        auditor.record_sample(
            SantaSample {
                ok: true,
                detail: "已核验 14 条 Claude 签名规则".to_owned(),
                rules_verified: 14,
            },
            100 * NS_PER_SEC,
        );
        // Fresh at +31.999s (< 32s).
        let fresh = auditor
            .sample_if_active(true, 131 * NS_PER_SEC + 999_999_999)
            .expect("configured");
        assert!(fresh.ok);
        assert_eq!(fresh.rules_verified, 14);

        // Stale at exact 32.000s boundary (fail-closed!).
        let stale_exact = auditor
            .sample_if_active(true, 132 * NS_PER_SEC)
            .expect("configured");
        assert!(!stale_exact.ok);
        assert_eq!(stale_exact.rules_verified, 0);
        assert!(stale_exact.detail.contains("超时"));

        // Clock skew (now < stamp) fails closed.
        let skew = auditor
            .sample_if_active(true, 99 * NS_PER_SEC)
            .expect("configured");
        assert!(!skew.ok);
        assert_eq!(skew.rules_verified, 0);
    }

    #[test]
    fn published_cli_atomic_staging_permissions_sha256_and_rollback() {
        let td = test_tempdir();
        let public_root = td.path().join("verified-cli");
        let staging_parent = td.path().join("staging");
        fs::create_dir(&public_root).expect("mkdir public");
        fs::set_permissions(&public_root, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        fs::create_dir(&staging_parent).expect("mkdir staging");
        fs::set_permissions(&staging_parent, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        let policy = PublishedStagePolicy::for_testing(
            501,
            public_root.clone(),
            staging_parent.clone(),
        )
        .expect("test policy");
        let stager = PublishedCliStager::new(policy);

        // 1. Native CLI staging: exact 0754 mode & 64-hex SHA-256 directory name.
        let src_native = td.path().join("download-claude");
        fs::write(&src_native, b"official-claude-native-v1").expect("write native");
        fs::set_permissions(&src_native, fs::Permissions::from_mode(0o755)).expect("chmod");
        let expected_hash = sha256_file(&src_native).expect("sha256");
        assert!(is_valid_sha256_hex(&expected_hash));

        let release = stager
            .stage_and_publish_with_hooks(
                &src_native,
                PublishedKind::Native,
                Some(&expected_hash),
                |_p| Ok(()),
                || true,
            )
            .expect("native stage_and_publish");
        assert_eq!(release.sha256, expected_hash);
        assert!(!release.reused_existing);
        assert_eq!(
            release.executable_path,
            public_root.join(&expected_hash).join("claude.exe")
        );
        let exe_mode = fs::metadata(&release.executable_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(exe_mode, 0o754, "published executable must be exact 0754");

        // Idempotent re-publish reuses existing verified directory cleanly.
        let again = stager
            .stage_and_publish_with_hooks(
                &src_native,
                PublishedKind::Native,
                None,
                |_p| Ok(()),
                || true,
            )
            .expect("idempotent publish");
        assert!(again.reused_existing);
        assert_eq!(again.executable_path, release.executable_path);

        // Lookup finds the published copy.
        let found = stager
            .lookup_published(&src_native, PublishedKind::Native)
            .expect("lookup");
        assert_eq!(found.as_deref(), Some(release.executable_path.as_path()));

        // 2. Signature failure rolls back staging cleanly (zero residue in public_root).
        let bad_src = td.path().join("bad-claude");
        fs::write(&bad_src, b"untrusted-binary").expect("write bad");
        let bad_hash = sha256_file(&bad_src).expect("sha256 bad");
        let sig_err = stager.stage_and_publish_with_hooks(
            &bad_src,
            PublishedKind::Native,
            None,
            |_p| Err(SantaError::CodeSignFailed("invalid signature".to_owned())),
            || true,
        );
        assert!(matches!(sig_err, Err(SantaError::CodeSignFailed(_))));
        assert!(
            fs::symlink_metadata(public_root.join(&bad_hash)).is_err(),
            "failed verification must leave zero files in public_root"
        );
        assert_eq!(
            fs::read_dir(&staging_parent).unwrap().count(),
            0,
            "staging_parent must be clean after failed publish"
        );

        // 3. Expected SHA-256 mismatch and stale `still_current` callback both
        //    abort cleanly without publishing anything.
        let wrong_hash = "0".repeat(64);
        assert!(matches!(
            stager.stage_and_publish_with_hooks(
                &bad_src,
                PublishedKind::Native,
                Some(&wrong_hash),
                |_p| Ok(()),
                || true,
            ),
            Err(SantaError::DigestMismatch { .. })
        ));
        assert!(fs::symlink_metadata(public_root.join(&bad_hash)).is_err());

        assert!(matches!(
            stager.stage_and_publish_with_hooks(
                &bad_src,
                PublishedKind::Native,
                None,
                |_p| Ok(()),
                || false,
            ),
            Err(SantaError::StateChanged(_))
        ));
        assert!(fs::symlink_metadata(public_root.join(&bad_hash)).is_err());
        assert_eq!(fs::read_dir(&staging_parent).unwrap().count(), 0);

        // 4. Symlink source rejected via O_NOFOLLOW.
        let symlink_src = td.path().join("symlink-claude");
        symlink(&src_native, &symlink_src).expect("symlink");
        assert!(matches!(
            stager.stage_and_publish_with_hooks(
                &symlink_src,
                PublishedKind::Native,
                None,
                |_p| Ok(()),
                || true,
            ),
            Err(SantaError::SymlinkNotAllowed(_))
        ));

        // 5. Tampered existing published binary fails idempotent re-publish.
        fs::write(&release.executable_path, b"corrupted-bytes").unwrap();
        assert!(matches!(
            stager.stage_and_publish_with_hooks(
                &src_native,
                PublishedKind::Native,
                None,
                |_p| Ok(()),
                || true,
            ),
            Err(SantaError::DigestMismatch { .. })
        ));
        fs::write(&release.executable_path, b"official-claude-native-v1").unwrap();
        fs::set_permissions(&release.executable_path, fs::Permissions::from_mode(0o754)).unwrap();

        // 6. Tampered mode (0755 or 0777) on published binary fails validation.
        fs::set_permissions(&release.executable_path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate_published_binary(&release.executable_path, stager.policy()).is_err());
        fs::set_permissions(&release.executable_path, fs::Permissions::from_mode(0o754)).unwrap();
        assert!(validate_published_binary(&release.executable_path, stager.policy()).is_ok());

        // 7. Rollback published dir rejects path traversal and cleans up valid SHA-256 dir.
        assert!(stager.rollback_published_dir("../escape").is_err());
        assert!(stager.rollback_published_dir("not-a-sha256").is_err());
        assert_eq!(stager.rollback_published_dir(&expected_hash).unwrap(), true);
        assert!(fs::symlink_metadata(public_root.join(&expected_hash)).is_err());
        assert_eq!(stager.rollback_published_dir(&expected_hash).unwrap(), false);
    }

    #[test]
    fn published_bundle_atomic_link_and_safe_rollback() {
        let td = test_tempdir();
        let public_root = td.path().join("verified-cli");
        let staging_parent = td.path().join("staging");
        fs::create_dir(&public_root).unwrap();
        fs::set_permissions(&public_root, fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir(&staging_parent).unwrap();
        fs::set_permissions(&staging_parent, fs::Permissions::from_mode(0o700)).unwrap();

        let policy = PublishedStagePolicy::for_testing(501, public_root.clone(), staging_parent)
            .expect("policy");
        let stager = PublishedCliStager::new(policy);

        // Build a synthetic claude.app bundle in a simulated desktop-code cache.
        let bundle = td.path().join("desktop-code/2.1.308/0000aaaa/claude.app");
        let exe = bundle.join(PUBLISHED_BUNDLE_EXE_REL);
        let plist = bundle.join("Contents/Info.plist");
        let sig_res = bundle.join("Contents/_CodeSignature/CodeResources");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::create_dir_all(sig_res.parent().unwrap()).unwrap();
        fs::write(&exe, b"official-claude-bundle-v1").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&plist, b"<plist/>").unwrap();
        fs::write(&sig_res, b"<resources/>").unwrap();
        let orig_ino = fs::metadata(&exe).unwrap().ino();

        // Publish bundle -> verify 0754 exe and 0644 metadata.
        let rel = stager
            .stage_and_publish_with_hooks(
                &bundle,
                PublishedKind::Bundle,
                None,
                |_p| Ok(()),
                || true,
            )
            .expect("publish bundle");
        assert_eq!(
            fs::metadata(&rel.executable_path).unwrap().permissions().mode() & 0o7777,
            0o754
        );
        assert_eq!(
            fs::metadata(rel.release_dir.join("claude.app/Contents/Info.plist"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644
        );

        // Fault-injected post-swap failure MUST automatically roll back via RENAME_SWAP!
        let fault = stager.link_bundle_atomic_with_post_hook(
            &bundle,
            &rel.executable_path,
            &mut |_p| Ok(()),
            |_linked| Err(SantaError::StateChanged("injected post-swap fault".to_owned())),
        );
        assert!(matches!(fault, Err(SantaError::StateChanged(_))));
        assert!(
            !fs::symlink_metadata(&bundle).unwrap().file_type().is_symlink(),
            "bundle must be rolled back to real directory after fault"
        );
        assert_eq!(
            fs::metadata(&exe).unwrap().ino(),
            orig_ino,
            "original executable inode must be preserved after automatic rollback"
        );
        assert!(
            fs::symlink_metadata(bundle.with_file_name(ORIGINAL_BACKUP_NAME)).is_err(),
            "temporary backup symlink must be cleaned up on rollback"
        );

        // Now perform real atomic link and explicit rollback.
        stager
            .link_bundle_atomic(&bundle, &rel.executable_path, |_p| Ok(()))
            .expect("atomic link");
        assert!(fs::symlink_metadata(&bundle).unwrap().file_type().is_symlink());
        assert_eq!(
            fs::canonicalize(&exe).unwrap(),
            rel.executable_path
        );
        assert!(bundle.with_file_name(ORIGINAL_BACKUP_NAME).is_dir());

        // Rollback restores original directory & exact inode.
        stager.rollback_bundle_link(&bundle).expect("rollback link");
        assert!(!fs::symlink_metadata(&bundle).unwrap().file_type().is_symlink());
        assert_eq!(fs::metadata(&exe).unwrap().ino(), orig_ino);
        assert!(fs::symlink_metadata(bundle.with_file_name(ORIGINAL_BACKUP_NAME)).is_err());

        // Prior `.clash-monitor-original` directory is safely archived via RENAME_EXCL
        // rather than overwritten on a same-version reinstall.
        let older_backup = bundle.with_file_name(ORIGINAL_BACKUP_NAME);
        fs::create_dir(&older_backup).unwrap();
        fs::write(older_backup.join("marker"), b"older-backup").unwrap();
        stager
            .link_bundle_atomic(&bundle, &rel.executable_path, |_p| Ok(()))
            .expect("atomic link archives prior backup");
        let archived: Vec<PathBuf> = fs::read_dir(bundle.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(OsStr::to_str)
                    .map(|n| n.starts_with(PREVIOUS_ARCHIVE_PREFIX))
                    .unwrap_or(false)
            })
            .collect();
        assert_eq!(archived.len(), 1, "prior backup must be archived via RENAME_EXCL");
        assert_eq!(fs::read(archived[0].join("marker")).unwrap(), b"older-backup");
        stager.rollback_bundle_link(&bundle).expect("final rollback");
    }

    #[test]
    fn atomic_swap_release_restores_previous_version_on_verification_failure() {
        let td = test_tempdir();
        let live = td.path().join("live");
        let stage_v2 = td.path().join("stage-v2");
        fs::create_dir(&live).unwrap();
        fs::write(live.join("version"), b"v1").unwrap();
        fs::create_dir(&stage_v2).unwrap();
        fs::write(stage_v2.join("version"), b"v2-broken").unwrap();

        let err = PublishedCliStager::atomic_swap_release(&stage_v2, &live, |_live| {
            Err(SantaError::CodeSignFailed("v2 failed post-swap check".to_owned()))
        });
        assert!(matches!(err, Err(SantaError::CodeSignFailed(_))));
        assert_eq!(
            fs::read(live.join("version")).unwrap(),
            b"v1",
            "live directory must be atomically restored to v1"
        );
        assert_eq!(
            fs::read(stage_v2.join("version")).unwrap(),
            b"v2-broken",
            "failed candidate must be swapped back out"
        );

        // Successful swap promotes v2 cleanly.
        let stage_v2_good = td.path().join("stage-v2-good");
        fs::create_dir(&stage_v2_good).unwrap();
        fs::write(stage_v2_good.join("version"), b"v2-good").unwrap();
        PublishedCliStager::atomic_swap_release(&stage_v2_good, &live, |l| {
            assert_eq!(fs::read(l.join("version")).unwrap(), b"v2-good");
            Ok(())
        })
        .expect("v2 promotion");
        assert_eq!(fs::read(live.join("version")).unwrap(), b"v2-good");
    }

    #[test]
    fn santa_sample_serde_shape_and_edge_cases() {
        let sample = SantaSample {
            ok: true,
            detail: "已核验 14 条 Claude 签名规则".to_owned(),
            rules_verified: 14,
        };
        let encoded = serde_json::to_value(&sample).expect("serialize SantaSample");
        assert_eq!(encoded["ok"], Value::Bool(true));
        assert_eq!(encoded["rules_verified"], Value::from(14));
        assert_eq!(encoded["detail"], Value::from("已核验 14 条 Claude 签名规则"));
        let decoded: SantaSample = serde_json::from_value(encoded).expect("deserialize SantaSample");
        assert_eq!(decoded, sample);

        // Empty rules list with signingid_rules == 0 -> incomplete (0/14).
        let auditor = SantaAuditor::new(501).unwrap();
        let empty_sample = auditor.evaluate_json(&full_valid_status_json(0), r#"{"rules":[]}"#);
        assert!(!empty_sample.ok);
        assert_eq!(empty_sample.rules_verified, 0);

        // Benign falsy static_rules (`null`, `0`, `[]`) and omitted/null sync are accepted.
        let minimal_ok = serde_json::json!({
            "daemon": { "mode": "Monitor", "static_rules": [] },
            "sync": null,
            "rule_types": { "binary_rules": 0, "cdhash_rules": 0, "signingid_rules": 14 }
        })
        .to_string();
        let res = auditor.evaluate_json(&minimal_ok, &full_valid_rules_json(501));
        assert!(res.ok, "benign empty static_rules / null sync should pass: {res:?}");
        assert_eq!(res.rules_verified, 14);

        // Duplicate legacy CLI rule under migrate=true must still be rejected as conflict.
        let mut specs = expected_santa_rules(501).unwrap();
        let legacy_expr = legacy_cli_cel_expr(501).unwrap();
        let cli = specs.remove(0);
        let mut rows: Vec<SantaRule> = specs
            .into_iter()
            .map(|s| SantaRule {
                rule_type: s.rule_type,
                identifier: s.identifier,
                policy: s.policy,
                cel_expr: Some(s.cel_expr),
                comment: Some(s.comment),
                custom_msg: Some(s.custom_msg),
            })
            .collect();
        let legacy_rule = SantaRule {
            rule_type: cli.rule_type,
            identifier: cli.identifier,
            policy: cli.policy,
            cel_expr: Some(legacy_expr),
            comment: Some(cli.comment),
            custom_msg: Some(cli.custom_msg),
        };
        rows.push(legacy_rule.clone());
        rows.push(legacy_rule);
        assert!(matches!(
            auditor.find_missing_rules(&rows, true),
            Err(SantaError::PolicyConflict(
                PolicyConflict::ConflictingSigningIdRule { .. }
            ))
        ));
    }

    #[test]
    fn published_staging_rejects_hardlinked_and_oversized_metadata() {
        let td = test_tempdir();
        let public_root = td.path().join("verified-cli");
        let staging_parent = td.path().join("staging");
        fs::create_dir(&public_root).unwrap();
        fs::set_permissions(&public_root, fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir(&staging_parent).unwrap();
        fs::set_permissions(&staging_parent, fs::Permissions::from_mode(0o700)).unwrap();

        let policy = PublishedStagePolicy::for_testing(501, public_root.clone(), staging_parent)
            .expect("policy");
        let stager = PublishedCliStager::new(policy);

        // Hardlinked Info.plist (nlink == 2) must be rejected.
        let bundle = td.path().join("claude.app");
        let exe = bundle.join(PUBLISHED_BUNDLE_EXE_REL);
        let plist = bundle.join("Contents/Info.plist");
        let sig_res = bundle.join("Contents/_CodeSignature/CodeResources");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::create_dir_all(sig_res.parent().unwrap()).unwrap();
        fs::write(&exe, b"bin").unwrap();
        fs::write(&plist, b"<plist/>").unwrap();
        fs::write(&sig_res, b"<res/>").unwrap();
        let hardlink = td.path().join("extra-link");
        fs::hard_link(&plist, &hardlink).unwrap();

        let err = stager.stage_and_publish_with_hooks(
            &bundle,
            PublishedKind::Bundle,
            None,
            |_p| Ok(()),
            || true,
        );
        assert!(matches!(err, Err(SantaError::InvalidOwnershipOrMode(_))));
        assert_eq!(fs::read_dir(&public_root).unwrap().count(), 0);

        // Remove hardlink and exceed 1 MiB metadata cap -> rejected.
        fs::remove_file(&hardlink).unwrap();
        fs::write(&plist, vec![b'A'; (MAX_PUBLISHED_META_BYTES as usize) + 1]).unwrap();
        let big_err = stager.stage_and_publish_with_hooks(
            &bundle,
            PublishedKind::Bundle,
            None,
            |_p| Ok(()),
            || true,
        );
        assert!(matches!(big_err, Err(SantaError::InvalidOwnershipOrMode(_))));
        assert_eq!(fs::read_dir(&public_root).unwrap().count(), 0);
    }

    #[test]
    fn clean_command_strips_environment_and_enforces_monotonic_timeout() {
        let out = run_clean_command_with_timeout(
            Path::new("/usr/bin/env"),
            &[],
            5 * NS_PER_SEC,
        )
        .expect("run /usr/bin/env");
        assert!(out.success());
        let env_text = out.stdout_lossy();
        assert!(env_text.contains("PATH=/usr/bin:/bin:/usr/sbin:/sbin"));
        assert!(env_text.contains("HOME=/var/root"));
        assert!(env_text.contains("LC_ALL=C"));
        assert!(!env_text.contains("DYLD_"));

        let timed = run_clean_command_with_timeout(
            Path::new("/bin/sleep"),
            &[OsStr::new("5")],
            60 * NS_PER_MS,
        );
        assert!(matches!(timed, Err(SantaError::CommandTimedOut(_))));
    }

    #[test]
    fn path_validation_rejects_relative_parent_traversal_and_symlinked_prefix() {
        assert!(matches!(
            validate_santactl(Path::new("santactl")),
            Err(SantaError::InvalidPath(_))
        ));
        assert!(matches!(
            validate_santactl(Path::new("/Applications/../usr/bin/true")),
            Err(SantaError::InvalidPath(_))
        ));
        // `/tmp` is a symlink to `private/tmp` on macOS -> rejected by O_NOFOLLOW_ANY!
        let td = test_tempdir();
        let file_name = td.path().file_name().unwrap().to_str().unwrap();
        let probe = td.path().join("probe");
        fs::write(&probe, b"x").unwrap();
        let via_tmp_symlink = PathBuf::from("/tmp").join(file_name).join("probe");
        assert!(matches!(
            validate_santactl(&via_tmp_symlink),
            Err(SantaError::SymlinkNotAllowed(_))
        ));

        // verify_desktop_binary rejects wrong bundle layout.
        assert!(matches!(
            verify_desktop_binary(&probe),
            Err(SantaError::InvalidPath(_))
        ));
    }

    #[test]
    fn staged_santactl_isolates_codesign_and_exec_from_source_swap_and_bundle_toctou() {
        let td = test_tempdir();
        let src_bin = td.path().join("santactl-src");
        fs::write(&src_bin, b"#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&src_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let stage_base = td.path().join("root-stage");
        fs::create_dir(&stage_base).unwrap();
        fs::set_permissions(&stage_base, fs::Permissions::from_mode(0o700)).unwrap();

        let verified_paths = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
        let verified_paths_cb = Arc::clone(&verified_paths);
        let staged = stage_and_validate_santactl_with(
            &src_bin,
            &stage_base,
            false,
            move |p, deep, req, _| {
                assert!(!deep);
                assert!(req.contains(SANTA_TEAM));
                assert!(req.contains(SANTA_CTL_IDENTIFIER));
                verified_paths_cb.lock().unwrap().push(p.to_path_buf());
                Ok(CodesignMetadata {
                    identifier: SANTA_CTL_IDENTIFIER.to_owned(),
                    team_id: SANTA_TEAM.to_owned(),
                    cdhash: Some("deadbeef".to_owned()),
                })
            },
        )
        .expect("stage santactl");

        // Codesign ran strictly on the staged copy, NOT the user-writable source!
        assert_ne!(staged.path(), src_bin.as_path());
        assert_eq!(verified_paths.lock().unwrap().as_slice(), &[staged.path().to_path_buf()]);
        let staged_meta = fs::symlink_metadata(staged.path()).unwrap();
        assert_eq!(staged_meta.mode() & 0o7777, 0o500);

        // Replacing or deleting source file after staging leaves staged binary untouched!
        fs::write(&src_bin, b"MALICIOUS").unwrap();
        assert_eq!(fs::read(staged.path()).unwrap(), b"#!/bin/sh\necho ok\n");

        // Bundle-wide fingerprint detects mid-codesign swap of Contents/Resources/app.asar!
        let app = td.path().join("Claude.app");
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(app.join("Contents/Resources")).unwrap();
        fs::create_dir_all(app.join("Contents/_CodeSignature")).unwrap();
        fs::write(app.join("Contents/MacOS/Claude"), b"exe").unwrap();
        fs::write(app.join("Contents/Info.plist"), b"<plist/>").unwrap();
        fs::write(app.join("Contents/_CodeSignature/CodeResources"), b"<xml/>").unwrap();
        let asar = app.join("Contents/Resources/app.asar");
        fs::write(&asar, b"legit-asar").unwrap();

        let asar_swap = asar.clone();
        let toctou_err = verify_anthropic_binary_impl(
            &app,
            Some(CLAUDE_DESKTOP_IDENTIFIER),
            |_, _| unreachable!(),
            move |_, _, _, _| {
                // Simulate concurrent attacker mutating app.asar mid-codesign.
                fs::write(&asar_swap, b"evil-injected-asar-payload").unwrap();
                Ok(CodesignMetadata {
                    identifier: CLAUDE_DESKTOP_IDENTIFIER.to_owned(),
                    team_id: ANTHROPIC_TEAM.to_owned(),
                    cdhash: None,
                })
            },
        );
        assert!(
            matches!(toctou_err, Err(SantaError::FingerprintChanged(_))),
            "expected FingerprintChanged on mid-verify app.asar swap, got {toctou_err:?}"
        );

        // stage_verified_desktop_bundle_in clones into protected dir and verifies inside it!
        let protected_root = td.path().join("protected-santa-root");
        fs::create_dir(&protected_root).unwrap();
        let seen_verified = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
        let seen_cb = Arc::clone(&seen_verified);
        let staged_main = stage_verified_desktop_bundle_in(
            &protected_root,
            Some(&app.join("Contents/MacOS/Claude")),
            move |bin| {
                seen_cb.lock().unwrap().push(bin.to_path_buf());
                Ok(VerifiedCodeSignature {
                    path: bin.to_path_buf(),
                    team_id: ANTHROPIC_TEAM.to_owned(),
                    identifier: CLAUDE_DESKTOP_IDENTIFIER.to_owned(),
                    cdhash: None,
                })
            },
        )
        .expect("stage desktop bundle");
        assert_eq!(staged_main, protected_root.join(DESKTOP_MAIN_REL));
        assert!(staged_main.is_file());
        // Verified BOTH source AND staged copy inside protected_root!
        let calls = seen_verified.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls[1].starts_with(&protected_root));
    }

    fn make_dummy_claude_app(parent: &Path, version: &str) -> PathBuf {
        let app = parent.join("Claude.app");
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(app.join("Contents/_CodeSignature")).unwrap();
        let main_bin = app.join("Contents/MacOS/Claude");
        fs::write(&main_bin, format!("dummy-claude-{version}").as_bytes()).unwrap();
        fs::set_permissions(&main_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(app.join("Contents/_CodeSignature/CodeResources"), b"<xml/>").unwrap();
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>{CLAUDE_DESKTOP_IDENTIFIER}</string>
    <key>CFBundleExecutable</key>
    <string>Claude</string>
    <key>CFBundleShortVersionString</key>
    <string>{version}</string>
</dict>
</plist>
"#
        );
        fs::write(app.join("Contents/Info.plist"), plist.as_bytes()).unwrap();
        app
    }

    fn zip_claude_app(app_dir: &Path, out_zip: &Path) -> String {
        let parent = app_dir.parent().unwrap();
        let args: [&OsStr; 4] = [
            OsStr::new("-c"),
            OsStr::new("-k"),
            OsStr::new("--keepParent"),
            app_dir.as_os_str(),
        ];
        // Use ditto -c -k --keepParent <app_dir> <out_zip>
        let full_args = [
            OsStr::new("-c"),
            OsStr::new("-k"),
            OsStr::new("--keepParent"),
            app_dir.as_os_str(),
            out_zip.as_os_str(),
        ];
        let _ = (args, parent);
        let out = run_clean_command_with_timeout(Path::new(DITTO_PATH), &full_args, 15 * NS_PER_SEC)
            .expect("ditto zip");
        assert!(out.success(), "ditto zip failed: {}", out.stderr_lossy());
        sha256_file(out_zip).expect("sha256 zip")
    }

    fn write_slot(
        updates_dir: &Path,
        slot: &str,
        version: &str,
        rollback_from: Option<&str>,
    ) -> String {
        let slot_dir = updates_dir.join(slot);
        fs::create_dir_all(&slot_dir).unwrap();
        fs::set_permissions(&slot_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let src_stage = test_tempdir();
        let app = make_dummy_claude_app(src_stage.path(), version);
        let zip_path = slot_dir.join("Claude.zip");
        let sha = zip_claude_app(&app, &zip_path);
        fs::set_permissions(&zip_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut obj = serde_json::json!({
            "version": version,
            "sha256": sha,
        });
        if let Some(rf) = rollback_from {
            obj.as_object_mut()
                .unwrap()
                .insert("rollbackFrom".to_owned(), Value::String(rf.to_owned()));
        }
        let rel_path = slot_dir.join("release.json");
        fs::write(&rel_path, obj.to_string().as_bytes()).unwrap();
        fs::set_permissions(&rel_path, fs::Permissions::from_mode(0o600)).unwrap();
        sha
    }

    #[test]
    fn read_desktop_bundle_version_validates_plist_and_rejects_bad_bundles() {
        let td = test_tempdir();
        let app = make_dummy_claude_app(td.path(), "1.12.3");
        assert_eq!(read_desktop_bundle_version(&app).unwrap(), "1.12.3");

        // Bad CFBundleIdentifier rejected
        let bad_id_dir = test_tempdir();
        let bad_app = make_dummy_claude_app(bad_id_dir.path(), "1.2.3");
        let plist = fs::read_to_string(bad_app.join("Contents/Info.plist"))
            .unwrap()
            .replace(CLAUDE_DESKTOP_IDENTIFIER, "com.evil.app");
        fs::write(bad_app.join("Contents/Info.plist"), plist).unwrap();
        assert!(read_desktop_bundle_version(&bad_app).is_err());

        // Bad semver (leading zero) rejected
        let bad_ver_dir = test_tempdir();
        let bad_ver_app = make_dummy_claude_app(bad_ver_dir.path(), "01.2.3");
        assert!(read_desktop_bundle_version(&bad_ver_app).is_err());
    }

    #[test]
    fn validate_desktop_zip_entries_rejects_traversal_and_non_claude_prefix() {
        let td = test_tempdir();
        let stage = td.path().join("bad-zip-src");
        fs::create_dir_all(stage.join("Evil.app/Contents")).unwrap();
        fs::write(stage.join("Evil.app/Contents/Info.plist"), b"x").unwrap();
        let bad_zip = td.path().join("bad.zip");
        let out = run_clean_command_with_timeout(
            Path::new(DITTO_PATH),
            &[
                OsStr::new("-c"),
                OsStr::new("-k"),
                OsStr::new("--keepParent"),
                stage.join("Evil.app").as_os_str(),
                bad_zip.as_os_str(),
            ],
            10 * NS_PER_SEC,
        )
        .unwrap();
        assert!(out.success());
        assert!(matches!(
            validate_desktop_zip_entries(&bad_zip),
            Err(SantaError::InvalidPath(_))
        ));

        // Raw zip containing `Claude.app/../evil` entry rejected
        let trav_zip = td.path().join("trav.zip");
        let py_out = run_clean_command_with_timeout(
            Path::new("/usr/bin/python3"),
            &[
                OsStr::new("-c"),
                OsStr::new(
                    "import sys, zipfile; z=zipfile.ZipFile(sys.argv[1],'w'); z.writestr('Claude.app/../evil','x'); z.close()",
                ),
                trav_zip.as_os_str(),
            ],
            10 * NS_PER_SEC,
        );
        if let Ok(r) = py_out {
            if r.success() {
                assert!(matches!(
                    validate_desktop_zip_entries(&trav_zip),
                    Err(SantaError::InvalidPath(_))
                ));
            }
        }
    }

    #[test]
    fn desktop_updates_handles_upgrade_rollback_sha_mismatch_and_fallback() {
        let td = test_tempdir();
        let protected_root = td.path().join("protected-root");
        fs::create_dir(&protected_root).unwrap();
        fs::set_permissions(&protected_root, fs::Permissions::from_mode(0o770)).unwrap();

        let support_dir = td.path().join("support");
        fs::create_dir(&support_dir).unwrap();

        let installed_dir = td.path().join("installed");
        fs::create_dir(&installed_dir).unwrap();
        let installed_app = make_dummy_claude_app(&installed_dir, "1.0.0");
        let installed_main = installed_app.join("Contents/MacOS/Claude");

        let ok_verify = |bin: &Path| -> Result<VerifiedCodeSignature, SantaError> {
            Ok(VerifiedCodeSignature {
                path: bin.to_path_buf(),
                team_id: ANTHROPIC_TEAM.to_owned(),
                identifier: CLAUDE_DESKTOP_IDENTIFIER.to_owned(),
                cdhash: None,
            })
        };
        let ok_arch = |_app: &Path, _bin: &Path| -> Result<(), SantaError> { Ok(()) };

        // 1. No DesktopUpdates directory -> falls back cleanly to installed_binary (1.0.0)
        let (staged, ver) = stage_verified_desktop_with_updates_in(
            None,
            &protected_root,
            &support_dir,
            Some(&installed_main),
            read_desktop_bundle_version,
            ok_verify,
            ok_arch,
        )
        .expect("fallback to installed binary");
        assert_eq!(staged, protected_root.join(DESKTOP_MAIN_REL));
        assert_eq!(ver, "1.0.0");
        assert_eq!(
            read_desktop_bundle_version(&protected_root.join("Claude.app")).unwrap(),
            "1.0.0"
        );

        // 2. DesktopUpdates with current=1.1.0 and newer pending=1.2.0 -> upgrades to 1.2.0
        let updates_dir = support_dir.join("DesktopUpdates");
        fs::create_dir(&updates_dir).unwrap();
        fs::set_permissions(&updates_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let sha_110 = write_slot(&updates_dir, "current", "1.1.0", None);
        let _sha_120 = write_slot(&updates_dir, "pending", "1.2.0", None);

        let (staged, ver) = stage_verified_desktop_with_updates_in(
            None,
            &protected_root,
            &support_dir,
            Some(&installed_main),
            read_desktop_bundle_version,
            ok_verify,
            ok_arch,
        )
        .expect("upgrade to pending 1.2.0");
        assert_eq!(staged, protected_root.join(DESKTOP_MAIN_REL));
        assert_eq!(ver, "1.2.0");
        assert_eq!(
            read_desktop_bundle_version(&protected_root.join("Claude.app")).unwrap(),
            "1.2.0"
        );

        // 3. Mirror (1.2.0) already matches preferred when pending removed and current=1.2.0 -> reuses mirror
        fs::remove_dir_all(updates_dir.join("pending")).unwrap();
        let sha_120 = write_slot(&updates_dir, "current", "1.2.0", None);
        let _ = sha_110;
        let (staged, ver) = stage_verified_desktop_with_updates_in(
            None,
            &protected_root,
            &support_dir,
            Some(&installed_main),
            read_desktop_bundle_version,
            ok_verify,
            ok_arch,
        )
        .expect("reuse up-to-date mirror");
        assert_eq!(staged, protected_root.join(DESKTOP_MAIN_REL));
        assert_eq!(ver, "1.2.0");

        // 4. Requested rollback: current=1.2.0, previous=1.1.0, pending=1.1.0 with rollbackFrom=sha_120
        //    Even though mirror is 1.2.0 (> 1.1.0), rollback MUST downgrade protected mirror to 1.1.0!
        let _sha_prev = write_slot(&updates_dir, "previous", "1.1.0", None);
        let _sha_pend_rb = write_slot(&updates_dir, "pending", "1.1.0", Some(&sha_120));

        let (staged, ver) = stage_verified_desktop_with_updates_in(
            None,
            &protected_root,
            &support_dir,
            Some(&installed_main),
            read_desktop_bundle_version,
            ok_verify,
            ok_arch,
        )
        .expect("requested rollback to 1.1.0");
        assert_eq!(staged, protected_root.join(DESKTOP_MAIN_REL));
        assert_eq!(ver, "1.1.0");
        assert_eq!(
            read_desktop_bundle_version(&protected_root.join("Claude.app")).unwrap(),
            "1.1.0"
        );

        // 5. Tampered Claude.zip fails SHA-256 verification before ditto unpack!
        fs::write(updates_dir.join("pending/Claude.zip"), b"tampered-zip").unwrap();
        let err = stage_verified_desktop_with_updates_in(
            None,
            &protected_root,
            &support_dir,
            Some(&installed_main),
            read_desktop_bundle_version,
            ok_verify,
            ok_arch,
        )
        .expect_err("tampered archive must fail SHA-256");
        assert!(matches!(err, SantaError::DigestMismatch { .. }));
    }
}

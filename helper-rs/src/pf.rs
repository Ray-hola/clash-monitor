//! macOS PF anchor policy generation, baseline verification, irreversible
//! identity drop, read-only login-session/keychain verification, and protected
//! application launch argument/environment builders for `cm-helper`.
//!
//! Aligns with:
//! - `docs/M-1-ARCHITECTURE-DECISIONS.md` §2.1 & §3
//! - `Sources/firewall.py`
//! - `Sources/firewall_watch.py`
//! - `Sources/vpn_check.py`

use crate::ffi::{self, monotonic_now_ns};
use libc::c_void;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Minimum permitted non-system local user UID (`500 <= uid < 2500`).
pub const MIN_UID: u32 = 500;

/// Exclusive upper bound for permitted local user UID (`500 <= uid < 2500`).
pub const MAX_UID_EXCLUSIVE: u32 = 2500;

/// Production protected group offset (`gid = 60000 + uid`).
pub const PROTECTED_GID_OFFSET: u32 = 60_000;

/// Isolated selftest / audit group offset (`gid = 62000 + uid`).
pub const SELFTEST_GID_OFFSET: u32 = 62_000;

/// Minimum valid GID across `{60000 + uid, 62000 + uid | 500 <= uid < 2500}`.
pub const MIN_VALID_GID: u32 = PROTECTED_GID_OFFSET + MIN_UID; // 60_500

/// Exclusive maximum valid GID across `{60000 + uid, 62000 + uid | 500 <= uid < 2500}`.
pub const MAX_VALID_GID_EXCLUSIVE: u32 = SELFTEST_GID_OFFSET + MAX_UID_EXCLUSIVE; // 64_500

/// Reserved upstream port for external Clash Verge Rev TUN mode.
pub const EXTERNAL_UPSTREAM_PORT: u16 = 7893;

/// Reserved upstream port for built-in managed Mihomo app-scope mode.
pub const MANAGED_UPSTREAM_PORT: u16 = 17893;

/// Fixed macOS PF sub-anchor namespace prefix for Claude Monitor.
pub const PF_ANCHOR_PREFIX: &str = "com.apple/clashforclaude-";

/// Fixed macOS PF sub-anchor prefix for isolated selftest runs.
pub const PF_SELFTEST_ANCHOR_PREFIX: &str = "com.apple/clashforclaude-selftest-";

/// Fixed absolute path to macOS `pfctl(8)`.
pub const PFCTL_PATH: &str = "/sbin/pfctl";

/// Maximum execution time per read-only `pfctl` query (`1.0s` on `CLOCK_MONOTONIC`).
pub const PFCTL_TIMEOUT_NS: u64 = 1_000_000_000;

/// Maximum execution time per `pfctl` rule-application command (`8.0s`, matching `firewall.py`).
pub const PFCTL_APPLY_TIMEOUT_NS: u64 = 8_000_000_000;

/// Maximum captured stdout/stderr bytes per `pfctl` invocation (`1 MiB`).
pub const MAX_PFCTL_OUTPUT_BYTES: usize = 1024 * 1024;

/// Default installed path for Google Chrome on macOS.
pub const CHROME_BINARY_PATH: &str = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

/// Default installed path for Claude Desktop on macOS.
pub const CLAUDE_DEFAULT_BINARY_PATH: &str = "/Applications/Claude.app/Contents/MacOS/Claude";

/// Relative dedicated Chrome profile path beneath the user's home directory.
pub const CHROME_PROFILE_REL_PATH: &str = "Library/Application Support/ClashChrome/Profile";

/// Host resolver rules passed to protected Chrome to prevent local DNS leaks.
pub const CHROME_HOST_RESOLVER_RULES: &str =
    "MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1";

/// Startup URL opened by interactive protected Chrome launches.
pub const CLAUDE_WEB_URL: &str = "https://claude.ai";

/// Smoke-test URL fetched by headless protected Chrome verification.
pub const CLAUDE_SMOKE_URL: &str = "https://claude.ai/robots.txt";

/// Environment variables bound to the local fail-closed gateway URL.
pub const PROXY_ENV_KEYS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

// macOS Security.framework / AuthSession.h & SecKeychain.h ABI constants.
const CALLER_SECURITY_SESSION: u32 = 0xffff_ffff;
const SESSION_IS_ROOT: u32 = 0x0001;
const SESSION_HAS_GRAPHIC_ACCESS: u32 = 0x0010;
const SEC_UNLOCK_STATE_STATUS: u32 = 1;
const SEC_READ_PERM_STATUS: u32 = 2;
const SEC_WRITE_PERM_STATUS: u32 = 4;
const SEC_KEYCHAIN_REQUIRED_FLAGS: u32 =
    SEC_UNLOCK_STATE_STATUS | SEC_READ_PERM_STATUS | SEC_WRITE_PERM_STATUS;
const ERR_SEC_NO_DEFAULT_KEYCHAIN: i32 = -25307;

/// Two-element lowercase hex SHA-256 baseline `[root_rules_sha256, anchor_rules_sha256]`,
/// matching `firewall_watch.py::signature` and M-1 §3.3 `pf_baseline: [hex64; 2]`.
pub type PfBaseline = [String; 2];

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

/// Structured fail-closed error returned by PF, identity, session, and app-launch helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PfError {
    InvalidUid(u32),
    InvalidGid(u32),
    InvalidGidForUid { uid: u32, gid: u32 },
    InvalidPort(u32),
    ReservedPort(u16),
    InvalidAnchor(String),
    InvalidBaseline(&'static str),
    InvalidPath(&'static str),
    PfDisabled,
    RootRulesInvalid,
    LoopbackSkipped,
    AnchorEmpty,
    RootRulesChanged,
    AnchorRulesChanged,
    PfctlFailed { args: String, detail: String },
    PfctlTimeout { args: String },
    PfctlOutputTooLarge { args: String },
    IdentityDropFailed(String),
    NotInLoginSession(LoginSessionState),
    KeychainUnavailable(LoginSessionState),
}

impl PfError {
    /// Stable machine-readable error code for IPC responses and structured logs.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidUid(_) => "E_INVALID_UID",
            Self::InvalidGid(_) | Self::InvalidGidForUid { .. } => "E_INVALID_GID",
            Self::InvalidPort(_) | Self::ReservedPort(_) => "E_INVALID_PORT",
            Self::InvalidAnchor(_) => "E_INVALID_ANCHOR",
            Self::InvalidBaseline(_) => "E_INVALID_BASELINE",
            Self::InvalidPath(_) => "E_INVALID_PATH",
            Self::PfDisabled => "E_PF_DISABLED",
            Self::RootRulesInvalid => "E_PF_ROOT_RULES_INVALID",
            Self::LoopbackSkipped => "E_PF_LOOPBACK_SKIPPED",
            Self::AnchorEmpty => "E_PF_ANCHOR_EMPTY",
            Self::RootRulesChanged => "E_PF_ROOT_RULES_CHANGED",
            Self::AnchorRulesChanged => "E_PF_ANCHOR_RULES_CHANGED",
            Self::PfctlFailed { .. } => "E_PFCTL_FAILED",
            Self::PfctlTimeout { .. } => "E_PFCTL_TIMEOUT",
            Self::PfctlOutputTooLarge { .. } => "E_PFCTL_OUTPUT_TOO_LARGE",
            Self::IdentityDropFailed(_) => "E_IDENTITY_DROP_FAILED",
            Self::NotInLoginSession(_) => "E_NOT_IN_LOGIN_SESSION",
            Self::KeychainUnavailable(_) => "E_KEYCHAIN_UNAVAILABLE",
        }
    }
}

impl fmt::Display for PfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUid(uid) => write!(
                f,
                "invalid uid {uid}: expected {MIN_UID} <= uid < {MAX_UID_EXCLUSIVE}"
            ),
            Self::InvalidGid(gid) => write!(
                f,
                "invalid protected gid {gid}: expected 60000+uid or 62000+uid for uid in {MIN_UID}..{MAX_UID_EXCLUSIVE}"
            ),
            Self::InvalidGidForUid { uid, gid } => write!(
                f,
                "invalid gid {gid} for uid {uid}: expected {} or {}",
                u64::from(PROTECTED_GID_OFFSET) + u64::from(*uid),
                u64::from(SELFTEST_GID_OFFSET) + u64::from(*uid)
            ),
            Self::InvalidPort(port) => {
                write!(f, "invalid port {port}: expected 1..=65535")
            }
            Self::ReservedPort(port) => write!(
                f,
                "port {port} is reserved for upstream proxy ({EXTERNAL_UPSTREAM_PORT}/{MANAGED_UPSTREAM_PORT})"
            ),
            Self::InvalidAnchor(anchor) => write!(f, "invalid PF anchor name: {anchor:?}"),
            Self::InvalidBaseline(reason) => write!(f, "invalid PF baseline: {reason}"),
            Self::InvalidPath(reason) => write!(f, "invalid path: {reason}"),
            Self::PfDisabled => f.write_str("macOS packet filter (PF) is disabled"),
            Self::RootRulesInvalid => {
                f.write_str("PF root ruleset missing exact com.apple/* anchor or has unauthorized top-level rules/anchors")
            }
            Self::LoopbackSkipped => {
                f.write_str("PF loopback interface lo0 is skipped (set skip on lo0) or missing")
            }
            Self::AnchorEmpty => f.write_str("dedicated PF anchor ruleset is empty"),
            Self::RootRulesChanged => f.write_str("PF root ruleset changed from verified baseline"),
            Self::AnchorRulesChanged => {
                f.write_str("dedicated PF anchor ruleset changed from verified baseline")
            }
            Self::PfctlFailed { args, detail } => {
                write!(f, "pfctl {args} failed: {detail}")
            }
            Self::PfctlTimeout { args } => write!(f, "pfctl {args} timed out"),
            Self::PfctlOutputTooLarge { args } => {
                write!(f, "pfctl {args} output exceeded {MAX_PFCTL_OUTPUT_BYTES} bytes")
            }
            Self::IdentityDropFailed(detail) => write!(f, "failed to drop process identity: {detail}"),
            Self::NotInLoginSession(state) => write!(
                f,
                "not in an interactive desktop login session (status={}, id={}, attrs=0x{:x})",
                state.session_status, state.session_id, state.session_attributes
            ),
            Self::KeychainUnavailable(state) => write!(
                f,
                "default login keychain is locked or not readable/writable (status={}, flags=0x{:x})",
                state.keychain_status, state.keychain_flags
            ),
        }
    }
}

impl std::error::Error for PfError {}

// ---------------------------------------------------------------------------
// Strict Input Validation & Anchor Helpers
// ---------------------------------------------------------------------------

/// Validate a non-system local user UID (`500 <= uid < 2500`).
#[inline]
pub fn validate_uid(uid: u32) -> Result<(), PfError> {
    if (MIN_UID..MAX_UID_EXCLUSIVE).contains(&uid) {
        Ok(())
    } else {
        Err(PfError::InvalidUid(uid))
    }
}

/// Validate a standalone protected or selftest GID corresponding to some valid
/// `uid` in `500..2500` (`60000 + uid` or `62000 + uid`, i.e., `60500..64500`).
#[inline]
pub fn validate_gid(gid: u32) -> Result<(), PfError> {
    if (MIN_VALID_GID..MAX_VALID_GID_EXCLUSIVE).contains(&gid) {
        Ok(())
    } else {
        Err(PfError::InvalidGid(gid))
    }
}

/// Validate both `uid` (`500 <= uid < 2500`) and that `gid` is strictly
/// `60000 + uid` (production) or `62000 + uid` (isolated selftest/audit).
#[inline]
pub fn validate_gid_for_uid(uid: u32, gid: u32) -> Result<(), PfError> {
    validate_uid(uid)?;
    if gid == PROTECTED_GID_OFFSET + uid || gid == SELFTEST_GID_OFFSET + uid {
        Ok(())
    } else {
        Err(PfError::InvalidGidForUid { uid, gid })
    }
}

/// Validate a gateway application port (`1 <= port <= 65535`, `port != 7893`, `port != 17893`).
#[inline]
pub fn validate_port(port: u16) -> Result<(), PfError> {
    if port == 0 {
        return Err(PfError::InvalidPort(0));
    }
    if port == EXTERNAL_UPSTREAM_PORT || port == MANAGED_UPSTREAM_PORT {
        return Err(PfError::ReservedPort(port));
    }
    Ok(())
}

/// Validate a wider integer port (`1 <= port <= 65535`, `port != 7893`, `port != 17893`).
#[inline]
pub fn validate_port_u32(port: u32) -> Result<u16, PfError> {
    if port == 0 || port > u32::from(u16::MAX) {
        return Err(PfError::InvalidPort(port));
    }
    let narrowed = port as u16;
    validate_port(narrowed)?;
    Ok(narrowed)
}

/// Return the canonical production PF anchor name `com.apple/clashforclaude-<uid>`.
pub fn production_anchor(uid: u32) -> Result<String, PfError> {
    validate_uid(uid)?;
    Ok(format!("{PF_ANCHOR_PREFIX}{uid}"))
}

/// Return the canonical isolated selftest PF anchor name
/// `com.apple/clashforclaude-selftest-<uid>` (or `...-<uid>-<pid>`).
pub fn selftest_anchor(uid: u32, pid: Option<u32>) -> Result<String, PfError> {
    validate_uid(uid)?;
    match pid {
        None => Ok(format!("{PF_SELFTEST_ANCHOR_PREFIX}{uid}")),
        Some(0) => Err(PfError::InvalidAnchor(
            "selftest pid must be non-zero".to_owned(),
        )),
        Some(p) => Ok(format!("{PF_SELFTEST_ANCHOR_PREFIX}{uid}-{p}")),
    }
}

/// Validate a PF sub-anchor name before passing it to `/sbin/pfctl -a <anchor>`.
///
/// Requires the exact `com.apple/clashforclaude-` prefix and a bounded ASCII
/// alphanumeric/hyphen suffix (`<= 48` chars so `15 + 48 = 63` fits Darwin
/// `PF_ANCHOR_NAME_SIZE - 1`, with no flag injection, whitespace, wildcards, or NUL).
pub fn validate_anchor(anchor: &str) -> Result<(), PfError> {
    let Some(suffix) = anchor.strip_prefix(PF_ANCHOR_PREFIX) else {
        return Err(PfError::InvalidAnchor(anchor.to_owned()));
    };
    if suffix.is_empty() || suffix.len() > 48 {
        return Err(PfError::InvalidAnchor(anchor.to_owned()));
    }
    let bytes = suffix.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(PfError::InvalidAnchor(anchor.to_owned()));
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        if b == b'-' {
            if prev_hyphen {
                return Err(PfError::InvalidAnchor(anchor.to_owned()));
            }
            prev_hyphen = true;
        } else if b.is_ascii_alphanumeric() {
            prev_hyphen = false;
        } else {
            return Err(PfError::InvalidAnchor(anchor.to_owned()));
        }
    }
    Ok(())
}

/// Returns `true` iff `anchor` is an isolated selftest / M-1 audit sub-anchor.
#[inline]
pub fn is_selftest_anchor(anchor: &str) -> bool {
    anchor.starts_with(PF_SELFTEST_ANCHOR_PREFIX)
        || anchor.starts_with("com.apple/clashforclaude-m1-")
}

/// Parse the `(uid, is_selftest)` domain encoded in a validated anchor name.
pub fn parse_anchor_domain(anchor: &str) -> Result<(u32, bool), PfError> {
    validate_anchor(anchor)?;
    if let Some(rest) = anchor
        .strip_prefix(PF_SELFTEST_ANCHOR_PREFIX)
        .or_else(|| anchor.strip_prefix("com.apple/clashforclaude-m1-"))
    {
        let mut parts = rest.split('-');
        let uid_str = parts
            .next()
            .ok_or_else(|| PfError::InvalidAnchor(anchor.to_owned()))?;
        if uid_str.is_empty() || !uid_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PfError::InvalidAnchor(anchor.to_owned()));
        }
        let uid: u32 = uid_str
            .parse()
            .map_err(|_| PfError::InvalidAnchor(anchor.to_owned()))?;
        validate_uid(uid)?;
        if let Some(pid_str) = parts.next() {
            if pid_str.is_empty()
                || !pid_str.bytes().all(|b| b.is_ascii_digit())
                || parts.next().is_some()
            {
                return Err(PfError::InvalidAnchor(anchor.to_owned()));
            }
            let pid: u32 = pid_str
                .parse()
                .map_err(|_| PfError::InvalidAnchor(anchor.to_owned()))?;
            if pid == 0 {
                return Err(PfError::InvalidAnchor(anchor.to_owned()));
            }
        }
        return Ok((uid, true));
    }

    let uid_str = anchor
        .strip_prefix(PF_ANCHOR_PREFIX)
        .ok_or_else(|| PfError::InvalidAnchor(anchor.to_owned()))?;
    if uid_str.is_empty() || !uid_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PfError::InvalidAnchor(anchor.to_owned()));
    }
    let uid: u32 = uid_str
        .parse()
        .map_err(|_| PfError::InvalidAnchor(anchor.to_owned()))?;
    validate_uid(uid)?;
    Ok((uid, false))
}

/// Enforce exact anchor <-> `(uid, gid, production/selftest)` domain binding so
/// a wrong UID or selftest GID can NEVER overwrite another user's production anchor.
pub fn validate_anchor_for_gid(anchor: &str, gid: u32) -> Result<u32, PfError> {
    let (uid, selftest) = parse_anchor_domain(anchor)?;
    let expected_gid = if selftest {
        SELFTEST_GID_OFFSET + uid
    } else {
        PROTECTED_GID_OFFSET + uid
    };
    if gid != expected_gid {
        return Err(PfError::InvalidGidForUid { uid, gid });
    }
    Ok(uid)
}

/// Maximum size in bytes of an anchor ruleset passed to `pfctl -f -`.
const MAX_ANCHOR_RULES_BYTES: usize = 4096;

/// Validate that raw PF anchor rule text is non-empty, non-comment-only,
/// size-bounded, binds ONLY to the anchor's own `(uid, gid)` domain, and
/// never installs managed port `17893` rules into a selftest anchor.
pub fn validate_rules_for_anchor(anchor: &str, rules: &str) -> Result<(), PfError> {
    let (anchor_uid, selftest) = parse_anchor_domain(anchor)?;
    let expected_gid = if selftest {
        SELFTEST_GID_OFFSET + anchor_uid
    } else {
        PROTECTED_GID_OFFSET + anchor_uid
    };
    if rules.len() > MAX_ANCHOR_RULES_BYTES {
        return Err(PfError::PfctlFailed {
            args: format!("-a {anchor} -f -"),
            detail: format!("anchor rules exceed {MAX_ANCHOR_RULES_BYTES} bytes"),
        });
    }
    if rules.bytes().any(|b| b == 0) {
        return Err(PfError::InvalidAnchor(
            "anchor rules must not contain NUL bytes".to_owned(),
        ));
    }

    let mut rule_lines = 0usize;
    let mut saw_group_block = false;
    for raw_line in rules.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !(line.starts_with("pass ") || line.starts_with("block ")) {
            return Err(PfError::InvalidAnchor(
                "anchor rules may contain only pass/block filter rules".to_owned(),
            ));
        }
        rule_lines += 1;

        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut idx = 0usize;
        while idx < tokens.len() {
            match tokens[idx] {
                "group" => {
                    let g_str = tokens.get(idx + 1).ok_or_else(|| {
                        PfError::InvalidAnchor("dangling group keyword in PF rule".to_owned())
                    })?;
                    let gid: u32 = g_str
                        .parse()
                        .map_err(|_| PfError::InvalidGid(u32::MAX))?;
                    if gid != expected_gid {
                        return Err(PfError::InvalidGidForUid {
                            uid: anchor_uid,
                            gid,
                        });
                    }
                    if line.starts_with("block ") {
                        saw_group_block = true;
                    }
                    idx += 2;
                }
                "user" => {
                    let u_str = tokens.get(idx + 1).ok_or_else(|| {
                        PfError::InvalidAnchor("dangling user keyword in PF rule".to_owned())
                    })?;
                    let uid: u32 = u_str
                        .parse()
                        .map_err(|_| PfError::InvalidUid(u32::MAX))?;
                    if uid != anchor_uid {
                        return Err(PfError::InvalidUid(uid));
                    }
                    idx += 2;
                }
                "port" => {
                    let p_str = tokens.get(idx + 1).ok_or_else(|| {
                        PfError::InvalidAnchor("dangling port keyword in PF rule".to_owned())
                    })?;
                    let port: u16 = p_str.parse().map_err(|_| PfError::InvalidPort(0))?;
                    if port == 0 || port == EXTERNAL_UPSTREAM_PORT {
                        return Err(PfError::InvalidPort(u32::from(port)));
                    }
                    if selftest && port == MANAGED_UPSTREAM_PORT {
                        return Err(PfError::ReservedPort(port));
                    }
                    idx += 2;
                }
                _ => idx += 1,
            }
        }
    }

    if rule_lines == 0 || !saw_group_block {
        return Err(PfError::AnchorEmpty);
    }
    Ok(())
}

/// Returns `true` iff `s` is a valid 64-character lowercase SHA-256 hex digest.
#[inline]
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_baseline_format(expected: &PfBaseline) -> Result<(), PfError> {
    if !is_valid_sha256_hex(&expected[0]) {
        return Err(PfError::InvalidBaseline(
            "root ruleset digest must be 64 lowercase hex characters",
        ));
    }
    if !is_valid_sha256_hex(&expected[1]) {
        return Err(PfError::InvalidBaseline(
            "anchor ruleset digest must be 64 lowercase hex characters",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// PF Anchor Rule Generators (M-1 §2.1)
// ---------------------------------------------------------------------------

/// Operating mode selecting which PF anchor ruleset to synthesize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PfPolicyMode {
    /// External Clash Verge Rev TUN or pure `cm-core` mode (4 active rules).
    External,
    /// Built-in managed Mihomo app-scope mode (6 active rules).
    Managed,
    /// Lockdown-only degradation mode (2 group block rules; releases `<app_port>` and `17893`).
    Lockdown,
}

/// Generate the exact 4-rule PF anchor policy for External TUN / `cm-core` mode (`M-1 §2.1`):
///
/// 1. Allow `group <gid>` TCP to `127.0.0.1:<app_port>` on `lo0`.
/// 2. Block-return all other outbound TCP/UDP for `group <gid>` (fast RST/unreachable).
/// 3. Block-drop all other outbound protocols (ICMP/ICMPv6/raw/etc.) for `group <gid>`.
/// 4. Block all other local processes from reaching `127.0.0.1:<app_port>` on `lo0`.
pub fn external_rules(app_port: u16, gid: u32) -> Result<String, PfError> {
    validate_port(app_port)?;
    validate_gid(gid)?;
    Ok(format!(
        "pass out quick on lo0 proto tcp from any to 127.0.0.1 port {app_port} group {gid} keep state\n\
         block return out quick proto {{ tcp udp }} from any to any group {gid}\n\
         block drop out quick from any to any group {gid}\n\
         block return out quick on lo0 proto tcp from any to 127.0.0.1 port {app_port}\n"
    ))
}

/// Generate the exact 6-rule PF anchor policy for Built-in Managed Mihomo mode (`M-1 §2.1`):
///
/// Includes the 4 external rules plus:
/// 5. Allow `user <uid>` TCP to `127.0.0.1:17893` on `lo0` (for `cfc-gateway` / `cfc-checks`).
/// 6. Block all other local users (including `nobody` SSRF) from `127.0.0.1:17893` on `lo0`.
///
/// Rules 2–3 (`block ... group <gid>`) precede Rule 5 so protected apps (`uid`, `group <gid>`)
/// are still blocked from bypassing the gateway directly to `17893` or via non-TCP/UDP protocols.
pub fn managed_rules(app_port: u16, uid: u32, gid: u32) -> Result<String, PfError> {
    validate_port(app_port)?;
    validate_gid_for_uid(uid, gid)?;
    let mut rules = external_rules(app_port, gid)?;
    rules.push_str(&format!(
        "pass out quick on lo0 proto tcp from any to 127.0.0.1 port {MANAGED_UPSTREAM_PORT} user {uid} keep state\n\
         block return out quick on lo0 proto tcp from any to 127.0.0.1 port {MANAGED_UPSTREAM_PORT}\n"
    ));
    Ok(rules)
}

/// Generate the exact 2-rule PF anchor policy for lockdown-only degradation (`M-1 §2.1`):
///
/// Keeps any surviving protected processes cut off from TCP, UDP, and all
/// non-TCP/UDP protocols (ICMP/ICMPv6/etc.) while releasing `<app_port>` (and
/// `17893`) if `cfc-gateway` exits or loses listener ownership.
pub fn lockdown_only_rules(gid: u32) -> Result<String, PfError> {
    validate_gid(gid)?;
    Ok(format!(
        "block return out quick proto {{ tcp udp }} from any to any group {gid}\n\
         block drop out quick from any to any group {gid}\n"
    ))
}

/// Generate the PF anchor ruleset for a given [`PfPolicyMode`], enforcing strict
/// `(uid, gid)` pairing across all modes.
pub fn rules_for_mode(
    mode: PfPolicyMode,
    app_port: Option<u16>,
    uid: u32,
    gid: u32,
) -> Result<String, PfError> {
    validate_gid_for_uid(uid, gid)?;
    match mode {
        PfPolicyMode::External => {
            let port = app_port.ok_or(PfError::InvalidPort(0))?;
            external_rules(port, gid)
        }
        PfPolicyMode::Managed => {
            let port = app_port.ok_or(PfError::InvalidPort(0))?;
            managed_rules(port, uid, gid)
        }
        PfPolicyMode::Lockdown => lockdown_only_rules(gid),
    }
}

// ---------------------------------------------------------------------------
// PF Signature & Baseline Verification
// ---------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for &b in &digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Verify that `pfctl -s info` reports PF as enabled.
pub fn validate_pf_enabled(pf_info: &str) -> Result<(), PfError> {
    if pf_info
        .lines()
        .any(|line| line.starts_with("Status: Enabled"))
    {
        Ok(())
    } else {
        Err(PfError::PfDisabled)
    }
}

/// Verify that `pfctl -sr` preserves the exact unconditional `anchor "com.apple/*" all`
/// (or `anchor "com.apple/*"`) hook, contains NO custom top-level `pass`/`block`/`match`/`antispoof`
/// filter rules, and contains NO unauthorized top-level `anchor` filter rules that could
/// precede or bypass `com.apple/*`.
pub fn validate_root_rules(root_rules: &str) -> Result<(), PfError> {
    let mut has_apple_anchor = false;
    for raw_line in root_rules.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "anchor \"com.apple/*\" all" || trimmed == "anchor \"com.apple/*\"" {
            has_apple_anchor = true;
            continue;
        }
        let first_tok = trimmed.split_whitespace().next().unwrap_or("");
        if matches!(first_tok, "pass" | "block" | "match" | "antispoof" | "anchor")
            || trimmed.starts_with("anchor\"")
        {
            return Err(PfError::RootRulesInvalid);
        }
    }
    if !has_apple_anchor {
        return Err(PfError::RootRulesInvalid);
    }
    Ok(())
}

/// Verify `pfctl -s Interfaces -v` output confirms loopback filtering is active
/// (i.e. neither `lo0` nor the `lo` interface group carries `(skip)` from `set skip on lo0`).
pub fn validate_interfaces_no_skip_lo0(interfaces_out: &str) -> Result<(), PfError> {
    let mut saw_lo0 = false;
    for raw_line in interfaces_out.lines() {
        // Indented detail lines belong to the previous interface entry.
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            continue;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let ifname = parts.next().unwrap_or("");
        if ifname == "lo0" || ifname == "lo" {
            if ifname == "lo0" {
                saw_lo0 = true;
            }
            if parts.any(|tok| tok.eq_ignore_ascii_case("(skip)") || tok.eq_ignore_ascii_case("skip"))
            {
                return Err(PfError::LoopbackSkipped);
            }
        }
    }
    if !saw_lo0 {
        return Err(PfError::LoopbackSkipped);
    }
    Ok(())
}

/// Pure signature computation from captured `pfctl` outputs (`-s info`, `-sr`, `-a <anchor> -sr`).
pub fn compute_pf_signature_from_outputs(
    pf_info: &str,
    root_rules: &str,
    anchor_rules: &str,
) -> Result<PfBaseline, PfError> {
    validate_pf_enabled(pf_info)?;
    validate_root_rules(root_rules)?;
    if anchor_rules.trim().is_empty() {
        return Err(PfError::AnchorEmpty);
    }
    Ok([
        sha256_hex(root_rules.as_bytes()),
        sha256_hex(anchor_rules.as_bytes()),
    ])
}

/// Pure signature computation including `pfctl -s Interfaces -v` (`set skip on lo0` check).
pub fn compute_pf_signature_with_interfaces(
    pf_info: &str,
    root_rules: &str,
    anchor_rules: &str,
    interfaces_out: &str,
) -> Result<PfBaseline, PfError> {
    validate_interfaces_no_skip_lo0(interfaces_out)?;
    compute_pf_signature_from_outputs(pf_info, root_rules, anchor_rules)
}

/// Pure baseline comparison against already-captured `pfctl` outputs.
pub fn verify_pf_baseline_from_outputs(
    pf_info: &str,
    root_rules: &str,
    anchor_rules: &str,
    expected: &PfBaseline,
) -> Result<(), PfError> {
    validate_baseline_format(expected)?;
    let observed = compute_pf_signature_from_outputs(pf_info, root_rules, anchor_rules)?;
    if observed[0] != expected[0] {
        return Err(PfError::RootRulesChanged);
    }
    if observed[1] != expected[1] {
        return Err(PfError::AnchorRulesChanged);
    }
    Ok(())
}

fn set_nonblocking(fd: libc::c_int) -> io::Result<()> {
    // SAFETY: `fcntl(F_GETFL/F_SETFL)` on a valid owned pipe file descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn terminate_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

struct CommandOutput {
    status_code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Execute an exact binary with cleared environment, optional stdin payload,
/// bounded stdout/stderr buffers, and a sleep-advancing `CLOCK_MONOTONIC` timeout.
///
/// Uses non-blocking `poll(2)` so stdout/stderr pipes can never deadlock and
/// children are always killed and reaped on timeout or buffer overflow.
fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout_ns: u64,
    max_output_bytes: usize,
) -> Result<CommandOutput, PfError> {
    let args_label = args.join(" ");
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().map_err(|err| PfError::PfctlFailed {
        args: args_label.clone(),
        detail: err.to_string(),
    })?;

    let deadline = monotonic_now_ns().saturating_add(timeout_ns);

    if let Some(data) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            if let Err(err) = set_nonblocking(stdin.as_raw_fd()) {
                terminate_and_reap(&mut child);
                return Err(PfError::PfctlFailed {
                    args: args_label,
                    detail: err.to_string(),
                });
            }
            let mut written = 0usize;
            while written < data.len() {
                let now = monotonic_now_ns();
                if now >= deadline {
                    drop(stdin);
                    terminate_and_reap(&mut child);
                    return Err(PfError::PfctlTimeout { args: args_label });
                }
                match stdin.write(&data[written..]) {
                    Ok(0) => {
                        drop(stdin);
                        terminate_and_reap(&mut child);
                        return Err(PfError::PfctlFailed {
                            args: args_label,
                            detail: "short write to child stdin".to_owned(),
                        });
                    }
                    Ok(n) => written += n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        let rem_ms = ((deadline.saturating_sub(now)) / 1_000_000)
                            .clamp(1, i32::MAX as u64) as libc::c_int;
                        let mut pfd = libc::pollfd {
                            fd: stdin.as_raw_fd(),
                            events: libc::POLLOUT,
                            revents: 0,
                        };
                        // SAFETY: Single valid `pollfd` on stack.
                        unsafe {
                            let _ = libc::poll(&mut pfd, 1, rem_ms);
                        }
                    }
                    Err(err) => {
                        drop(stdin);
                        terminate_and_reap(&mut child);
                        return Err(PfError::PfctlFailed {
                            args: args_label,
                            detail: err.to_string(),
                        });
                    }
                }
            }
            // Drop stdin immediately so child sees EOF on `-f -`.
        }
    }

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    if let Some(ref p) = stdout_pipe {
        if let Err(err) = set_nonblocking(p.as_raw_fd()) {
            terminate_and_reap(&mut child);
            return Err(PfError::PfctlFailed {
                args: args_label,
                detail: err.to_string(),
            });
        }
    }
    if let Some(ref p) = stderr_pipe {
        if let Err(err) = set_nonblocking(p.as_raw_fd()) {
            terminate_and_reap(&mut child);
            return Err(PfError::PfctlFailed {
                args: args_label,
                detail: err.to_string(),
            });
        }
    }

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut exit_status = None;
    let mut chunk = [0u8; 4096];

    loop {
        if stdout_pipe.is_none() && stderr_pipe.is_none() {
            if exit_status.is_none() {
                match child.try_wait() {
                    Ok(Some(st)) => exit_status = Some(st),
                    Ok(None) => {
                        let now = monotonic_now_ns();
                        if now >= deadline {
                            terminate_and_reap(&mut child);
                            return Err(PfError::PfctlTimeout { args: args_label });
                        }
                        let sleep_ns = deadline.saturating_sub(now).min(5_000_000);
                        std::thread::sleep(Duration::from_nanos(sleep_ns));
                        continue;
                    }
                    Err(err) => {
                        terminate_and_reap(&mut child);
                        return Err(PfError::PfctlFailed {
                            args: args_label,
                            detail: err.to_string(),
                        });
                    }
                }
            }
            break;
        }

        let now = monotonic_now_ns();
        if now >= deadline {
            terminate_and_reap(&mut child);
            return Err(PfError::PfctlTimeout { args: args_label });
        }

        let mut pfds = [
            libc::pollfd {
                fd: stdout_pipe.as_ref().map_or(-1, |p| p.as_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stderr_pipe.as_ref().map_or(-1, |p| p.as_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        let rem_ms = ((deadline.saturating_sub(now) + 999_999) / 1_000_000)
            .clamp(1, i32::MAX as u64) as libc::c_int;
        // SAFETY: `pfds` is a valid 2-element stack array of `pollfd`.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, rem_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            terminate_and_reap(&mut child);
            return Err(PfError::PfctlFailed {
                args: args_label,
                detail: err.to_string(),
            });
        }

        // Drain stdout if ready (or closed).
        if pfds[0].revents != 0 {
            if let Some(ref mut pipe) = stdout_pipe {
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) => {
                            stdout_pipe = None;
                            break;
                        }
                        Ok(n) => {
                            if stdout_buf.len().saturating_add(n) > max_output_bytes {
                                terminate_and_reap(&mut child);
                                return Err(PfError::PfctlOutputTooLarge { args: args_label });
                            }
                            stdout_buf.extend_from_slice(&chunk[..n]);
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            stdout_pipe = None;
                            break;
                        }
                    }
                }
            }
        }

        // Drain stderr if ready (or closed).
        if pfds[1].revents != 0 {
            if let Some(ref mut pipe) = stderr_pipe {
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) => {
                            stderr_pipe = None;
                            break;
                        }
                        Ok(n) => {
                            if stderr_buf.len().saturating_add(n) > max_output_bytes {
                                terminate_and_reap(&mut child);
                                return Err(PfError::PfctlOutputTooLarge { args: args_label });
                            }
                            stderr_buf.extend_from_slice(&chunk[..n]);
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            stderr_pipe = None;
                            break;
                        }
                    }
                }
            }
        }

        if exit_status.is_none() {
            if let Ok(Some(st)) = child.try_wait() {
                exit_status = Some(st);
            }
        }
    }

    Ok(CommandOutput {
        status_code: exit_status.and_then(|s| s.code()),
        stdout: stdout_buf,
        stderr: stderr_buf,
    })
}

fn run_pfctl_read(args: &[&str]) -> Result<String, PfError> {
    let out = run_command_with_timeout(
        PFCTL_PATH,
        args,
        None,
        PFCTL_TIMEOUT_NS,
        MAX_PFCTL_OUTPUT_BYTES,
    )?;
    if out.status_code != Some(0) {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let trimmed = stderr.trim();
        let tail: String = trimmed
            .chars()
            .rev()
            .take(500)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return Err(PfError::PfctlFailed {
            args: args.join(" "),
            detail: if tail.is_empty() {
                format!("exit={:?}", out.status_code)
            } else {
                tail
            },
        });
    }
    String::from_utf8(out.stdout).map_err(|_| PfError::PfctlFailed {
        args: args.join(" "),
        detail: "pfctl stdout was not valid UTF-8".to_owned(),
    })
}

fn run_pfctl_write(args: &[&str], stdin_data: Option<&str>) -> Result<String, PfError> {
    let out = run_command_with_timeout(
        PFCTL_PATH,
        args,
        stdin_data.map(str::as_bytes),
        PFCTL_APPLY_TIMEOUT_NS,
        MAX_PFCTL_OUTPUT_BYTES,
    )?;
    if out.status_code != Some(0) {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let trimmed = stderr.trim();
        let tail: String = trimmed
            .chars()
            .rev()
            .take(500)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return Err(PfError::PfctlFailed {
            args: args.join(" "),
            detail: if tail.is_empty() {
                format!("exit={:?}", out.status_code)
            } else {
                tail
            },
        });
    }
    String::from_utf8(out.stdout).map_err(|_| PfError::PfctlFailed {
        args: args.join(" "),
        detail: "pfctl stdout was not valid UTF-8".to_owned(),
    })
}

/// Read-only PF audit query returning `[root_rules_sha256, anchor_rules_sha256]`.
///
/// Executes `/sbin/pfctl` with a cleared environment (`LC_ALL=C`) and a 1s
/// `CLOCK_MONOTONIC` timeout per query, verifying:
/// 1. `pfctl -s info` reports `Status: Enabled`.
/// 2. `pfctl -sr` retains exact `anchor "com.apple/*" all` with no custom top-level rules/anchors.
/// 3. `pfctl -s Interfaces -v` confirms `lo0` is NOT skipped (`set skip on lo0`).
/// 4. `pfctl -a <anchor> -sr` is non-empty.
pub fn pf_signature(anchor: &str) -> Result<PfBaseline, PfError> {
    validate_anchor(anchor)?;
    let info = run_pfctl_read(&["-s", "info"])?;
    validate_pf_enabled(&info)?;
    let parent = run_pfctl_read(&["-sr"])?;
    validate_root_rules(&parent)?;
    let interfaces = run_pfctl_read(&["-s", "Interfaces", "-v"])?;
    validate_interfaces_no_skip_lo0(&interfaces)?;
    let anchor_rules = run_pfctl_read(&["-a", anchor, "-sr"])?;
    compute_pf_signature_with_interfaces(&info, &parent, &anchor_rules, &interfaces)
}

/// Verify that the live macOS PF state and anchor ruleset exactly match `expected`.
///
/// Fails closed if `anchor` or `expected` is malformed, PF is disabled, root rules
/// changed, `lo0` is skipped, anchor is empty, or anchor rules drifted.
pub fn verify_pf_baseline(anchor: &str, expected: &PfBaseline) -> Result<(), PfError> {
    validate_anchor(anchor)?;
    validate_baseline_format(expected)?;
    let observed = pf_signature(anchor)?;
    if observed[0] != expected[0] {
        return Err(PfError::RootRulesChanged);
    }
    if observed[1] != expected[1] {
        return Err(PfError::AnchorRulesChanged);
    }
    Ok(())
}

fn verify_pfctl_dry_run_non_empty(dry_run_stdout: &str) -> Result<(), PfError> {
    let has_filter_rule = dry_run_stdout.lines().any(|line| {
        let t = line.trim();
        t.starts_with("pass ") || t.starts_with("block ")
    });
    if !has_filter_rule {
        return Err(PfError::AnchorEmpty);
    }
    Ok(())
}

/// Privileged helper to validate, load, and baseline a ruleset into `anchor`.
///
/// Performs strict safety checks before live mutation:
/// 1. Validates `anchor` <-> `(uid, gid, prod/selftest)` domain binding and rule text
///    (rejecting comment-only rules, wrong GIDs, and port `17893` in selftest anchors).
/// 2. Verifies root rules (`pfctl -sr`) and loopback filtering (`pfctl -s Interfaces -v`).
/// 3. Syntax-checks (`pfctl -n -v -a <anchor> -f -`) and confirms parsed output contains
///    at least one filter rule before live loading (`pfctl -a <anchor> -f -`).
/// 4. Enables PF (`pfctl -E`) ONLY for production anchors; refuses to mutate PF enable
///    state for selftest anchors (`Err(PfError::PfDisabled)`).
/// 5. Returns the fresh [`PfBaseline`] via [`pf_signature`].
pub fn apply_anchor_rules(anchor: &str, rules: &str) -> Result<PfBaseline, PfError> {
    validate_rules_for_anchor(anchor, rules)?;
    let root_rules = run_pfctl_read(&["-sr"])?;
    validate_root_rules(&root_rules)?;
    let interfaces = run_pfctl_read(&["-s", "Interfaces", "-v"])?;
    validate_interfaces_no_skip_lo0(&interfaces)?;

    if is_selftest_anchor(anchor) {
        let info = run_pfctl_read(&["-s", "info"])?;
        validate_pf_enabled(&info)?;
    }

    let dry_out = run_pfctl_write(&["-n", "-v", "-a", anchor, "-f", "-"], Some(rules))?;
    verify_pfctl_dry_run_non_empty(&dry_out)?;
    run_pfctl_write(&["-a", anchor, "-f", "-"], Some(rules))?;

    if !is_selftest_anchor(anchor) {
        let info = run_pfctl_read(&["-s", "info"])?;
        if validate_pf_enabled(&info).is_err() {
            run_pfctl_write(&["-E"], None)?;
        }
    }
    pf_signature(anchor)
}

/// Privileged helper to transition an anchor to lockdown-only degradation (`M-1 §2.1`),
/// blocking all TCP/UDP for `gid` while releasing `<app_port>` and `17893`.
///
/// Enforces strict anchor <-> GID binding, then **unconditionally** installs the
/// 1-line block rule BEFORE auditing root rules so stale `pass out ... port <app_port>`
/// rules are stripped even during emergency PF tampering degradation.
pub fn apply_lockdown_only(anchor: &str, gid: u32) -> Result<PfBaseline, PfError> {
    validate_anchor_for_gid(anchor, gid)?;
    let rules = lockdown_only_rules(gid)?;
    validate_rules_for_anchor(anchor, &rules)?;
    let dry_out = run_pfctl_write(&["-n", "-v", "-a", anchor, "-f", "-"], Some(&rules))?;
    verify_pfctl_dry_run_non_empty(&dry_out)?;
    run_pfctl_write(&["-a", anchor, "-f", "-"], Some(&rules))?;
    pf_signature(anchor)
}

/// Privileged helper to flush an isolated selftest anchor (`pfctl -a <anchor> -F rules`).
///
/// Rejects non-selftest anchors so production anchors cannot be accidentally flushed.
pub fn flush_selftest_anchor(anchor: &str) -> Result<(), PfError> {
    validate_anchor(anchor)?;
    if !anchor.starts_with(PF_SELFTEST_ANCHOR_PREFIX) {
        return Err(PfError::InvalidAnchor(
            "flush_selftest_anchor refuses non-selftest anchors".to_owned(),
        ));
    }
    let _ = run_pfctl_write(&["-a", anchor, "-F", "rules"], None)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Irreversible Process Identity Drop (`drop_identity`)
// ---------------------------------------------------------------------------

/// Query the live kernel supplementary group list via `getgroups(2)`.
///
/// Unlike `getgrouplist(3)`, `getgroups(2)` inspects the process's actual kernel
/// credential set after `setgroups(2)`.
pub fn kernel_groups() -> Result<Vec<u32>, PfError> {
    // SAFETY: `getgroups(0, NULL)` queries the current group count without writing memory.
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count < 0 {
        return Err(PfError::IdentityDropFailed(format!(
            "getgroups(0) failed: {}",
            io::Error::last_os_error()
        )));
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let len = count as usize;
    let mut groups: Vec<libc::gid_t> = vec![0; len];
    // SAFETY: `groups` has exact length `count` writable `gid_t` slots.
    let actual = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
    if actual < 0 {
        return Err(PfError::IdentityDropFailed(format!(
            "getgroups({count}) failed: {}",
            io::Error::last_os_error()
        )));
    }
    groups.truncate(actual as usize);
    Ok(groups)
}

/// Pure verification helper checking that all process IDs and `getgroups(2)`
/// match `(expected_uid, expected_gid)` exclusively.
fn verify_dropped_identity(
    expected_uid: u32,
    expected_gid: u32,
    actual_uid: u32,
    actual_euid: u32,
    actual_gid: u32,
    actual_egid: u32,
    groups: &[u32],
) -> Result<(), PfError> {
    if actual_uid != expected_uid
        || actual_euid != expected_uid
        || actual_gid != expected_gid
        || actual_egid != expected_gid
    {
        return Err(PfError::IdentityDropFailed(format!(
            "credential mismatch after drop: expected ({expected_uid}, {expected_gid}), \
             got uid={actual_uid} euid={actual_euid} gid={actual_gid} egid={actual_egid}"
        )));
    }
    if groups != [expected_gid] {
        return Err(PfError::IdentityDropFailed(format!(
            "supplementary groups must contain only [{expected_gid}], got {groups:?}"
        )));
    }
    Ok(())
}

fn sync_dropped_user_env(uid: u32) {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0u8; 4096];
    // SAFETY: Valid stack `passwd` output and writable buffer of length 4096.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() && !pwd.pw_dir.is_null() && !pwd.pw_name.is_null() {
        // SAFETY: Valid NUL-terminated C strings inside `buf`.
        let home = unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) }.to_str().ok();
        let user = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }.to_str().ok();
        if let (Some(home), Some(user)) = (home, user) {
            if !home.is_empty() && !user.is_empty() {
                std::env::set_var("HOME", home);
                std::env::set_var("USER", user);
                std::env::set_var("LOGNAME", user);
                return;
            }
        }
    }
    // Never retain inherited root HOME/USER/LOGNAME after dropping privileges.
    std::env::remove_var("HOME");
    std::env::remove_var("USER");
    std::env::remove_var("LOGNAME");
}

/// Perform irreversible `setgroups` -> `setgid` -> `setuid` drop + 6-ID check.
///
/// NOTE: If a failure occurs mid-drop (after `setgroups`/`setgid` and before
/// `setuid`), callers MUST immediately terminate (`_exit`) rather than continuing
/// with mutated root credentials.
fn drop_identity_core(uid: u32, gid: u32) -> Result<(), PfError> {
    let single_group: [libc::gid_t; 1] = [gid];
    // SAFETY: Single-element `gid_t` array pointer valid for `ngroups = 1`.
    if unsafe { libc::setgroups(1, single_group.as_ptr()) } != 0 {
        return Err(PfError::IdentityDropFailed(format!(
            "setgroups([{gid}]) failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: Standard POSIX credential transition while still privileged.
    if unsafe { libc::setgid(gid) } != 0 {
        return Err(PfError::IdentityDropFailed(format!(
            "setgid({gid}) failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: Irreversible transition from root to unprivileged `uid`.
    if unsafe { libc::setuid(uid) } != 0 {
        return Err(PfError::IdentityDropFailed(format!(
            "setuid({uid}) failed: {}",
            io::Error::last_os_error()
        )));
    }

    // SAFETY: Read-only POSIX credential getters.
    let (actual_uid, actual_euid, actual_gid, actual_egid) = unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        )
    };
    let groups = kernel_groups()?;
    verify_dropped_identity(
        uid,
        gid,
        actual_uid,
        actual_euid,
        actual_gid,
        actual_egid,
        &groups,
    )?;

    // Also confirm saved set-user-ID and saved set-group-ID (`svuid`/`svgid`)
    // via Darwin `PROC_PIDTBSDINFO` (`status.c::cm_process_birth`).
    // SAFETY: `getpid()` is always safe.
    let self_pid = unsafe { libc::getpid() };
    if ffi::process_birth(self_pid, uid, gid, None).is_none() {
        return Err(PfError::IdentityDropFailed(
            "kernel PROC_PIDTBSDINFO real/effective/saved credential check failed".to_owned(),
        ));
    }

    // Sync HOME/USER/LOGNAME to match `Sources/firewall.py::drop_identity` so
    // `SecKeychainCopyDefault()` never sees stale `/var/root`.
    sync_dropped_user_env(uid);
    Ok(())
}

/// Irreversibly drop process credentials to a strictly validated protected
/// `(uid, gid)` pair (`500 <= uid < 2500`, `gid == 60000+uid` or `62000+uid`).
///
/// Clears supplementary groups via `libc::setgroups(1, &[gid])`, sets primary
/// GID and UID via `libc::setgid` / `libc::setuid`, syncs `HOME`/`USER`/`LOGNAME`,
/// and verifies that real, effective, saved IDs, and `getgroups(2)` contain ONLY `gid`.
pub fn drop_identity(uid: u32, gid: u32) -> Result<(), PfError> {
    validate_gid_for_uid(uid, gid)?;
    drop_identity_core(uid, gid)
}

/// Validate an unprivileged `(uid, gid)` target for [`drop_identity_unprivileged`]:
/// permits ONLY dynamically resolved `nobody:nobody` (`4294967294:4294967294` on macOS)
/// OR a local non-system user (`500 <= uid < 2500`) with a non-privileged, non-admin,
/// non-protected GID (rejecting `0..=9`, `80` (`admin`), `u32::MAX`, and `60500..64500`).
pub fn validate_unprivileged_drop_target(uid: u32, gid: u32) -> Result<(), PfError> {
    if let Ok(nobody) = crate::mihomo_runner::lookup_nobody() {
        if uid == nobody.uid && gid == nobody.gid {
            return Ok(());
        }
    }
    validate_uid(uid)?;
    if gid <= 9
        || gid == 80
        || gid == u32::MAX
        || (MIN_VALID_GID..MAX_VALID_GID_EXCLUSIVE).contains(&gid)
    {
        return Err(PfError::InvalidGid(gid));
    }
    Ok(())
}

/// Irreversibly drop process credentials to a strictly validated non-root
/// `(uid, gid)` pair (`nobody:nobody` or a user's ordinary primary `pw_gid`
/// for `_vpn` preflight checks).
pub fn drop_identity_unprivileged(uid: u32, gid: u32) -> Result<(), PfError> {
    validate_unprivileged_drop_target(uid, gid)?;
    drop_identity_core(uid, gid)
}

// ---------------------------------------------------------------------------
// Read-Only Login Session & Keychain Availability (`Security.framework`)
// ---------------------------------------------------------------------------

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SessionGetInfo(session: u32, session_id: *mut u32, attributes: *mut u32) -> i32;
    fn SecKeychainCopyDefault(keychain: *mut *mut c_void) -> i32;
    fn SecKeychainGetStatus(keychain: *mut c_void, status: *mut u32) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(cf: *const c_void);
}

struct CfReleaseGuard(*mut c_void);

impl Drop for CfReleaseGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Releases a retained `SecKeychainRef` returned by `SecKeychainCopyDefault`.
            unsafe { CFRelease(self.0) };
        }
    }
}

/// Read-only snapshot of the caller's macOS Security audit session and default
/// login keychain availability, matching `Sources/firewall.py::login_session_state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginSessionState {
    pub session_status: i32,
    pub session_id: u32,
    pub session_attributes: u32,
    pub keychain_status: i32,
    pub keychain_flags: u32,
}

/// Pure validation predicate matching `Sources/firewall.py::require_login_session`.
///
/// Requires:
/// - `session_status == 0`
/// - `sessionHasGraphicAccess (0x10)` set and `sessionIsRoot (0x01)` clear
/// - `keychain_status == 0`
/// - `kSecUnlockStateStatus | kSecReadPermStatus | kSecWritePermStatus` (`0x07`) all set
pub fn validate_login_session_state(state: &LoginSessionState) -> Result<(), PfError> {
    let attrs = state.session_attributes;
    if state.session_status != 0
        || (attrs & SESSION_HAS_GRAPHIC_ACCESS) == 0
        || (attrs & SESSION_IS_ROOT) != 0
    {
        return Err(PfError::NotInLoginSession(*state));
    }
    if state.keychain_status != 0
        || (state.keychain_flags & SEC_KEYCHAIN_REQUIRED_FLAGS) != SEC_KEYCHAIN_REQUIRED_FLAGS
    {
        return Err(PfError::KeychainUnavailable(*state));
    }
    Ok(())
}

/// Read-only query of the current macOS security session and default keychain
/// status via `Security.framework`. Never reads, modifies, or unlocks any item.
pub fn login_session_state() -> LoginSessionState {
    let mut session_id: u32 = 0;
    let mut session_attributes: u32 = 0;
    // SAFETY: Stack pointers are valid and properly aligned `u32` outputs.
    let session_status = unsafe {
        SessionGetInfo(
            CALLER_SECURITY_SESSION,
            &mut session_id,
            &mut session_attributes,
        )
    };

    let mut keychain: *mut c_void = std::ptr::null_mut();
    let mut keychain_flags: u32 = 0;
    // SAFETY: `keychain` is a valid writable pointer slot for `SecKeychainCopyDefault`.
    let mut keychain_status = unsafe { SecKeychainCopyDefault(&mut keychain) };
    if keychain_status == 0 && !keychain.is_null() {
        let _guard = CfReleaseGuard(keychain);
        // SAFETY: `keychain` is a valid retained `SecKeychainRef`, `keychain_flags` is aligned.
        keychain_status = unsafe { SecKeychainGetStatus(keychain, &mut keychain_flags) };
    } else if keychain_status == 0 {
        keychain_status = ERR_SEC_NO_DEFAULT_KEYCHAIN;
    }

    LoginSessionState {
        session_status,
        session_id,
        session_attributes,
        keychain_status,
        keychain_flags,
    }
}

/// Verify that the process is executing inside an interactive non-root user
/// desktop login session with an unlocked, readable, writable default keychain.
pub fn require_login_session() -> Result<LoginSessionState, PfError> {
    let state = login_session_state();
    validate_login_session_state(&state)?;
    Ok(state)
}

// ---------------------------------------------------------------------------
// Application Launch Argument & Environment Builders (`chrome`, `claude`)
// ---------------------------------------------------------------------------

/// Protected desktop applications launched via `cm-helper`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppTarget {
    Chrome,
    Claude,
}

impl AppTarget {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Claude => "claude",
        }
    }
}

/// Complete, validated launch specification for a protected application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppLaunchSpec {
    pub target: AppTarget,
    pub binary: PathBuf,
    /// Arguments excluding `argv[0]` (suitable for `Command::args`).
    pub args: Vec<String>,
    /// Local gateway URL (`http://127.0.0.1:<app_port>`).
    pub proxy_url: String,
    /// Sanitized environment with proxy variables pointing to `proxy_url` and `NO_PROXY=""`.
    pub env: BTreeMap<String, String>,
}

impl AppLaunchSpec {
    /// Return the full `argv` vector with `argv[0] == binary`, matching `firewall.py::app_arguments`.
    pub fn argv(&self) -> Vec<String> {
        let mut full = Vec::with_capacity(1 + self.args.len());
        full.push(self.binary.to_string_lossy().into_owned());
        full.extend(self.args.iter().cloned());
        full
    }
}

fn validate_clean_abs_path<'a>(path: &'a Path, label: &'static str) -> Result<&'a str, PfError> {
    let s = path.to_str().ok_or(PfError::InvalidPath(label))?;
    if s.is_empty() || !path.is_absolute() {
        return Err(PfError::InvalidPath(label));
    }
    if s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(PfError::InvalidPath(label));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(PfError::InvalidPath(label));
    }
    Ok(s)
}

/// Build the sanitized proxy environment for a protected application, matching
/// `Sources/vpn_check.py::application_environment` while also stripping `DYLD_*`.
///
/// - Rejects invalid/reserved ports (`0`, `7893`, `17893`).
/// - Removes any existing `*_proxy` (case-insensitive) and `DYLD_*` variables.
/// - Sets `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `http_proxy`, `https_proxy`,
///   and `all_proxy` to `http://127.0.0.1:<app_port>`.
/// - Explicitly sets `NO_PROXY=""` and `no_proxy=""`.
pub fn application_environment<I, K, V>(
    base_env: I,
    app_port: u16,
) -> Result<BTreeMap<String, String>, PfError>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    validate_port(app_port)?;
    let proxy = format!("http://127.0.0.1:{app_port}");
    let mut env = BTreeMap::new();
    for (k, v) in base_env {
        let key: String = k.into();
        let val: String = v.into();
        if key.is_empty()
            || key.bytes().any(|b| b == 0 || b == b'=')
            || val.bytes().any(|b| b == 0)
        {
            continue;
        }
        let lower = key.to_ascii_lowercase();
        if lower.ends_with("_proxy")
            || lower.starts_with("dyld_")
            || matches!(
                lower.as_str(),
                "electron_run_as_node"
                    | "node_options"
                    | "node_extra_ca_certs"
                    | "node_tls_reject_unauthorized"
            )
        {
            continue;
        }
        env.insert(key, val);
    }
    for &key in PROXY_ENV_KEYS {
        env.insert(key.to_owned(), proxy.clone());
    }
    env.insert("NO_PROXY".to_owned(), String::new());
    env.insert("no_proxy".to_owned(), String::new());
    Ok(env)
}

/// Populate `HOME`, `USER`, and `LOGNAME` in a launch environment map after
/// dropping identity (matching `Sources/firewall.py::drop_identity`).
pub fn apply_user_identity_env(
    env: &mut BTreeMap<String, String>,
    home: &Path,
    username: &str,
) -> Result<(), PfError> {
    let home_str = validate_clean_abs_path(home, "home directory must be a clean absolute path")?;
    if username.is_empty()
        || username.len() > 128
        || username
            .bytes()
            .any(|b| b == 0 || b == b'\n' || b == b'\r' || b == b':')
    {
        return Err(PfError::InvalidPath("invalid username"));
    }
    env.insert("HOME".to_owned(), home_str.to_owned());
    env.insert("USER".to_owned(), username.to_owned());
    env.insert("LOGNAME".to_owned(), username.to_owned());
    Ok(())
}

/// Return the default Claude Desktop binary search candidates matching `firewall.py`.
pub fn claude_binary_candidates(home: &Path) -> Result<[PathBuf; 3], PfError> {
    validate_clean_abs_path(home, "home directory must be a clean absolute path")?;
    Ok([
        PathBuf::from(CLAUDE_DEFAULT_BINARY_PATH),
        home.join("Applications/Claude.app/Contents/MacOS/Claude"),
        home.join("Downloads/Claude.app/Contents/MacOS/Claude"),
    ])
}

fn common_proxy_args(proxy_url: &str) -> Vec<String> {
    vec![
        format!("--proxy-server={proxy_url}"),
        "--proxy-bypass-list=<-loopback>".to_owned(),
        "--disable-quic".to_owned(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_owned(),
    ]
}

/// Build the protected Google Chrome launch specification matching
/// `Sources/firewall.py::app_arguments(..., target='chrome', profile=smoke_profile)`.
///
/// Preserves `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`,
/// `--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1`,
/// dedicated `--user-data-dir`, and `NO_PROXY=""` / `no_proxy=""`.
pub fn chrome_app_arguments<I, K, V>(
    home: &Path,
    app_port: u16,
    smoke_profile: Option<&Path>,
    base_env: I,
) -> Result<AppLaunchSpec, PfError>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    validate_port(app_port)?;
    validate_clean_abs_path(home, "home directory must be a clean absolute path")?;
    let dedicated_profile = home.join(CHROME_PROFILE_REL_PATH);
    let profile_path = match smoke_profile {
        Some(p) => {
            validate_clean_abs_path(p, "smoke profile path must be a clean absolute path")?;
            p.to_path_buf()
        }
        None => dedicated_profile,
    };
    let profile_str = validate_clean_abs_path(
        &profile_path,
        "chrome profile path must be a clean absolute path",
    )?;

    let proxy_url = format!("http://127.0.0.1:{app_port}");
    let mut args = common_proxy_args(&proxy_url);
    args.push(format!("--host-resolver-rules={CHROME_HOST_RESOLVER_RULES}"));
    args.push(format!("--user-data-dir={profile_str}"));
    args.push("--no-first-run".to_owned());
    args.push("--disable-background-networking".to_owned());
    args.push("--disable-sync".to_owned());

    if smoke_profile.is_some() {
        args.push("--headless=new".to_owned());
        args.push("--dump-dom".to_owned());
        args.push(CLAUDE_SMOKE_URL.to_owned());
    } else {
        args.push("--restore-last-session".to_owned());
        args.push("--new-window".to_owned());
        args.push(CLAUDE_WEB_URL.to_owned());
    }

    let env = application_environment(base_env, app_port)?;
    Ok(AppLaunchSpec {
        target: AppTarget::Chrome,
        binary: PathBuf::from(CHROME_BINARY_PATH),
        args,
        proxy_url,
        env,
    })
}

/// Build the protected Claude Desktop launch specification matching
/// `Sources/firewall.py::app_arguments(..., target='claude')`.
///
/// Preserves `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`,
/// `--proxy-bypass-list=<-loopback>`, and `NO_PROXY=""` / `no_proxy=""`, while
/// intentionally omitting `--host-resolver-rules` (rejected by Electron/Claude Desktop).
pub fn claude_app_arguments<I, K, V>(
    binary: &Path,
    app_port: u16,
    base_env: I,
) -> Result<AppLaunchSpec, PfError>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    validate_port(app_port)?;
    validate_clean_abs_path(binary, "claude binary path must be a clean absolute path")?;
    let proxy_url = format!("http://127.0.0.1:{app_port}");
    let args = common_proxy_args(&proxy_url);
    let env = application_environment(base_env, app_port)?;
    Ok(AppLaunchSpec {
        target: AppTarget::Claude,
        binary: binary.to_path_buf(),
        args,
        proxy_url,
        env,
    })
}

/// Unified entry point matching `Sources/firewall.py::app_arguments` for `chrome` and `claude`.
pub fn app_arguments<I, K, V>(
    target: AppTarget,
    home: &Path,
    app_port: u16,
    binary_override: Option<&Path>,
    smoke_profile: Option<&Path>,
    base_env: I,
) -> Result<AppLaunchSpec, PfError>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    match target {
        AppTarget::Chrome => {
            let mut spec = chrome_app_arguments(home, app_port, smoke_profile, base_env)?;
            if let Some(bin) = binary_override {
                validate_clean_abs_path(bin, "chrome binary path must be a clean absolute path")?;
                spec.binary = bin.to_path_buf();
            }
            Ok(spec)
        }
        AppTarget::Claude => {
            validate_clean_abs_path(home, "home directory must be a clean absolute path")?;
            let bin = binary_override.unwrap_or_else(|| Path::new(CLAUDE_DEFAULT_BINARY_PATH));
            claude_app_arguments(bin, app_port, base_env)
        }
    }
}

// ---------------------------------------------------------------------------
// Unit Tests (ZERO `/sbin/pfctl` invocations, ZERO privileged writes)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PF_INFO_ENABLED: &str =
        "Status: Enabled for 0 days 01:23:45           Debug: Urgent\n";
    const SAMPLE_PF_ROOT_RULES: &str = concat!(
        "scrub-anchor \"com.apple/*\" all\n",
        "nat-anchor \"com.apple/*\" all\n",
        "rdr-anchor \"com.apple/*\" all\n",
        "dummynet-anchor \"com.apple/*\" all\n",
        "anchor \"com.apple/*\" all\n",
        "load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n",
    );

    #[test]
    fn external_rules_exact_four_rules_and_ordering() {
        let rules = external_rules(45678, 60501).expect("valid external rules");
        let lines: Vec<&str> = rules.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(
            lines[0],
            "pass out quick on lo0 proto tcp from any to 127.0.0.1 port 45678 group 60501 keep state"
        );
        assert_eq!(
            lines[1],
            "block return out quick proto { tcp udp } from any to any group 60501"
        );
        assert_eq!(
            lines[2],
            "block drop out quick from any to any group 60501"
        );
        assert_eq!(
            lines[3],
            "block return out quick on lo0 proto tcp from any to 127.0.0.1 port 45678"
        );
        assert!(rules.ends_with('\n'));
        assert!(validate_rules_for_anchor("com.apple/clashforclaude-501", &rules).is_ok());

        // Selftest GID (62000 + uid) is also accepted.
        let selftest = external_rules(1, 62501).expect("selftest gid valid");
        assert_eq!(selftest.lines().count(), 4);
        assert!(selftest.contains("port 1 group 62501 keep state"));
        assert!(selftest.contains("block drop out quick from any to any group 62501\n"));
        assert!(selftest.contains("to 127.0.0.1 port 1\n"));
        assert!(validate_rules_for_anchor("com.apple/clashforclaude-selftest-501", &selftest).is_ok());

        // Upper boundary port 65535 and max selftest GID 64499 (62000 + 2499).
        let max_valid = external_rules(65535, 64499).expect("boundary valid");
        assert_eq!(max_valid.lines().count(), 4);
    }

    #[test]
    fn managed_rules_exact_six_rules_and_ordering() {
        let rules = managed_rules(55065, 501, 60501).expect("valid managed rules");
        let lines: Vec<&str> = rules.lines().collect();
        assert_eq!(lines.len(), 6);
        assert_eq!(
            lines[0],
            "pass out quick on lo0 proto tcp from any to 127.0.0.1 port 55065 group 60501 keep state"
        );
        assert_eq!(
            lines[1],
            "block return out quick proto { tcp udp } from any to any group 60501"
        );
        assert_eq!(
            lines[2],
            "block drop out quick from any to any group 60501"
        );
        assert_eq!(
            lines[3],
            "block return out quick on lo0 proto tcp from any to 127.0.0.1 port 55065"
        );
        assert_eq!(
            lines[4],
            "pass out quick on lo0 proto tcp from any to 127.0.0.1 port 17893 user 501 keep state"
        );
        assert_eq!(
            lines[5],
            "block return out quick on lo0 proto tcp from any to 127.0.0.1 port 17893"
        );
        assert!(rules.ends_with('\n'));
        assert!(validate_rules_for_anchor("com.apple/clashforclaude-501", &rules).is_ok());

        // Managed rules strictly extend external rules with the two 17893 fence lines.
        let ext = external_rules(55065, 60501).unwrap();
        assert!(rules.starts_with(&ext));

        // Selftest GID pairing (uid=500, gid=62500) and upper boundary (uid=2499, gid=64499).
        assert_eq!(
            managed_rules(8080, 500, 62500).unwrap().lines().count(),
            6
        );
        assert_eq!(
            managed_rules(8080, 2499, 62499).unwrap().lines().count(),
            6
        );
        assert_eq!(
            managed_rules(8080, 2499, 64499).unwrap().lines().count(),
            6
        );
    }

    #[test]
    fn lockdown_only_rules_degrades_to_group_blocks_and_releases_ports() {
        let rules = lockdown_only_rules(60501).expect("valid lockdown rules");
        assert_eq!(
            rules,
            "block return out quick proto { tcp udp } from any to any group 60501\n\
             block drop out quick from any to any group 60501\n"
        );
        let lines: Vec<&str> = rules.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(!rules.contains("127.0.0.1"));
        assert!(!rules.contains("17893"));
        assert!(!rules.contains("pass "));
        assert!(validate_rules_for_anchor("com.apple/clashforclaude-501", &rules).is_ok());

        // Selftest GID works in lockdown degradation too.
        let selftest_lockdown = lockdown_only_rules(62501).expect("selftest lockdown");
        assert_eq!(
            selftest_lockdown,
            "block return out quick proto { tcp udp } from any to any group 62501\n\
             block drop out quick from any to any group 62501\n"
        );

        // Unified mode dispatcher enforces uid/gid pairing and lockdown degradation.
        let dispatched = rules_for_mode(PfPolicyMode::Lockdown, None, 501, 60501).unwrap();
        assert_eq!(dispatched, rules);
        assert_eq!(
            rules_for_mode(PfPolicyMode::External, Some(45678), 501, 60501).unwrap(),
            external_rules(45678, 60501).unwrap()
        );
        assert_eq!(
            rules_for_mode(PfPolicyMode::Managed, Some(45678), 501, 60501).unwrap(),
            managed_rules(45678, 501, 60501).unwrap()
        );
        assert_eq!(
            rules_for_mode(PfPolicyMode::External, None, 501, 60501),
            Err(PfError::InvalidPort(0))
        );
        assert_eq!(
            rules_for_mode(PfPolicyMode::Lockdown, None, 501, 60502),
            Err(PfError::InvalidGidForUid {
                uid: 501,
                gid: 60502
            })
        );
    }

    #[test]
    fn rejects_invalid_ports_uids_and_gids() {
        // Invalid & reserved ports.
        assert_eq!(validate_port(0), Err(PfError::InvalidPort(0)));
        assert_eq!(validate_port(7893), Err(PfError::ReservedPort(7893)));
        assert_eq!(validate_port(17893), Err(PfError::ReservedPort(17893)));
        assert_eq!(validate_port_u32(0), Err(PfError::InvalidPort(0)));
        assert_eq!(validate_port_u32(65536), Err(PfError::InvalidPort(65536)));
        assert_eq!(validate_port_u32(70000), Err(PfError::InvalidPort(70000)));
        assert_eq!(validate_port_u32(7893), Err(PfError::ReservedPort(7893)));
        assert_eq!(validate_port_u32(17893), Err(PfError::ReservedPort(17893)));
        assert_eq!(validate_port_u32(45678), Ok(45678));

        for bad_port in [0u16, 7893, 17893] {
            assert!(external_rules(bad_port, 60501).is_err());
            assert!(managed_rules(bad_port, 501, 60501).is_err());
        }

        // Invalid UIDs (outside 500..2500).
        for bad_uid in [0u32, 1, 499, 2500, 2501, 65534, 4_294_967_294, u32::MAX] {
            assert_eq!(validate_uid(bad_uid), Err(PfError::InvalidUid(bad_uid)));
            assert!(production_anchor(bad_uid).is_err());
            assert!(selftest_anchor(bad_uid, None).is_err());
            assert!(managed_rules(45678, bad_uid, 60000u32.saturating_add(bad_uid)).is_err());
            assert!(drop_identity(bad_uid, 60000u32.saturating_add(bad_uid)).is_err());
        }

        // Invalid standalone GIDs (outside 60500..64500).
        for bad_gid in [0u32, 20, 501, 59999, 60000, 60499, 64500, 64999, 65000, u32::MAX] {
            assert_eq!(validate_gid(bad_gid), Err(PfError::InvalidGid(bad_gid)));
            assert!(external_rules(45678, bad_gid).is_err());
            assert!(lockdown_only_rules(bad_gid).is_err());
        }

        // Mismatched (uid, gid) pairs must be rejected even if gid is in 60500..64500.
        for (uid, gid) in [
            (501u32, 20u32),
            (501, 0),
            (501, 60500),
            (501, 60502),
            (501, 61501),
            (501, 62500),
            (501, 62502),
            (500, 60501),
            (2499, 62500),
        ] {
            assert_eq!(
                validate_gid_for_uid(uid, gid),
                Err(PfError::InvalidGidForUid { uid, gid })
            );
            assert_eq!(
                managed_rules(45678, uid, gid),
                Err(PfError::InvalidGidForUid { uid, gid })
            );
            assert_eq!(
                drop_identity(uid, gid),
                Err(PfError::InvalidGidForUid { uid, gid })
            );
        }
    }

    #[test]
    fn anchor_naming_and_validation_rejects_injection() {
        assert_eq!(
            production_anchor(501).unwrap(),
            "com.apple/clashforclaude-501"
        );
        assert_eq!(
            selftest_anchor(501, None).unwrap(),
            "com.apple/clashforclaude-selftest-501"
        );
        assert_eq!(
            selftest_anchor(501, Some(12345)).unwrap(),
            "com.apple/clashforclaude-selftest-501-12345"
        );
        assert!(selftest_anchor(501, Some(0)).is_err());

        for good in [
            "com.apple/clashforclaude-501",
            "com.apple/clashforclaude-selftest-501",
            "com.apple/clashforclaude-selftest-501-9999",
            "com.apple/clashforclaude-m1-501-42",
        ] {
            assert_eq!(validate_anchor(good), Ok(()), "should accept {good}");
        }

        for bad in [
            "",
            "com.apple/*",
            "com.apple/clashforclaude-",
            "com.apple/clashforclaude--501",
            "com.apple/clashforclaude-501-",
            "com.apple/clashforclaude-501/*",
            "com.apple/clashforclaude-501\npass all",
            "com.apple/clashforclaude-501 -F",
            "-F",
            "other/clashforclaude-501",
            "com.apple/clashforclaude-501/sub",
            "com.apple/clashforclaude-501\0",
        ] {
            assert!(validate_anchor(bad).is_err(), "should reject {bad:?}");
            // Must fail BEFORE invoking `/sbin/pfctl`.
            assert!(matches!(pf_signature(bad), Err(PfError::InvalidAnchor(_))));
        }

        // Malformed expected baseline fails BEFORE invoking `/sbin/pfctl`.
        let valid_anchor = "com.apple/clashforclaude-501";
        let valid_hash = "a".repeat(64);
        assert_eq!(
            verify_pf_baseline(valid_anchor, &["short".to_owned(), valid_hash.clone()]),
            Err(PfError::InvalidBaseline(
                "root ruleset digest must be 64 lowercase hex characters"
            ))
        );
        assert_eq!(
            verify_pf_baseline(valid_anchor, &[valid_hash, "A".repeat(64)]),
            Err(PfError::InvalidBaseline(
                "anchor ruleset digest must be 64 lowercase hex characters"
            ))
        );
    }

    #[test]
    fn pf_signature_and_baseline_verification_pure_logic() {
        let anchor_rules = managed_rules(45678, 501, 60501).unwrap();
        let baseline = compute_pf_signature_from_outputs(
            SAMPLE_PF_INFO_ENABLED,
            SAMPLE_PF_ROOT_RULES,
            &anchor_rules,
        )
        .expect("baseline computation");
        assert!(is_valid_sha256_hex(&baseline[0]));
        assert!(is_valid_sha256_hex(&baseline[1]));
        assert_ne!(baseline[0], baseline[1]);

        // Matching outputs pass.
        assert_eq!(
            verify_pf_baseline_from_outputs(
                SAMPLE_PF_INFO_ENABLED,
                SAMPLE_PF_ROOT_RULES,
                &anchor_rules,
                &baseline,
            ),
            Ok(())
        );

        // PF disabled fails closed.
        assert_eq!(
            verify_pf_baseline_from_outputs(
                "Status: Disabled\n",
                SAMPLE_PF_ROOT_RULES,
                &anchor_rules,
                &baseline,
            ),
            Err(PfError::PfDisabled)
        );

        // Missing `anchor "com.apple/*"` (even if `scrub-anchor "com.apple/*"` exists) fails.
        assert_eq!(
            verify_pf_baseline_from_outputs(
                SAMPLE_PF_INFO_ENABLED,
                "scrub-anchor \"com.apple/*\" all\n",
                &anchor_rules,
                &baseline,
            ),
            Err(PfError::RootRulesInvalid)
        );

        // Custom top-level pass/block rules fail closed.
        for injected in [
            "pass all\n",
            "block all\n",
            "  pass out all\n",
            "\tblock return all\n",
            "pass\n",
            "block\n",
        ] {
            let tampered = format!("{SAMPLE_PF_ROOT_RULES}{injected}");
            assert_eq!(
                verify_pf_baseline_from_outputs(
                    SAMPLE_PF_INFO_ENABLED,
                    &tampered,
                    &anchor_rules,
                    &baseline,
                ),
                Err(PfError::RootRulesInvalid),
                "should reject top-level rule {injected:?}"
            );
        }

        // Unauthorized extra top-level filter anchors or scoped com.apple/* hooks fail closed.
        for bad_root in [
            format!("{SAMPLE_PF_ROOT_RULES}anchor \"other\" all\n"),
            "anchor \"other\" all\nanchor \"com.apple/*\" all\n".to_owned(),
            "anchor \"com.apple/*\" in all\n".to_owned(),
            "anchor \"com.apple/*\" on en0 all\n".to_owned(),
            "anchor \"com.apple/*\" proto icmp\n".to_owned(),
        ] {
            assert_eq!(
                verify_pf_baseline_from_outputs(
                    SAMPLE_PF_INFO_ENABLED,
                    &bad_root,
                    &anchor_rules,
                    &baseline,
                ),
                Err(PfError::RootRulesInvalid),
                "must reject unauthorized/scoped root rule {bad_root:?}"
            );
        }

        // Changed root rules (still valid macOS anchor structure) triggers RootRulesChanged.
        let modified_root = format!(
            "scrub-anchor \"com.apple/*\" all\n\
             nat-anchor \"com.apple/*\" all\n\
             anchor \"com.apple/*\" all\n"
        );
        assert_eq!(
            verify_pf_baseline_from_outputs(
                SAMPLE_PF_INFO_ENABLED,
                &modified_root,
                &anchor_rules,
                &baseline,
            ),
            Err(PfError::RootRulesChanged)
        );

        // `set skip on lo0` / `lo (skip)` fails closed.
        assert_eq!(
            validate_interfaces_no_skip_lo0("lo0\nen0\nutun0\n"),
            Ok(())
        );
        assert_eq!(
            validate_interfaces_no_skip_lo0("lo0 (skip)\nen0\n"),
            Err(PfError::LoopbackSkipped)
        );
        assert_eq!(
            validate_interfaces_no_skip_lo0("lo (skip)\nlo0\nen0\n"),
            Err(PfError::LoopbackSkipped)
        );
        assert_eq!(
            validate_interfaces_no_skip_lo0("en0\n"),
            Err(PfError::LoopbackSkipped)
        );

        // Anchor <-> GID domain binding & comment-only / selftest-17893 rejection.
        assert_eq!(
            validate_anchor_for_gid("com.apple/clashforclaude-501", 60501),
            Ok(501)
        );
        assert_eq!(
            validate_anchor_for_gid("com.apple/clashforclaude-selftest-501-42", 62501),
            Ok(501)
        );
        assert!(validate_anchor_for_gid("com.apple/clashforclaude-501", 60502).is_err());
        assert!(validate_anchor_for_gid("com.apple/clashforclaude-501", 62501).is_err());
        assert!(validate_anchor_for_gid("com.apple/clashforclaude-selftest-501", 60501).is_err());
        assert_eq!(
            apply_lockdown_only("com.apple/clashforclaude-501", 60502),
            Err(PfError::InvalidGidForUid {
                uid: 501,
                gid: 60502
            })
        );
        assert_eq!(
            validate_rules_for_anchor("com.apple/clashforclaude-501", "# comment only\n"),
            Err(PfError::AnchorEmpty)
        );
        assert!(validate_rules_for_anchor(
            "com.apple/clashforclaude-selftest-501",
            &managed_rules(45678, 501, 62501).unwrap(),
        )
        .is_err());
        assert!(verify_pfctl_dry_run_non_empty("").is_err());
        assert!(verify_pfctl_dry_run_non_empty("# comment\n").is_err());
        assert!(verify_pfctl_dry_run_non_empty(&lockdown_only_rules(60501).unwrap()).is_ok());

        // Empty anchor fails closed with AnchorEmpty.
        assert_eq!(
            verify_pf_baseline_from_outputs(
                SAMPLE_PF_INFO_ENABLED,
                SAMPLE_PF_ROOT_RULES,
                "   \n",
                &baseline,
            ),
            Err(PfError::AnchorEmpty)
        );

        // Drifted anchor rules (e.g. degraded to lockdown or tampered) fails closed.
        let lockdown = lockdown_only_rules(60501).unwrap();
        assert_eq!(
            verify_pf_baseline_from_outputs(
                SAMPLE_PF_INFO_ENABLED,
                SAMPLE_PF_ROOT_RULES,
                &lockdown,
                &baseline,
            ),
            Err(PfError::AnchorRulesChanged)
        );

        // Lockdown ruleset itself produces a valid independent baseline.
        let lockdown_baseline = compute_pf_signature_from_outputs(
            SAMPLE_PF_INFO_ENABLED,
            SAMPLE_PF_ROOT_RULES,
            &lockdown,
        )
        .expect("lockdown baseline");
        assert_eq!(lockdown_baseline[0], baseline[0]);
        assert_ne!(lockdown_baseline[1], baseline[1]);
        assert_eq!(
            verify_pf_baseline_from_outputs(
                SAMPLE_PF_INFO_ENABLED,
                SAMPLE_PF_ROOT_RULES,
                &lockdown,
                &lockdown_baseline,
            ),
            Ok(())
        );
    }

    #[test]
    fn command_runner_clears_env_and_enforces_timeout() {
        // Verify clean env clearing using read-only `/usr/bin/env`.
        let out = run_command_with_timeout(
            "/usr/bin/env",
            &[],
            None,
            1_000_000_000,
            MAX_PFCTL_OUTPUT_BYTES,
        )
        .expect("run /usr/bin/env");
        assert_eq!(out.status_code, Some(0));
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(text.trim(), "LC_ALL=C");

        // Verify stdin forwarding (used by `pfctl -f -`) via `/bin/cat`.
        let payload = b"pass out quick on lo0 proto tcp from any to 127.0.0.1 port 45678 group 60501 keep state\n";
        let echoed = run_command_with_timeout(
            "/bin/cat",
            &[],
            Some(payload),
            1_000_000_000,
            MAX_PFCTL_OUTPUT_BYTES,
        )
        .expect("run /bin/cat with stdin");
        assert_eq!(echoed.status_code, Some(0));
        assert_eq!(echoed.stdout.as_slice(), payload);

        // Verify bounded output cap kills child and fails closed.
        let capped = run_command_with_timeout(
            "/bin/cat",
            &[],
            Some(&[b'x'; 256]),
            1_000_000_000,
            64,
        );
        assert!(matches!(capped, Err(PfError::PfctlOutputTooLarge { .. })));

        // Verify timeout kills and reaps a slow child well below its sleep duration.
        let t0 = monotonic_now_ns();
        let res = run_command_with_timeout(
            "/bin/sleep",
            &["5"],
            None,
            120_000_000, // 120ms
            MAX_PFCTL_OUTPUT_BYTES,
        );
        let elapsed_ns = monotonic_now_ns().saturating_sub(t0);
        assert!(matches!(res, Err(PfError::PfctlTimeout { .. })));
        assert!(
            elapsed_ns < 1_500_000_000,
            "timeout took too long: {elapsed_ns}ns"
        );
    }

    #[test]
    fn identity_drop_verification_and_kernel_groups() {
        // Read-only getgroups(2) query succeeds in unprivileged test process.
        let current_groups = kernel_groups().expect("kernel_groups");
        assert!(!current_groups.is_empty());

        // Exact post-drop match succeeds.
        assert_eq!(
            verify_dropped_identity(501, 60501, 501, 501, 60501, 60501, &[60501]),
            Ok(())
        );

        // Any UID/EUID/GID/EGID mismatch fails closed.
        for (u, eu, g, eg) in [
            (0, 501, 60501, 60501),
            (501, 0, 60501, 60501),
            (501, 501, 20, 60501),
            (501, 501, 60501, 20),
        ] {
            assert!(verify_dropped_identity(501, 60501, u, eu, g, eg, &[60501]).is_err());
        }

        // Empty, duplicate, or retained supplementary group (e.g. staff=20) fails closed.
        assert!(verify_dropped_identity(501, 60501, 501, 501, 60501, 60501, &[]).is_err());
        assert!(verify_dropped_identity(501, 60501, 501, 501, 60501, 60501, &[60501, 60501]).is_err());
        assert!(verify_dropped_identity(501, 60501, 501, 501, 60501, 60501, &[60501, 20]).is_err());
        assert!(verify_dropped_identity(501, 60501, 501, 501, 60501, 60501, &[20]).is_err());

        // drop_identity_unprivileged rejects root, system daemons, admin gid 80, sentinels,
        // and protected/selftest GIDs before syscalls while allowing nobody:nobody and ordinary user.
        assert_eq!(validate_unprivileged_drop_target(501, 20), Ok(()));
        assert_eq!(
            validate_unprivileged_drop_target(4_294_967_294, 4_294_967_294),
            Ok(())
        );
        assert_eq!(drop_identity_unprivileged(0, 20), Err(PfError::InvalidUid(0)));
        assert_eq!(drop_identity_unprivileged(1, 20), Err(PfError::InvalidUid(1)));
        assert_eq!(
            drop_identity_unprivileged(u32::MAX, 20),
            Err(PfError::InvalidUid(u32::MAX))
        );
        assert_eq!(drop_identity_unprivileged(501, 0), Err(PfError::InvalidGid(0)));
        assert_eq!(drop_identity_unprivileged(501, 80), Err(PfError::InvalidGid(80)));
        assert_eq!(drop_identity_unprivileged(501, 60501), Err(PfError::InvalidGid(60501)));
        assert_eq!(drop_identity_unprivileged(501, 62501), Err(PfError::InvalidGid(62501)));
        assert_eq!(
            drop_identity_unprivileged(501, u32::MAX),
            Err(PfError::InvalidGid(u32::MAX))
        );
    }

    #[test]
    fn login_session_validation_matches_firewall_py() {
        let valid = LoginSessionState {
            session_status: 0,
            session_id: 123,
            session_attributes: SESSION_HAS_GRAPHIC_ACCESS,
            keychain_status: 0,
            keychain_flags: SEC_KEYCHAIN_REQUIRED_FLAGS,
        };
        assert_eq!(validate_login_session_state(&valid), Ok(()));

        // Extra benign attribute/keychain bits remain valid.
        let valid_extra = LoginSessionState {
            session_attributes: SESSION_HAS_GRAPHIC_ACCESS | 0x0020,
            keychain_flags: SEC_KEYCHAIN_REQUIRED_FLAGS | 0x0008,
            ..valid
        };
        assert_eq!(validate_login_session_state(&valid_extra), Ok(()));

        // Non-zero session status, root session, or missing graphic access must fail.
        for bad_session in [
            LoginSessionState {
                session_status: -1,
                ..valid
            },
            LoginSessionState {
                session_attributes: SESSION_IS_ROOT,
                ..valid
            },
            LoginSessionState {
                session_attributes: SESSION_HAS_GRAPHIC_ACCESS | SESSION_IS_ROOT,
                ..valid
            },
            LoginSessionState {
                session_attributes: 0,
                ..valid
            },
        ] {
            assert_eq!(
                validate_login_session_state(&bad_session),
                Err(PfError::NotInLoginSession(bad_session))
            );
        }

        // Keychain error or locked/read-only/write-only flags must fail.
        for bad_keychain in [
            LoginSessionState {
                keychain_status: -25300,
                ..valid
            },
            LoginSessionState {
                keychain_status: ERR_SEC_NO_DEFAULT_KEYCHAIN,
                ..valid
            },
            LoginSessionState {
                keychain_flags: 6, // locked
                ..valid
            },
            LoginSessionState {
                keychain_flags: 5, // not readable
                ..valid
            },
            LoginSessionState {
                keychain_flags: 3, // not writable
                ..valid
            },
            LoginSessionState {
                keychain_flags: 1,
                ..valid
            },
        ] {
            assert_eq!(
                validate_login_session_state(&bad_keychain),
                Err(PfError::KeychainUnavailable(bad_keychain))
            );
        }

        // Smoke-check read-only FFI linkage against Security.framework & CoreFoundation.framework.
        let _observed = login_session_state();
    }

    #[test]
    fn app_arguments_chrome_claude_and_sanitized_env() {
        let home = Path::new("/tmp/cfc-test-home");
        let base_env = [
            ("PATH", "/usr/bin:/bin"),
            ("HTTP_PROXY", "http://127.0.0.1:9999"),
            ("SOCKS_PROXY", "socks5://127.0.0.1:1080"),
            ("NO_PROXY", "localhost,example.com"),
            ("no_proxy", "*.local"),
            ("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib"),
            ("LANG", "en_US.UTF-8"),
        ];

        // Interactive Chrome launch.
        let chrome = chrome_app_arguments(home, 45678, None, base_env).expect("chrome args");
        assert_eq!(chrome.target, AppTarget::Chrome);
        assert_eq!(chrome.binary, PathBuf::from(CHROME_BINARY_PATH));
        assert_eq!(chrome.proxy_url, "http://127.0.0.1:45678");
        assert_eq!(
            chrome.args,
            vec![
                "--proxy-server=http://127.0.0.1:45678",
                "--proxy-bypass-list=<-loopback>",
                "--disable-quic",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1",
                "--user-data-dir=/tmp/cfc-test-home/Library/Application Support/ClashChrome/Profile",
                "--no-first-run",
                "--disable-background-networking",
                "--disable-sync",
                "--restore-last-session",
                "--new-window",
                "https://claude.ai",
            ]
        );
        assert!(!chrome.args.iter().any(|a| a == "--no-sandbox"));
        assert_eq!(chrome.argv()[0], CHROME_BINARY_PATH);
        assert_eq!(chrome.argv().len(), chrome.args.len() + 1);

        // Environment verification: all 6 proxy keys set, NO_PROXY="", stale *_proxy & DYLD_* stripped.
        for &key in PROXY_ENV_KEYS {
            assert_eq!(
                chrome.env.get(key).map(String::as_str),
                Some("http://127.0.0.1:45678")
            );
        }
        assert_eq!(chrome.env.get("NO_PROXY").map(String::as_str), Some(""));
        assert_eq!(chrome.env.get("no_proxy").map(String::as_str), Some(""));
        assert!(!chrome.env.contains_key("SOCKS_PROXY"));
        assert!(!chrome.env.contains_key("DYLD_INSERT_LIBRARIES"));
        assert_eq!(chrome.env.get("LANG").map(String::as_str), Some("en_US.UTF-8"));

        // Headless Chrome smoke launch with custom profile.
        let smoke_dir = Path::new("/tmp/cfc-smoke-profile");
        let smoke = chrome_app_arguments(home, 45678, Some(smoke_dir), base_env).unwrap();
        assert!(smoke
            .args
            .contains(&"--user-data-dir=/tmp/cfc-smoke-profile".to_owned()));
        assert!(smoke.args.contains(&"--headless=new".to_owned()));
        assert!(smoke.args.contains(&"--dump-dom".to_owned()));
        assert!(smoke.args.contains(&CLAUDE_SMOKE_URL.to_owned()));
        assert!(!smoke.args.contains(&"--restore-last-session".to_owned()));

        // Claude Desktop launch omits `--host-resolver-rules` and browser profile flags.
        let claude_bin = Path::new("/private/var/ClashMonitor-501/Claude.app/Contents/MacOS/Claude");
        let claude = claude_app_arguments(claude_bin, 45678, base_env).expect("claude args");
        assert_eq!(claude.target, AppTarget::Claude);
        assert_eq!(claude.binary, claude_bin);
        assert_eq!(
            claude.args,
            vec![
                "--proxy-server=http://127.0.0.1:45678",
                "--proxy-bypass-list=<-loopback>",
                "--disable-quic",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            ]
        );
        assert!(!claude
            .args
            .iter()
            .any(|a| a.starts_with("--host-resolver-rules")));
        assert!(!claude.args.iter().any(|a| a.starts_with("--user-data-dir")));
        assert_eq!(claude.env.get("NO_PROXY").map(String::as_str), Some(""));
        assert_eq!(claude.env.get("no_proxy").map(String::as_str), Some(""));

        // Unified `app_arguments` dispatcher & default candidates.
        let default_claude =
            app_arguments(AppTarget::Claude, home, 45678, None, None, base_env).unwrap();
        assert_eq!(
            default_claude.binary,
            PathBuf::from(CLAUDE_DEFAULT_BINARY_PATH)
        );
        let candidates = claude_binary_candidates(home).unwrap();
        assert_eq!(candidates[0], PathBuf::from(CLAUDE_DEFAULT_BINARY_PATH));
        assert_eq!(
            candidates[1],
            PathBuf::from("/tmp/cfc-test-home/Applications/Claude.app/Contents/MacOS/Claude")
        );
        assert_eq!(
            candidates[2],
            PathBuf::from("/tmp/cfc-test-home/Downloads/Claude.app/Contents/MacOS/Claude")
        );

        // Reserved/invalid ports and relative paths rejected.
        assert_eq!(
            chrome_app_arguments(home, 0, None, base_env),
            Err(PfError::InvalidPort(0))
        );
        assert_eq!(
            chrome_app_arguments(home, 7893, None, base_env),
            Err(PfError::ReservedPort(7893))
        );
        assert_eq!(
            claude_app_arguments(claude_bin, 17893, base_env),
            Err(PfError::ReservedPort(17893))
        );
        assert!(chrome_app_arguments(Path::new("relative/home"), 45678, None, base_env).is_err());
        assert!(claude_app_arguments(Path::new("relative/Claude"), 45678, base_env).is_err());

        // User identity environment helper.
        let mut env = claude.env;
        apply_user_identity_env(&mut env, home, "testuser").unwrap();
        assert_eq!(env.get("HOME").map(String::as_str), Some("/tmp/cfc-test-home"));
        assert_eq!(env.get("USER").map(String::as_str), Some("testuser"));
        assert_eq!(env.get("LOGNAME").map(String::as_str), Some("testuser"));
        assert!(apply_user_identity_env(&mut env, home, "").is_err());
        assert!(apply_user_identity_env(&mut env, home, "bad:user").is_err());
    }
}

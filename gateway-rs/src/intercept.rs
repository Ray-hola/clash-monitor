//! Kernel-level process attribution (`CMStatus.dylib` `cm_tcp_client_owner`),
//! zero-MITM TLS `ClientHello` SNI inspection, per-app domain allow/deny policy
//! engine, and real-time connection monitor with per-flow termination for
//! Claude Monitor 0.7 (`cm-core`).
//!
//! Security & fail-closed invariants:
//! - Stage 1 (hard SSRF / loopback / RFC1918 / link-local / metadata denies) is
//!   unconditional and cannot be overridden by user rules.
//! - Stage 2.5 (zero-MITM location telemetry / anti-GLS / WebRTC STUN-TURN shield)
//!   runs BEFORE Stage 3 and BEFORE any upstream dial (0 bytes sent upstream).
//! - Stage 3 (domain/app policy) runs BEFORE any upstream tunnel stream is dialed
//!   (0 bytes sent upstream on block).
//! - Stage 4 (TLS `ClientHello` SNI consistency) inspects and reassembles
//!   fragmented `ClientHello` records WITHOUT decrypting TLS (zero MITM, zero
//!   fake CA) BEFORE dialing upstream (`E_SNI_HOST_MISMATCH` / `E_SNI_*` drops
//!   the flow with 0 upstream bytes).
//! - Active flows are tracked separately from the bounded [`MAX_FLOW_HISTORY`]
//!   (1,024) completed-flow ring buffer so long-lived flows can never evade
//!   policy enforcement or live termination via history rotation.

use cm_proto::ssrf::{is_forbidden_egress_ip, validate_domain_name};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{c_char, CStr, CString};
use std::fmt;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

/// Maximum completed/blocked flows retained in the history ring buffer.
pub const MAX_FLOW_HISTORY: usize = 1024;

/// Default flows returned in a single `traffic.snapshot` RPC response.
pub const DEFAULT_SNAPSHOT_LIMIT: usize = 200;

/// Hard upper bound on flows returned in a single `traffic.snapshot` RPC
/// response (keeps every serialized frame safely under the 256 KiB console cap).
pub const MAX_SNAPSHOT_LIMIT: usize = 256;

/// Maximum user-configured domain rules permitted in `traffic-policy.json`.
pub const MAX_TRAFFIC_RULES: usize = 256;

/// Maximum byte length of a single rule's `note` field.
pub const MAX_RULE_NOTE_BYTES: usize = 256;

/// Maximum serialized `traffic-policy.json` size (128 KiB).
pub const MAX_TRAFFIC_POLICY_BYTES: usize = 128 * 1024;

/// Persisted traffic policy filename under `<support_dir>`.
pub const TRAFFIC_POLICY_FILE: &str = "traffic-policy.json";

/// Maximum TLS ClientHello peek/reassembly buffer size (32 KiB, strictly >= 5 + 16,384).
pub const MAX_SNI_PEEK_BYTES: usize = 32 * 1024;

/// Error code emitted when Stage 2.5 blocks a location telemetry or STUN/TURN leak flow.
pub const E_LOCATION_TELEMETRY_BLOCKED: &str = "E_LOCATION_TELEMETRY_BLOCKED";

/// Maximum single TLSPlaintext record payload length per RFC 8446 §5.1 (16 KiB).
const MAX_TLS_RECORD_PAYLOAD: usize = 16 * 1024;

/// macOS `csops(CS_OPS_STATUS)` flags (`<kern/cs_blobs.h>`).
pub const CS_VALID: u32 = 0x0000_0001;
pub const CS_ADHOC: u32 = 0x0000_0002;

/// Official Apple Developer Team IDs for trusted signing identity attribution.
const TEAM_ANTHROPIC: &str = "Q6L2SF6YDW";
const TEAM_GOOGLE: &str = "EQHXZ8M8AV";

static POLICY_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 1. Kernel Process Attribution (`CMStatus.dylib::cm_tcp_client_owner`)
// ---------------------------------------------------------------------------

/// High-level application classification derived from kernel UID/GID,
/// validated code-signing flags/team/identifier, and anchored `proc_pidpath`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppTag {
    ClaudeDesktop,
    ClaudeCode,
    ProtectedChrome,
    ProtectedOther,
    Unprotected,
    #[default]
    Unknown,
}

impl AppTag {
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::ClaudeDesktop => "Claude Desktop",
            Self::ClaudeCode => "Claude Code",
            Self::ProtectedChrome => "专用浏览器",
            Self::ProtectedOther => "受保护进程",
            Self::Unprotected => "未受保护进程",
            Self::Unknown => "未知进程",
        }
    }
}

/// Kernel-attributed client identity for an accepted loopback TCP stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientOwnerInfo {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub is_protected_gid: bool,
    pub birth_us: u64,
    pub cs_flags: u32,
    pub team_id: String,
    pub signing_id: String,
    pub exe_path: String,
    pub exe_name: String,
    pub app_tag: AppTag,
}

fn has_dotdot_segment(path_lower: &str) -> bool {
    path_lower.split('/').any(|seg| seg == "..")
}

/// Match `/users/<single-user-segment><rel_prefix>...` strictly (zero traversal).
fn is_anchored_user_subpath(path_lower: &str, rel_prefix: &str) -> bool {
    let Some(after_users) = path_lower.strip_prefix("/users/") else {
        return false;
    };
    let Some((user, rest)) = after_users.split_once('/') else {
        return false;
    };
    if user.is_empty() || user == "." || user == ".." {
        return false;
    }
    let with_slash = format!("/{rest}");
    with_slash.starts_with(rel_prefix)
}

fn is_anchored_claude_desktop_path(path_lower: &str) -> bool {
    if has_dotdot_segment(path_lower) {
        return false;
    }
    path_lower.starts_with("/applications/claude.app/")
        || (path_lower.starts_with("/private/var/clashmonitor-")
            && path_lower.contains("/claude.app/"))
        || is_anchored_user_subpath(path_lower, "/applications/claude.app/")
}

fn is_anchored_chrome_path(path_lower: &str) -> bool {
    if has_dotdot_segment(path_lower) {
        return false;
    }
    path_lower.starts_with("/applications/google chrome.app/")
        || path_lower.starts_with("/applications/chromium.app/")
        || (path_lower.starts_with("/private/var/clashmonitor-")
            && (path_lower.contains("/google chrome.app/")
                || path_lower.contains("/chromium.app/")
                || path_lower.contains("/clash chromium.app/")))
        || is_anchored_user_subpath(path_lower, "/applications/google chrome.app/")
        || is_anchored_user_subpath(path_lower, "/applications/chromium.app/")
        || is_anchored_user_subpath(path_lower, "/applications/clash chromium.app/")
}

fn is_anchored_claude_code_path(path_lower: &str) -> bool {
    if has_dotdot_segment(path_lower) {
        return false;
    }
    let base = path_lower.rsplit('/').next().unwrap_or("");
    // Claude Code bundled inside Claude.app or official user/package prefixes:
    if (base == "claude" || base == "claude-code" || base == "claude.exe")
        && (is_anchored_claude_desktop_path(path_lower)
            || path_lower.starts_with("/opt/homebrew/")
            || path_lower.starts_with("/usr/local/")
            || path_lower.starts_with("/private/var/clashmonitor-")
            || is_anchored_user_subpath(path_lower, "/.local/")
            || is_anchored_user_subpath(path_lower, "/.quixu/")
            || is_anchored_user_subpath(path_lower, "/.claude/")
            || is_anchored_user_subpath(path_lower, "/.npm")
            || is_anchored_user_subpath(path_lower, "/.nvm/")
            || is_anchored_user_subpath(path_lower, "/.volta/")
            || is_anchored_user_subpath(path_lower, "/.fnm/")
            || is_anchored_user_subpath(path_lower, "/.bun/")
            || is_anchored_user_subpath(path_lower, "/.asdf/")
            || is_anchored_user_subpath(path_lower, "/.mise/")
            || is_anchored_user_subpath(path_lower, "/library/application support/claude/"))
    {
        return true;
    }
    // Node / Bun runtime under anchored toolchain prefixes (never arbitrary /tmp):
    if (base == "node" || base == "bun")
        && (path_lower.starts_with("/opt/homebrew/")
            || path_lower.starts_with("/usr/local/")
            || path_lower.starts_with("/usr/bin/")
            || path_lower.starts_with("/private/var/clashmonitor-")
            || is_anchored_user_subpath(path_lower, "/.local/")
            || is_anchored_user_subpath(path_lower, "/.quixu/")
            || is_anchored_user_subpath(path_lower, "/.nvm/")
            || is_anchored_user_subpath(path_lower, "/.volta/")
            || is_anchored_user_subpath(path_lower, "/.fnm/")
            || is_anchored_user_subpath(path_lower, "/.bun/")
            || is_anchored_user_subpath(path_lower, "/.asdf/")
            || is_anchored_user_subpath(path_lower, "/.mise/"))
    {
        return true;
    }
    false
}

/// Classify a process from kernel attribution metadata with anti-spoofing:
/// 1. Trusted Apple-chain code-signed identities (`CS_VALID && !CS_ADHOC` +
///    verified Developer Team ID) are checked FIRST.
/// 2. `com.anthropic.claude-code` / `claude-code` is ALWAYS checked BEFORE
///    `ClaudeDesktop` / `claude.app/` so real Claude Code is never misclassified.
/// 3. Path fallbacks are strictly anchored to trusted install prefixes (never
///    loose substrings like `/tmp/evil-claude.app/`).
pub fn classify_app_tag(
    is_protected_gid: bool,
    cs_flags: u32,
    team_id: &str,
    signing_id: &str,
    exe_path: &str,
) -> AppTag {
    if !is_protected_gid {
        return AppTag::Unprotected;
    }

    let sid_lower = signing_id.to_ascii_lowercase();
    let path_lower = exe_path.to_ascii_lowercase();
    let trusted_signed = (cs_flags & CS_VALID) != 0 && (cs_flags & CS_ADHOC) == 0;

    // 1. Trusted signed identities (cannot be spoofed by ad-hoc `codesign -s -`).
    if trusted_signed {
        if team_id == TEAM_ANTHROPIC {
            // Check Claude Code BEFORE Claude Desktop / claude.app/!
            if sid_lower == "com.anthropic.claude-code" || sid_lower.contains("claude-code") {
                return AppTag::ClaudeCode;
            }
            if sid_lower == "com.anthropic.claudefordesktop"
                || sid_lower.starts_with("com.anthropic.claudefordesktop.")
                || sid_lower.contains("claudefordesktop")
            {
                return AppTag::ClaudeDesktop;
            }
            if is_anchored_claude_code_path(&path_lower) {
                return AppTag::ClaudeCode;
            }
            if is_anchored_claude_desktop_path(&path_lower) {
                return AppTag::ClaudeDesktop;
            }
        } else if team_id == TEAM_GOOGLE
            && (sid_lower.contains("chrome") || sid_lower.contains("chromium"))
        {
            return AppTag::ProtectedChrome;
        }
    }

    // 2. Anchored path fallbacks (check Claude Code BEFORE Claude Desktop).
    if is_anchored_claude_code_path(&path_lower) {
        return AppTag::ClaudeCode;
    }
    if is_anchored_claude_desktop_path(&path_lower) {
        return AppTag::ClaudeDesktop;
    }
    if is_anchored_chrome_path(&path_lower) {
        return AppTag::ProtectedChrome;
    }

    AppTag::ProtectedOther
}

fn basename_of(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string()
}

/// Pluggable loopback TCP client attributor (real Darwin `CMStatus.dylib` in
/// production, deterministic mock in unit/integration tests).
pub trait ClientAttributor: Send + Sync + 'static {
    fn attribute(&self, client_port: u16, gateway_port: u16) -> Option<ClientOwnerInfo>;
}

/// No-op attributor used when `CMStatus.dylib` is unavailable.
#[derive(Debug, Default)]
pub struct NoopClientAttributor;

impl ClientAttributor for NoopClientAttributor {
    fn attribute(&self, _client_port: u16, _gateway_port: u16) -> Option<ClientOwnerInfo> {
        None
    }
}

/// Exact 1344-byte C ABI layout of `cm_client_owner_t` in `Sources/status.c`
/// (8-byte aligned, zero implicit padding).
#[repr(C)]
struct CClientOwner {
    pid: i32,
    uid: u32,
    gid: u32,
    is_protected_gid: i32,
    birth_us: u64,
    cs_flags: u32,
    reserved: u32,
    team_id: [u8; 32],
    signing_id: [u8; 256],
    exe_path: [u8; 1024],
}

const _: () = assert!(std::mem::size_of::<CClientOwner>() == 1344);
const _: () = assert!(std::mem::offset_of!(CClientOwner, birth_us) == 16);
const _: () = assert!(std::mem::offset_of!(CClientOwner, cs_flags) == 24);
const _: () = assert!(std::mem::offset_of!(CClientOwner, team_id) == 32);
const _: () = assert!(std::mem::offset_of!(CClientOwner, signing_id) == 64);
const _: () = assert!(std::mem::offset_of!(CClientOwner, exe_path) == 320);

type CmTcpClientOwnerFn =
    unsafe extern "C" fn(u16, u16, u32, u32, *mut CClientOwner) -> libc::c_int;

/// Runtime `dlopen` attributor calling `CMStatus.dylib::cm_tcp_client_owner`.
pub struct DarwinClientAttributor {
    handle: *mut libc::c_void,
    func: CmTcpClientOwnerFn,
    expected_uid: u32,
    protected_gid: u32,
}

// SAFETY: `cm_tcp_client_owner` is a pure read-only Darwin `libproc`/`csops` call
// with no shared mutable globals.
unsafe impl Send for DarwinClientAttributor {}
unsafe impl Sync for DarwinClientAttributor {}

impl Drop for DarwinClientAttributor {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was returned by `libc::dlopen`.
            unsafe { libc::dlclose(self.handle) };
        }
    }
}

impl DarwinClientAttributor {
    /// Load `cm_tcp_client_owner` from `CMStatus.dylib` with strict path,
    /// symlink, ownership, and permission verification before `dlopen`.
    pub fn load(dylib_path: &Path, expected_uid: u32, protected_gid: u32) -> Option<Self> {
        if !dylib_path.is_absolute()
            || dylib_path
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return None;
        }
        let meta = fs::symlink_metadata(dylib_path).ok()?;
        if !meta.file_type().is_file() {
            return None;
        }
        // SAFETY: POSIX `getuid(2)` cannot fail.
        let current_uid = unsafe { libc::getuid() };
        if meta.uid() != 0 && meta.uid() != current_uid {
            return None;
        }
        if (meta.mode() & 0o022) != 0 {
            return None;
        }
        let c_path = CString::new(dylib_path.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c_path` is a valid NUL-terminated path verified above.
        let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            return None;
        }
        // SAFETY: static NUL-terminated symbol name.
        let ptr = unsafe {
            libc::dlsym(
                handle,
                b"cm_tcp_client_owner\0".as_ptr() as *const c_char,
            )
        };
        if ptr.is_null() {
            unsafe { libc::dlclose(handle) };
            return None;
        }
        // SAFETY: Exact C signature verified in `Sources/status.c` and `tests/test_native_status.py`.
        let func: CmTcpClientOwnerFn = unsafe { std::mem::transmute(ptr) };
        Some(Self {
            handle,
            func,
            expected_uid,
            protected_gid,
        })
    }
}

fn c_bytes_to_string(buf: &mut [u8]) -> String {
    if let Some(last) = buf.last_mut() {
        *last = 0;
    }
    // SAFETY: Buffer is guaranteed NUL-terminated.
    unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }
        .to_string_lossy()
        .into_owned()
}

impl ClientAttributor for DarwinClientAttributor {
    fn attribute(&self, client_port: u16, gateway_port: u16) -> Option<ClientOwnerInfo> {
        if client_port == 0 || gateway_port == 0 {
            return None;
        }
        let mut raw = CClientOwner {
            pid: 0,
            uid: 0,
            gid: 0,
            is_protected_gid: 0,
            birth_us: 0,
            cs_flags: 0,
            reserved: 0,
            team_id: [0; 32],
            signing_id: [0; 256],
            exe_path: [0; 1024],
        };
        // SAFETY: `raw` is a valid aligned 1344-byte output struct matching `cm_client_owner_t`.
        let rc = unsafe {
            (self.func)(
                client_port,
                gateway_port,
                self.expected_uid,
                self.protected_gid,
                &mut raw as *mut CClientOwner,
            )
        };
        if rc != 1 || raw.pid <= 0 {
            return None;
        }
        let team_id = c_bytes_to_string(&mut raw.team_id);
        let signing_id = c_bytes_to_string(&mut raw.signing_id);
        let exe_path = c_bytes_to_string(&mut raw.exe_path);
        let is_protected_gid = raw.is_protected_gid != 0;
        let app_tag = classify_app_tag(
            is_protected_gid,
            raw.cs_flags,
            &team_id,
            &signing_id,
            &exe_path,
        );
        let exe_name = basename_of(&exe_path);
        Some(ClientOwnerInfo {
            pid: raw.pid as u32,
            uid: raw.uid,
            gid: raw.gid,
            is_protected_gid,
            birth_us: raw.birth_us,
            cs_flags: raw.cs_flags,
            team_id,
            signing_id,
            exe_path,
            exe_name,
            app_tag,
        })
    }
}

// ---------------------------------------------------------------------------
// 2. Zero-MITM TLS `ClientHello` SNI Inspector (Multi-Record Reassembly)
// ---------------------------------------------------------------------------

/// Result of inspecting the first client bytes on an HTTP `CONNECT` / SOCKS5
/// tunnel without performing TLS termination or MITM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniInspectResult {
    /// Valid TLS `ClientHello` carrying a single `server_name` (`host_name`) extension.
    Found(String),
    /// Complete valid TLS `ClientHello` without an SNI `host_name` entry.
    NoSniExtension,
    /// Traffic does not start with a TLS Handshake record (`0x16 0x03`).
    NotTls,
    /// Starts like a TLS Handshake record (or fragmented multi-record `ClientHello`)
    /// and more bytes are needed before `4 + hs_len` is complete.
    NeedMoreBytes,
    /// Malformed, oversized, or duplicate-SNI TLS `ClientHello`.
    MalformedTls,
}

/// Pure, panic-free TLS `ClientHello` SNI extractor with multi-record `0x16`
/// reassembly up to [`MAX_SNI_PEEK_BYTES`] (32 KiB).
///
/// - Never decrypts traffic and never panics on adversarial/truncated inputs.
/// - Reassembles consecutive `0x16` TLS Handshake records until `4 + hs_len`
///   bytes are available; ALWAYS returns `NeedMoreBytes` when incomplete
///   (never `NoSniExtension` on a fragmented `ClientHello`!).
/// - Iterates ALL extensions and returns `MalformedTls` if more than one
///   `0x0000` (`server_name`) extension OR more than one `0x00` (`host_name`)
///   entry appears.
pub fn parse_tls_client_hello_sni(buf: &[u8]) -> SniInspectResult {
    if buf.is_empty() {
        return SniInspectResult::NeedMoreBytes;
    }
    // TLS record ContentType::Handshake == 0x16.
    if buf[0] != 0x16 {
        return SniInspectResult::NotTls;
    }
    if buf.len() < 5 {
        return SniInspectResult::NeedMoreBytes;
    }
    // Legacy record version must be SSL 3.0 / TLS 1.0..1.3 (0x03, 0x00..=0x04).
    if buf[1] != 0x03 || buf[2] > 0x04 {
        return SniInspectResult::NotTls;
    }

    // Reassemble consecutive 0x16 TLS Handshake records up to `4 + hs_len`.
    let mut offset = 0usize;
    let mut assembled = Vec::new();
    let mut expected_hs_total: Option<usize> = None;

    while offset < buf.len() {
        if buf.len() - offset < 5 {
            return SniInspectResult::NeedMoreBytes;
        }
        if buf[offset] != 0x16 || buf[offset + 1] != 0x03 || buf[offset + 2] > 0x04 {
            return SniInspectResult::MalformedTls;
        }
        let record_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if record_len == 0 || record_len > MAX_TLS_RECORD_PAYLOAD {
            return SniInspectResult::MalformedTls;
        }
        let Some(record_end) = offset
            .checked_add(5)
            .and_then(|v| v.checked_add(record_len))
        else {
            return SniInspectResult::MalformedTls;
        };
        if buf.len() < record_end {
            return SniInspectResult::NeedMoreBytes;
        }
        let frag = &buf[offset + 5..record_end];
        if assembled.len().saturating_add(frag.len()) > MAX_SNI_PEEK_BYTES {
            return SniInspectResult::MalformedTls;
        }
        assembled.extend_from_slice(frag);
        offset = record_end;

        if expected_hs_total.is_none() && assembled.len() >= 4 {
            // HandshakeType::ClientHello == 0x01.
            if assembled[0] != 0x01 {
                return SniInspectResult::MalformedTls;
            }
            let hs_len = ((assembled[1] as usize) << 16)
                | ((assembled[2] as usize) << 8)
                | (assembled[3] as usize);
            let Some(total) = 4usize.checked_add(hs_len) else {
                return SniInspectResult::MalformedTls;
            };
            if hs_len < 38 || total > MAX_SNI_PEEK_BYTES {
                return SniInspectResult::MalformedTls;
            }
            expected_hs_total = Some(total);
        }

        if let Some(total) = expected_hs_total {
            if assembled.len() >= total {
                break;
            }
        }
    }

    let Some(total) = expected_hs_total else {
        return SniInspectResult::NeedMoreBytes;
    };
    if assembled.len() < total {
        // Fragmented multi-record ClientHello still incomplete: NEVER return NoSniExtension!
        return SniInspectResult::NeedMoreBytes;
    }

    let body = &assembled[4..total];

    // 2-byte legacy_version + 32-byte random = 34 bytes.
    let mut pos = 34usize;
    if body.len() < pos + 1 {
        return SniInspectResult::MalformedTls;
    }
    // legacy_session_id (1-byte length + bytes).
    let sid_len = body[pos] as usize;
    pos += 1;
    if body.len() < pos + sid_len + 2 {
        return SniInspectResult::MalformedTls;
    }
    pos += sid_len;

    // cipher_suites (2-byte length + bytes).
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if cs_len == 0 || (cs_len % 2) != 0 || body.len() < pos + cs_len + 1 {
        return SniInspectResult::MalformedTls;
    }
    pos += cs_len;

    // legacy_compression_methods (1-byte length + bytes).
    let comp_len = body[pos] as usize;
    pos += 1;
    if comp_len == 0 || body.len() < pos + comp_len {
        return SniInspectResult::MalformedTls;
    }
    pos += comp_len;

    if pos == body.len() {
        return SniInspectResult::NoSniExtension;
    }
    if body.len() < pos + 2 {
        return SniInspectResult::MalformedTls;
    }

    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + ext_total != body.len() {
        return SniInspectResult::MalformedTls;
    }
    let ext_end = pos + ext_total;

    let mut seen_sni_extension = false;
    let mut found_host_name: Option<String> = None;

    // Iterate ALL extensions (rejecting duplicate 0x0000 extensions or duplicate host_name entries).
    while pos < ext_end {
        if pos + 4 > ext_end {
            return SniInspectResult::MalformedTls;
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return SniInspectResult::MalformedTls;
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        // Extension 0x0000 = server_name (RFC 6066).
        if ext_type == 0x0000 {
            if seen_sni_extension {
                return SniInspectResult::MalformedTls;
            }
            seen_sni_extension = true;

            if ext_data.len() < 2 {
                return SniInspectResult::MalformedTls;
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            if 2 + list_len != ext_data.len() {
                return SniInspectResult::MalformedTls;
            }
            let mut lpos = 2usize;
            let lend = 2 + list_len;
            while lpos < lend {
                if lpos + 3 > lend {
                    return SniInspectResult::MalformedTls;
                }
                let name_type = ext_data[lpos];
                let name_len =
                    u16::from_be_bytes([ext_data[lpos + 1], ext_data[lpos + 2]]) as usize;
                lpos += 3;
                if lpos + name_len > lend {
                    return SniInspectResult::MalformedTls;
                }
                if name_type == 0x00 {
                    if found_host_name.is_some() {
                        return SniInspectResult::MalformedTls;
                    }
                    let raw = &ext_data[lpos..lpos + name_len];
                    let Ok(s) = std::str::from_utf8(raw) else {
                        return SniInspectResult::MalformedTls;
                    };
                    if s.is_empty()
                        || s.len() > 253
                        || !s.is_ascii()
                        || s.bytes().any(|b| b <= 0x20 || b == 0x7f)
                    {
                        return SniInspectResult::MalformedTls;
                    }
                    found_host_name = Some(s.trim_end_matches('.').to_ascii_lowercase());
                }
                lpos += name_len;
            }
        }
    }

    match found_host_name {
        Some(name) => SniInspectResult::Found(name),
        None => SniInspectResult::NoSniExtension,
    }
}

/// Verify consistency between the HTTP `CONNECT` / SOCKS5 `<host>:<port>` target
/// and the extracted TLS `ClientHello` SNI to defeat Domain Fronting without TLS MITM.
///
/// Fail-closed invariants:
/// - `NeedMoreBytes` and `MalformedTls` ALWAYS return `Err`.
/// - When `require_sni_match == true` on port 443 with a domain target,
///   `NoSniExtension` and `NotTls` are also rejected (`Err`).
pub fn verify_sni_consistency(
    connect_host: &str,
    connect_port: u16,
    require_sni_match: bool,
    sni_res: &SniInspectResult,
) -> Result<Option<String>, &'static str> {
    let normalized_connect = connect_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let is_domain_target = normalized_connect
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&normalized_connect)
        .parse::<IpAddr>()
        .is_err();
    let strict_https_domain = require_sni_match && connect_port == 443 && is_domain_target;

    match sni_res {
        SniInspectResult::Found(sni) => {
            if sni.eq_ignore_ascii_case(&normalized_connect) {
                Ok(Some(sni.clone()))
            } else {
                Err("E_SNI_HOST_MISMATCH")
            }
        }
        SniInspectResult::MalformedTls => Err("E_SNI_MALFORMED_TLS"),
        SniInspectResult::NeedMoreBytes => Err("E_SNI_INCOMPLETE_TLS"),
        SniInspectResult::NoSniExtension => {
            if strict_https_domain {
                Err("E_SNI_MISSING")
            } else {
                Ok(None)
            }
        }
        SniInspectResult::NotTls => {
            if strict_https_domain {
                Err("E_SNI_NOT_TLS")
            } else {
                Ok(None)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Domain & App Traffic Policy Engine
// ---------------------------------------------------------------------------

/// Operating mode of the application-level traffic interception engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficPolicyMode {
    /// Log and display all flows; enforce Stage-1 hard SSRF denies and optional SNI consistency.
    #[default]
    Observe,
    /// Allow by default; block flows matching any `Deny` rule (plus Stage-1 SSRF).
    DenyList,
    /// Strict zero-trust allowlist: block everything unless matched by an `Allow` rule (`Deny` always overrides `Allow`).
    AllowList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Deny,
}

/// A single domain/application traffic interception rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficRule {
    pub id: String,
    pub pattern: String,
    pub action: RuleAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_scope: Option<AppTag>,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl TrafficRule {
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() || self.id.len() > 64 {
            return Err("rule id must be 1..=64 chars".into());
        }
        if let Some(ref note) = self.note {
            if note.len() > MAX_RULE_NOTE_BYTES {
                return Err(format!("rule note must be <= {MAX_RULE_NOTE_BYTES} bytes"));
            }
        }
        let pat = self.pattern.trim().to_ascii_lowercase();
        if pat.is_empty() || pat.len() > 253 {
            return Err("rule pattern must be 1..=253 chars".into());
        }
        if pat != "*" {
            let (is_wildcard, check_dom) = match pat.strip_prefix("*.") {
                Some(rest) => (true, rest),
                None => (false, pat.as_str()),
            };
            if check_dom.is_empty() || check_dom.contains('*') {
                return Err(format!("invalid domain pattern: {}", self.pattern));
            }
            let ip_candidate = check_dom
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(check_dom);
            if !is_wildcard && ip_candidate.parse::<IpAddr>().is_ok() {
                return Ok(());
            }
            // Reject leading dot (e.g. "*..example.com", ".example.com"), "*..",
            // consecutive dots ("a..b"), or empty labels. Allow '_' in labels.
            let dom = check_dom.strip_suffix('.').unwrap_or(check_dom);
            if dom.is_empty() || dom.starts_with('.') || dom.ends_with('.') || dom.contains("..") {
                return Err(format!("invalid domain pattern: {}", self.pattern));
            }
            for label in dom.split('.') {
                if label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(format!("invalid domain pattern: {}", self.pattern));
                }
            }
        }
        Ok(())
    }

    /// Match a host (and optional client `AppTag`) against this rule.
    pub fn matches(&self, host: &str, app_tag: AppTag) -> bool {
        if let Some(scope) = self.app_scope {
            if scope != app_tag {
                return false;
            }
        }
        domain_matches_pattern(host, &self.pattern)
    }
}

/// Match `host` against `pattern` (`"*"`, `"*.example.com"`, exact domain, or
/// IPv4/IPv6 literal normalized via [`IpAddr`]).
pub fn domain_matches_pattern(host: &str, pattern: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if p == "*" {
        return true;
    }
    let h_ip_str = h
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&h);
    let p_ip_str = p
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&p);
    if let (Ok(hip), Ok(pip)) = (h_ip_str.parse::<IpAddr>(), p_ip_str.parse::<IpAddr>()) {
        return hip == pip;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if suffix.is_empty() || suffix.starts_with('.') {
            return false;
        }
        if h == suffix {
            return true;
        }
        return h.len() > suffix.len()
            && h.ends_with(suffix)
            && h.as_bytes()[h.len() - suffix.len() - 1] == b'.';
    }
    h == p
}

/// Curated Claude Desktop + Claude Code preset rules (applied when switching to `AllowList`).
pub fn default_claude_preset_rules() -> Vec<TrafficRule> {
    let presets: &[(&str, &str, &str)] = &[
        ("preset-anthropic", "*.anthropic.com", "Anthropic API & 认证"),
        ("preset-claude-ai", "*.claude.ai", "Claude Web / Desktop"),
        ("preset-claude-com", "*.claude.com", "Claude 服务"),
        ("preset-claude-mcp", "*.claudemcpclient.com", "Claude MCP 连接"),
        ("preset-github-api", "api.github.com", "GitHub API"),
        ("preset-github-raw", "*.githubusercontent.com", "GitHub 静态资源"),
        ("preset-npm", "registry.npmjs.org", "npm 包源（Claude Code）"),
        ("preset-crates", "*.crates.io", "Rust Crates 源"),
        ("preset-pypi", "pypi.org", "PyPI 包源"),
    ];
    presets
        .iter()
        .map(|(id, pat, note)| TrafficRule {
            id: (*id).to_string(),
            pattern: (*pat).to_string(),
            action: RuleAction::Allow,
            app_scope: None,
            builtin: true,
            note: Some((*note).to_string()),
        })
        .collect()
}

/// Enforcement strictness for Stage 2.5 zero-MITM location telemetry blocking.
///
/// Serde representation (`"off"`, `"standard"`, `"paranoid"`) matches
/// `cm_proto::policy::AntiLocationLevel` and `anti_location::AntiLocationLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntiLocationLevel {
    Off,
    #[default]
    Standard,
    Paranoid,
}

impl AntiLocationLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Standard => "standard",
            Self::Paranoid => "paranoid",
        }
    }

    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

impl From<cm_proto::policy::AntiLocationLevel> for AntiLocationLevel {
    fn from(level: cm_proto::policy::AntiLocationLevel) -> Self {
        match level {
            cm_proto::policy::AntiLocationLevel::Off => Self::Off,
            cm_proto::policy::AntiLocationLevel::Standard => Self::Standard,
            cm_proto::policy::AntiLocationLevel::Paranoid => Self::Paranoid,
        }
    }
}

impl From<AntiLocationLevel> for cm_proto::policy::AntiLocationLevel {
    fn from(level: AntiLocationLevel) -> Self {
        match level {
            AntiLocationLevel::Off => Self::Off,
            AntiLocationLevel::Standard => Self::Standard,
            AntiLocationLevel::Paranoid => Self::Paranoid,
        }
    }
}

impl From<crate::anti_location::AntiLocationLevel> for AntiLocationLevel {
    fn from(level: crate::anti_location::AntiLocationLevel) -> Self {
        match level {
            crate::anti_location::AntiLocationLevel::Off => Self::Off,
            crate::anti_location::AntiLocationLevel::Standard => Self::Standard,
            crate::anti_location::AntiLocationLevel::Paranoid => Self::Paranoid,
        }
    }
}

impl From<AntiLocationLevel> for crate::anti_location::AntiLocationLevel {
    fn from(level: AntiLocationLevel) -> Self {
        match level {
            AntiLocationLevel::Off => Self::Off,
            AntiLocationLevel::Standard => Self::Standard,
            AntiLocationLevel::Paranoid => Self::Paranoid,
        }
    }
}

/// Adapter wiring [`crate::anti_location::AntiLocationShield`] directly into
/// [`TrafficMonitor`] as the authoritative Stage 2.5 [`LocationTelemetryFilter`].
#[derive(Debug, Clone)]
pub struct AntiLocationShieldFilter(pub Arc<crate::anti_location::AntiLocationShield>);

impl AntiLocationShieldFilter {
    pub fn new(shield: Arc<crate::anti_location::AntiLocationShield>) -> Self {
        Self(shield)
    }

    pub fn shield(&self) -> &Arc<crate::anti_location::AntiLocationShield> {
        &self.0
    }
}

impl LocationTelemetryFilter for AntiLocationShieldFilter {
    fn evaluate(
        &self,
        level: AntiLocationLevel,
        host: &str,
        port: u16,
    ) -> Option<LocationTelemetryBlockInfo> {
        let al_level: crate::anti_location::AntiLocationLevel = level.into();
        if self.0.level() != al_level {
            self.0.set_level(al_level);
        }
        let blk = self.0.evaluate_target(host, port)?;
        Some(LocationTelemetryBlockInfo {
            category: blk.category.as_str().to_string(),
            rule_id: format!("anti-loc-{}", blk.category.as_str()),
            reason: blk.reason,
        })
    }

    fn status(&self, level: AntiLocationLevel) -> serde_json::Value {
        let al_level: crate::anti_location::AntiLocationLevel = level.into();
        if self.0.level() != al_level {
            self.0.set_level(al_level);
        }
        serde_json::to_value(self.0.status_snapshot()).unwrap_or_else(|_| {
            serde_json::json!({
                "level": level.as_str(),
                "zero_mitm_verified": true,
            })
        })
    }
}

/// Result metadata returned by a [`LocationTelemetryFilter`] when a flow is blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationTelemetryBlockInfo {
    pub category: String,
    pub rule_id: String,
    pub reason: String,
}

/// Pluggable Stage 2.5 zero-MITM location telemetry / anti-GLS filter.
///
/// Defaults to [`BuiltinLocationTelemetryFilter`]; `gateway-integrator` can
/// attach `crate::anti_location::AntiLocationShield` directly via
/// [`TrafficMonitor::set_location_telemetry_filter`].
pub trait LocationTelemetryFilter: Send + Sync + 'static {
    fn evaluate(
        &self,
        level: AntiLocationLevel,
        host: &str,
        port: u16,
    ) -> Option<LocationTelemetryBlockInfo>;

    fn status(&self, level: AntiLocationLevel) -> serde_json::Value;
}

const BUILTIN_STUN_TURN_PORTS: &[u16] = &[3478, 5349, 19302, 19305];

const BUILTIN_DISCLOSURE: &str =
    "Shared HTTPS domains (e.g. www.googleapis.com/geolocation) cannot be path-filtered without \
     TLS MITM. Stage 2.5 blocks dedicated location/GLS/STUN/TURN hosts and ports with zero MITM \
     and zero self-signed CA. On mobile iOS/Android devices with full GMS/system location access, \
     isolate high-risk accounts in a separate Tier-1 clean slot.";

/// Built-in default Stage 2.5 filter used until `AntiLocationShield` is wired.
#[derive(Debug, Default)]
pub struct BuiltinLocationTelemetryFilter;

impl BuiltinLocationTelemetryFilter {
    fn is_stun_turn_label(host_norm: &str) -> bool {
        if !host_norm.contains('.') {
            return false;
        }
        let check = |label: &str| -> bool {
            if let Some(r) = label.strip_prefix("stun") {
                return r.is_empty() || r.bytes().all(|b| b.is_ascii_digit());
            }
            if let Some(r) = label.strip_prefix("turn") {
                return r.is_empty() || r.bytes().all(|b| b.is_ascii_digit());
            }
            false
        };
        let mut labels = host_norm.split('.');
        let Some(first) = labels.next() else {
            return false;
        };
        if check(first) {
            return true;
        }
        if first == "global" {
            if let Some(second) = labels.next() {
                if check(second) && labels.next().is_some() {
                    return true;
                }
            }
        }
        false
    }
}

impl LocationTelemetryFilter for BuiltinLocationTelemetryFilter {
    fn evaluate(
        &self,
        level: AntiLocationLevel,
        host: &str,
        port: u16,
    ) -> Option<LocationTelemetryBlockInfo> {
        if !level.is_enabled() {
            return None;
        }
        let host_norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if BUILTIN_STUN_TURN_PORTS.contains(&port) {
            return Some(LocationTelemetryBlockInfo {
                category: "webrtc_stun_turn".to_string(),
                rule_id: format!("anti-loc-port-{port}"),
                reason: format!("阻断 WebRTC STUN/TURN 端口 ({port}) 防止真实 IP 泄露"),
            });
        }
        const RULES: &[(&str, &str, bool)] = &[
            ("google_gls", "locationreporting-pa.googleapis.com", false),
            ("google_gls", "locationsharing-pa.googleapis.com", false),
            ("google_gls", "locationhistory-pa.googleapis.com", false),
            ("google_gls", "geomobileservices-pa.googleapis.com", false),
            ("google_gls", "location.googleapis.com", false),
            ("google_gls", "*.location.googleapis.com", false),
            ("google_gls", "footprints-pa.googleapis.com", false),
            ("google_gls", "userlocation.googleapis.com", false),
            ("google_gls", "*.userlocation.googleapis.com", false),
            ("google_gls", "geo-pa.googleapis.com", false),
            ("google_gls", "semanticlocation-pa.googleapis.com", false),
            ("google_gls", "maps.googleapis.com", true),
            ("google_gls", "maps.gstatic.com", true),
            ("google_gls", "places-pa.googleapis.com", true),
            ("apple_location", "gs-loc.apple.com", false),
            ("apple_location", "gs-loc-cn.apple.com", false),
            ("apple_location", "ls.apple.com", false),
            ("apple_location", "*.ls.apple.com", false),
            ("apple_location", "gsp-ssl.ls-apple.com.akadns.net", false),
            ("apple_location", "cl1.apple.com", false),
            ("apple_location", "cl2.apple.com", false),
            ("apple_location", "cl3.apple.com", false),
            ("apple_location", "cl4.apple.com", false),
            ("apple_location", "cl5.apple.com", false),
            ("apple_location", "iphone-ld.apple.com", false),
            ("apple_location", "locationd.apple.com", false),
            ("apple_location", "wloc.apple.com", true),
            ("mozilla_mls", "location.services.mozilla.com", false),
            ("microsoft_location", "inference.location.live.net", false),
            ("microsoft_location", "*.location.live.net", false),
            ("microsoft_location", "locator.svc.cloud.microsoft", false),
            ("microsoft_location", "*.location.microsoft.com", false),
            ("china_geo_sdk", "loc.map.baidu.com", false),
            ("china_geo_sdk", "api.map.baidu.com", false),
            ("china_geo_sdk", "*.loc.map.baidu.com", false),
            ("china_geo_sdk", "restapi.amap.com", false),
            ("china_geo_sdk", "apilocate.amap.com", false),
            ("china_geo_sdk", "lbs.amap.com", false),
            ("china_geo_sdk", "apis.map.qq.com", false),
            ("china_geo_sdk", "lbs.map.qq.com", false),
            ("china_geo_sdk", "loc.map.qq.com", false),
            ("china_geo_sdk", "*.amap.com", true),
            ("china_geo_sdk", "map.qq.com", true),
            ("china_geo_sdk", "lbs.gtimg.com", true),
            ("webrtc_stun_turn", "stun.l.google.com", false),
            ("webrtc_stun_turn", "stun1.l.google.com", false),
            ("webrtc_stun_turn", "stun2.l.google.com", false),
            ("webrtc_stun_turn", "stun3.l.google.com", false),
            ("webrtc_stun_turn", "stun4.l.google.com", false),
            ("webrtc_stun_turn", "stun.services.mozilla.com", false),
            ("webrtc_stun_turn", "global.stun.twilio.com", false),
            ("webrtc_stun_turn", "global.turn.twilio.com", false),
            ("webrtc_stun_turn", "stun.cloudflare.com", false),
            ("webrtc_stun_turn", "turn.cloudflare.com", false),
            ("carrier_geo", "*.skyhookwireless.com", false),
            ("carrier_geo", "*.combain.com", true),
            ("carrier_geo", "*.unwiredlabs.com", true),
            ("carrier_geo", "*.opencellid.org", true),
        ];
        for (cat, pat, paranoid_only) in RULES {
            if *paranoid_only && level != AntiLocationLevel::Paranoid {
                continue;
            }
            if domain_matches_pattern(&host_norm, pat) {
                return Some(LocationTelemetryBlockInfo {
                    category: (*cat).to_string(),
                    rule_id: format!("anti-loc-{cat}"),
                    reason: format!("阻断位置遥测域名 ({cat}, {pat})"),
                });
            }
        }
        if Self::is_stun_turn_label(&host_norm) {
            return Some(LocationTelemetryBlockInfo {
                category: "webrtc_stun_turn".to_string(),
                rule_id: "anti-loc-stun-label".to_string(),
                reason: "阻断 WebRTC STUN/TURN 域名防止真实 IP 泄露".to_string(),
            });
        }
        None
    }

    fn status(&self, level: AntiLocationLevel) -> serde_json::Value {
        serde_json::json!({
            "level": level.as_str(),
            "stun_turn_ports": BUILTIN_STUN_TURN_PORTS,
            "mobile_gms_shared_domain_disclosure": BUILTIN_DISCLOSURE,
            "zero_mitm_verified": true,
        })
    }
}

/// Persisted traffic monitoring & interception configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficPolicyConfig {
    #[serde(default)]
    pub mode: TrafficPolicyMode,
    #[serde(default = "default_true")]
    pub require_sni_match: bool,
    #[serde(default)]
    pub strict_protected_inbound: bool,
    #[serde(default)]
    pub anti_location_level: AntiLocationLevel,
    #[serde(default = "default_claude_preset_rules")]
    pub rules: Vec<TrafficRule>,
}

fn default_true() -> bool {
    true
}

impl Default for TrafficPolicyConfig {
    fn default() -> Self {
        Self {
            mode: TrafficPolicyMode::Observe,
            require_sni_match: true,
            strict_protected_inbound: false,
            anti_location_level: AntiLocationLevel::Standard,
            rules: default_claude_preset_rules(),
        }
    }
}

impl TrafficPolicyConfig {
    /// Fail-closed policy used when an existing `traffic-policy.json` on disk is
    /// corrupt, unreadable, oversized, symlinked, or invalid (never silently
    /// downgrades a corrupt policy to `Observe` allow-all!).
    pub fn fail_closed_empty_allowlist() -> Self {
        Self {
            mode: TrafficPolicyMode::AllowList,
            require_sni_match: true,
            strict_protected_inbound: false,
            anti_location_level: AntiLocationLevel::Paranoid,
            rules: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.rules.len() > MAX_TRAFFIC_RULES {
            return Err(format!("too many traffic rules (max {MAX_TRAFFIC_RULES})"));
        }
        let mut seen_ids = HashSet::with_capacity(self.rules.len());
        for r in &self.rules {
            r.validate()?;
            if !seen_ids.insert(r.id.as_str()) {
                return Err(format!("duplicate traffic rule id: {}", r.id));
            }
        }
        let serialized =
            serde_json::to_vec(self).map_err(|e| format!("policy serialize error: {e}"))?;
        if serialized.len() > MAX_TRAFFIC_POLICY_BYTES {
            return Err(format!(
                "serialized traffic policy {} bytes exceeds {} byte limit",
                serialized.len(),
                MAX_TRAFFIC_POLICY_BYTES
            ));
        }
        Ok(())
    }

    pub fn load_or_default(path: &Path) -> Self {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Self::default(),
            Err(_) => return Self::fail_closed_empty_allowlist(),
        };
        let Ok(meta) = file.metadata() else {
            return Self::fail_closed_empty_allowlist();
        };
        if !meta.file_type().is_file() || meta.size() > MAX_TRAFFIC_POLICY_BYTES as u64 {
            return Self::fail_closed_empty_allowlist();
        }
        let mut buf = String::new();
        if file
            .take((MAX_TRAFFIC_POLICY_BYTES as u64) + 1)
            .read_to_string(&mut buf)
            .is_err()
            || buf.len() > MAX_TRAFFIC_POLICY_BYTES
        {
            return Self::fail_closed_empty_allowlist();
        }
        match serde_json::from_str::<Self>(&buf) {
            Ok(cfg) if cfg.validate().is_ok() => cfg,
            _ => Self::fail_closed_empty_allowlist(),
        }
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let data = serde_json::to_vec_pretty(self).map_err(|e| format!("serialize error: {e}"))?;
        if data.len() > MAX_TRAFFIC_POLICY_BYTES {
            return Err(format!(
                "serialized traffic policy {} bytes exceeds {} byte limit",
                data.len(),
                MAX_TRAFFIC_POLICY_BYTES
            ));
        }
        let parent = path
            .parent()
            .ok_or_else(|| "traffic policy path has no parent".to_string())?;
        fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        let seq = POLICY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(
            ".{TRAFFIC_POLICY_FILE}.tmp.{}.{}.{}",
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
            .map_err(|e| format!("open temp policy file failed: {e}"))?;
        let write_res = f
            .write_all(&data)
            .and_then(|_| f.sync_all())
            .and_then(|_| fs::set_permissions(&tmp, Permissions::from_mode(0o600)));
        drop(f);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(format!("write policy file failed: {e}"));
        }
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("rename policy file failed: {e}"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 4. Flow Records, Verdicts, RAII Guard & Real-Time TrafficMonitor
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowVerdict {
    Active,
    Closed,
    BlockedPolicy,
    BlockedSsrf,
    BlockedSniMismatch,
    BlockedLocationTelemetry,
    BlockedUnauthorizedPid,
    KilledByUser,
    RevokedByGate,
    UpstreamError,
}

impl FlowVerdict {
    pub const fn is_blocked(self) -> bool {
        matches!(
            self,
            Self::BlockedPolicy
                | Self::BlockedSsrf
                | Self::BlockedSniMismatch
                | Self::BlockedLocationTelemetry
                | Self::BlockedUnauthorizedPid
                | Self::KilledByUser
        )
    }
}

/// Zero-secret observable connection record displayed in the SwiftUI `流量监控` tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowRecord {
    pub flow_id: u64,
    pub started_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_unix_ms: Option<u64>,
    pub app_tag: AppTag,
    pub pid: u32,
    pub exe_name: String,
    pub signing_id: String,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    pub protocol: String,
    pub node: String,
    pub verdict: FlowVerdict,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
}

/// Snapshot returned by `traffic.snapshot` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    pub policy: TrafficPolicyConfig,
    pub active_count: usize,
    pub total_flows: u64,
    pub blocked_flows: u64,
    #[serde(default)]
    pub location_telemetry_blocked_total: u64,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
    pub flows: Vec<FlowRecord>,
}

/// Decision returned by [`TrafficMonitor::evaluate_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterceptDecision {
    Allow {
        rule_id: Option<String>,
    },
    Deny {
        verdict: FlowVerdict,
        reason: String,
        rule_id: Option<String>,
    },
}

/// Lock-free atomic byte counters for a single active flow + global monitor totals.
#[derive(Clone)]
pub struct FlowByteCounters {
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
    total_up: Arc<AtomicU64>,
    total_down: Arc<AtomicU64>,
}

impl FlowByteCounters {
    #[inline]
    pub fn add_up(&self, delta: u64) {
        if delta > 0 {
            self.bytes_up.fetch_add(delta, Ordering::Relaxed);
            self.total_up.fetch_add(delta, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn add_down(&self, delta: u64) {
        if delta > 0 {
            self.bytes_down.fetch_add(delta, Ordering::Relaxed);
            self.total_down.fetch_add(delta, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn add(&self, up_delta: u64, down_delta: u64) {
        self.add_up(up_delta);
        self.add_down(down_delta);
    }
}

/// RAII guard for an active flow registered in [`TrafficMonitor`].
/// Automatically calls [`TrafficMonitor::finish_flow`] on `Drop` unless
/// explicitly finished or disarmed — eliminating leaked active flows on early
/// return or task cancellation.
pub struct ActiveFlowGuard {
    monitor: Arc<TrafficMonitor>,
    flow_id: u64,
    counters: FlowByteCounters,
    disarmed: bool,
}

impl ActiveFlowGuard {
    #[inline]
    pub fn flow_id(&self) -> u64 {
        self.flow_id
    }

    #[inline]
    pub fn counters(&self) -> &FlowByteCounters {
        &self.counters
    }

    /// Explicitly finalize the flow with a specific verdict and disarm `Drop`.
    pub fn finish(mut self, verdict: FlowVerdict, reason: impl Into<String>) {
        self.disarmed = true;
        self.monitor.finish_flow(self.flow_id, verdict, reason);
    }

    /// Disarm the guard so `Drop` will not call `finish_flow`.
    pub fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for ActiveFlowGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.disarmed = true;
            self.monitor
                .finish_flow(self.flow_id, FlowVerdict::Closed, "连接已结束");
        }
    }
}

struct ActiveFlowEntry {
    record: FlowRecord,
    kill_tx: watch::Sender<bool>,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
}

impl ActiveFlowEntry {
    fn snapshot_record(&self) -> FlowRecord {
        let mut rec = self.record.clone();
        rec.bytes_up = self.bytes_up.load(Ordering::Relaxed);
        rec.bytes_down = self.bytes_down.load(Ordering::Relaxed);
        rec
    }
}

struct FlowBook {
    /// Completed / blocked flow history ring buffer (bounded to [`MAX_FLOW_HISTORY`]).
    history: VecDeque<FlowRecord>,
    /// Live active flows (separate from `history`, zero eviction evasion, O(1) lookup).
    active_flows: HashMap<u64, ActiveFlowEntry>,
    total_flows: u64,
    blocked_flows: u64,
}

impl Default for FlowBook {
    fn default() -> Self {
        Self {
            history: VecDeque::with_capacity(MAX_FLOW_HISTORY),
            active_flows: HashMap::new(),
            total_flows: 0,
            blocked_flows: 0,
        }
    }
}

/// Thread-safe application-level traffic monitor, policy evaluator, and
/// active-flow killer shared between `Gate` and `ConsoleBackend`.
pub struct TrafficMonitor {
    policy: RwLock<TrafficPolicyConfig>,
    policy_write_lock: Mutex<()>,
    policy_path: Option<PathBuf>,
    attributor: Arc<dyn ClientAttributor>,
    anti_location_filter: RwLock<Arc<dyn LocationTelemetryFilter>>,
    location_telemetry_blocked_total: AtomicU64,
    next_flow_id: AtomicU64,
    total_bytes_up: Arc<AtomicU64>,
    total_bytes_down: Arc<AtomicU64>,
    book: Mutex<FlowBook>,
}

impl fmt::Debug for TrafficMonitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (mode, anti_loc) = self
            .policy
            .read()
            .map(|p| (p.mode, p.anti_location_level))
            .unwrap_or((TrafficPolicyMode::Observe, AntiLocationLevel::Standard));
        f.debug_struct("TrafficMonitor")
            .field("mode", &mode)
            .field("anti_location_level", &anti_loc)
            .field(
                "location_telemetry_blocked_total",
                &self.location_telemetry_blocked_total.load(Ordering::Relaxed),
            )
            .field("policy_path", &self.policy_path)
            .finish()
    }
}

impl TrafficMonitor {
    /// Construct a `TrafficMonitor` backed by optional on-disk persistence and
    /// kernel client attributor.
    pub fn new(
        support_dir: Option<&Path>,
        attributor: Arc<dyn ClientAttributor>,
    ) -> Self {
        let policy_path = support_dir.map(|d| d.join(TRAFFIC_POLICY_FILE));
        let cfg = policy_path
            .as_deref()
            .map(TrafficPolicyConfig::load_or_default)
            .unwrap_or_default();
        let shield = Arc::new(crate::anti_location::AntiLocationShield::new(
            cfg.anti_location_level.into(),
        ));
        Self {
            policy: RwLock::new(cfg),
            policy_write_lock: Mutex::new(()),
            policy_path,
            attributor,
            anti_location_filter: RwLock::new(Arc::new(AntiLocationShieldFilter(shield))),
            location_telemetry_blocked_total: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(1),
            total_bytes_up: Arc::new(AtomicU64::new(0)),
            total_bytes_down: Arc::new(AtomicU64::new(0)),
            book: Mutex::new(FlowBook::default()),
        }
    }

    /// Replace the Stage 2.5 zero-MITM location telemetry filter (e.g. attach
    /// `crate::anti_location::AntiLocationShield`).
    pub fn set_location_telemetry_filter(&self, filter: Arc<dyn LocationTelemetryFilter>) {
        let mut guard = self
            .anti_location_filter
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = filter;
    }

    pub fn anti_location_level(&self) -> AntiLocationLevel {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .anti_location_level
    }

    /// Atomically persist and update the Stage 2.5 anti-location shield level
    /// and enforce it immediately against active flows.
    pub fn set_anti_location_level(
        &self,
        level: AntiLocationLevel,
    ) -> Result<AntiLocationLevel, String> {
        let mut cfg = self.policy();
        cfg.anti_location_level = level;
        self.set_policy(cfg)?;
        let _ = self.enforce_policy_on_active_flows();
        Ok(level)
    }

    pub fn location_telemetry_blocked_total(&self) -> u64 {
        self.location_telemetry_blocked_total
            .load(Ordering::Relaxed)
    }

    /// Zero-secret Stage 2.5 shield status snapshot.
    pub fn anti_location_status(&self) -> serde_json::Value {
        let level = self.anti_location_level();
        let filter = self
            .anti_location_filter
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut status = filter.status(level);
        if let Some(obj) = status.as_object_mut() {
            obj.insert(
                "level".to_string(),
                serde_json::Value::String(level.as_str().to_string()),
            );
            obj.insert(
                "blocked_total".to_string(),
                serde_json::Value::Number(self.location_telemetry_blocked_total().into()),
            );
        }
        status
    }

    /// Apply a policy pack JSON object (as produced by
    /// `policy_packs::PolicyPackDescriptor::to_traffic_policy_json`), validate
    /// strictly, persist atomically, and enforce against currently active flows.
    pub fn apply_policy_pack_json(
        &self,
        pack_json: &serde_json::Value,
    ) -> Result<TrafficPolicyConfig, String> {
        let cfg: TrafficPolicyConfig = serde_json::from_value(pack_json.clone())
            .map_err(|e| format!("invalid policy pack config: {e}"))?;
        let saved = self.set_policy(cfg)?;
        let _ = self.enforce_policy_on_active_flows();
        Ok(saved)
    }

    pub fn policy(&self) -> TrafficPolicyConfig {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Atomically persist and update the live traffic policy under a dedicated
    /// serialization mutex so concurrent saves can never invert disk vs memory.
    pub fn set_policy(&self, cfg: TrafficPolicyConfig) -> Result<TrafficPolicyConfig, String> {
        cfg.validate()?;
        let _save_guard = self
            .policy_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref path) = self.policy_path {
            cfg.save_atomic(path)?;
        }
        let mut guard = self.policy.write().unwrap_or_else(|e| e.into_inner());
        *guard = cfg.clone();
        Ok(cfg)
    }

    pub fn attribute_client(&self, client_port: u16, gateway_port: u16) -> Option<ClientOwnerInfo> {
        self.attributor.attribute(client_port, gateway_port)
    }

    /// Check whether an inbound client connection is authorized before reading
    /// proxy headers (only blocks when `strict_protected_inbound == true`).
    pub fn check_inbound_client(&self, owner: Option<&ClientOwnerInfo>) -> Result<(), String> {
        let cfg = self.policy.read().unwrap_or_else(|e| e.into_inner());
        if !cfg.strict_protected_inbound {
            return Ok(());
        }
        match owner {
            Some(info) if info.is_protected_gid => Ok(()),
            Some(info) => Err(format!(
                "拒绝非受保护进程访问本地网关 (pid={}, exe={})",
                info.pid, info.exe_name
            )),
            None => Err("无法核验本地客户端进程归属（严格模式 fail-closed）".to_string()),
        }
    }

    /// Evaluate Stage 1 (hard SSRF) + Stage 3 (domain/app rules) for a parsed target.
    pub fn evaluate_request(
        &self,
        owner: Option<&ClientOwnerInfo>,
        host: &str,
        port: u16,
    ) -> InterceptDecision {
        // Stage 1: Hard unconditional SSRF / private IP / local domain block.
        if port == 0 {
            return InterceptDecision::Deny {
                verdict: FlowVerdict::BlockedSsrf,
                reason: "目标端口不可为 0".into(),
                rule_id: None,
            };
        }
        let unbracketed = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            if is_forbidden_egress_ip(ip) {
                return InterceptDecision::Deny {
                    verdict: FlowVerdict::BlockedSsrf,
                    reason: format!("SSRF 强制阻断：禁止访问内网或保留地址 ({ip})"),
                    rule_id: None,
                };
            }
        } else if let Err(err) = validate_domain_name(host) {
            return InterceptDecision::Deny {
                verdict: FlowVerdict::BlockedSsrf,
                reason: format!("非法或本地目标域名：{err}"),
                rule_id: None,
            };
        }

        let cfg = self.policy.read().unwrap_or_else(|e| e.into_inner());
        let anti_level = cfg.anti_location_level;
        if anti_level.is_enabled() {
            let filter = self
                .anti_location_filter
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(blk) = filter.evaluate(anti_level, host, port) {
                self.location_telemetry_blocked_total
                    .fetch_add(1, Ordering::Relaxed);
                return InterceptDecision::Deny {
                    verdict: FlowVerdict::BlockedLocationTelemetry,
                    reason: format!("{E_LOCATION_TELEMETRY_BLOCKED}: {}", blk.reason),
                    rule_id: Some(blk.rule_id),
                };
            }
        }
        let app_tag = owner.map(|o| o.app_tag).unwrap_or(AppTag::Unknown);
        evaluate_policy_only(&cfg, app_tag, host)
    }

    /// Record a rejected/blocked/error attempt immediately (not added to active_flows).
    /// Only increments `blocked_flows` when `verdict.is_blocked()`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_blocked(
        &self,
        owner: Option<&ClientOwnerInfo>,
        host: impl Into<String>,
        port: u16,
        sni: Option<String>,
        protocol: impl Into<String>,
        node: impl Into<String>,
        verdict: FlowVerdict,
        reason: impl Into<String>,
        rule_id: Option<String>,
    ) -> u64 {
        let flow_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let now = unix_now_ms();
        let rec = FlowRecord {
            flow_id,
            started_at_unix_ms: now,
            ended_at_unix_ms: Some(now),
            app_tag: owner.map(|o| o.app_tag).unwrap_or(AppTag::Unknown),
            pid: owner.map(|o| o.pid).unwrap_or(0),
            exe_name: owner
                .map(|o| o.exe_name.clone())
                .unwrap_or_else(|| "unknown".into()),
            signing_id: owner.map(|o| o.signing_id.clone()).unwrap_or_default(),
            host: host.into(),
            port,
            sni,
            protocol: protocol.into(),
            node: node.into(),
            verdict,
            reason: reason.into(),
            rule_id,
            bytes_up: 0,
            bytes_down: 0,
            rtt_ms: None,
        };
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        book.total_flows += 1;
        if verdict.is_blocked() {
            book.blocked_flows += 1;
        }
        push_bounded_history(&mut book.history, rec);
        flow_id
    }

    /// Register a newly admitted active flow and obtain `(flow_id, kill_rx, counters)`.
    #[allow(clippy::too_many_arguments)]
    fn register_active_inner(
        &self,
        owner: Option<&ClientOwnerInfo>,
        host: impl Into<String>,
        port: u16,
        sni: Option<String>,
        protocol: impl Into<String>,
        node: impl Into<String>,
        rule_id: Option<String>,
        rtt_ms: Option<u64>,
    ) -> (u64, watch::Receiver<bool>, FlowByteCounters) {
        let flow_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let (kill_tx, kill_rx) = watch::channel(false);
        let bytes_up = Arc::new(AtomicU64::new(0));
        let bytes_down = Arc::new(AtomicU64::new(0));
        let counters = FlowByteCounters {
            bytes_up: Arc::clone(&bytes_up),
            bytes_down: Arc::clone(&bytes_down),
            total_up: Arc::clone(&self.total_bytes_up),
            total_down: Arc::clone(&self.total_bytes_down),
        };
        let rec = FlowRecord {
            flow_id,
            started_at_unix_ms: unix_now_ms(),
            ended_at_unix_ms: None,
            app_tag: owner.map(|o| o.app_tag).unwrap_or(AppTag::Unknown),
            pid: owner.map(|o| o.pid).unwrap_or(0),
            exe_name: owner
                .map(|o| o.exe_name.clone())
                .unwrap_or_else(|| "unknown".into()),
            signing_id: owner.map(|o| o.signing_id.clone()).unwrap_or_default(),
            host: host.into(),
            port,
            sni,
            protocol: protocol.into(),
            node: node.into(),
            verdict: FlowVerdict::Active,
            reason: "已放行".into(),
            rule_id,
            bytes_up: 0,
            bytes_down: 0,
            rtt_ms,
        };
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        book.total_flows += 1;
        book.active_flows.insert(
            flow_id,
            ActiveFlowEntry {
                record: rec,
                kill_tx,
                bytes_up,
                bytes_down,
            },
        );
        (flow_id, kill_rx, counters)
    }

    /// Register a newly admitted active flow and obtain a per-flow kill watch channel.
    #[allow(clippy::too_many_arguments)]
    pub fn register_active(
        &self,
        owner: Option<&ClientOwnerInfo>,
        host: impl Into<String>,
        port: u16,
        sni: Option<String>,
        protocol: impl Into<String>,
        node: impl Into<String>,
        rule_id: Option<String>,
        rtt_ms: Option<u64>,
    ) -> (u64, watch::Receiver<bool>) {
        let (flow_id, kill_rx, _) =
            self.register_active_inner(owner, host, port, sni, protocol, node, rule_id, rtt_ms);
        (flow_id, kill_rx)
    }

    /// Register a newly admitted active flow wrapped in an RAII [`ActiveFlowGuard`]
    /// with lock-free per-flow atomic byte counters.
    #[allow(clippy::too_many_arguments)]
    pub fn register_active_guard(
        self: &Arc<Self>,
        owner: Option<&ClientOwnerInfo>,
        host: impl Into<String>,
        port: u16,
        sni: Option<String>,
        protocol: impl Into<String>,
        node: impl Into<String>,
        rule_id: Option<String>,
        rtt_ms: Option<u64>,
    ) -> (ActiveFlowGuard, watch::Receiver<bool>) {
        let (flow_id, kill_rx, counters) =
            self.register_active_inner(owner, host, port, sni, protocol, node, rule_id, rtt_ms);
        let guard = ActiveFlowGuard {
            monitor: Arc::clone(self),
            flow_id,
            counters,
            disarmed: false,
        };
        (guard, kill_rx)
    }

    /// Increment byte counters for a live flow (O(1) lookup in `active_flows`).
    pub fn add_flow_bytes(&self, flow_id: u64, up_delta: u64, down_delta: u64) {
        if up_delta == 0 && down_delta == 0 {
            return;
        }
        if up_delta > 0 {
            self.total_bytes_up.fetch_add(up_delta, Ordering::Relaxed);
        }
        if down_delta > 0 {
            self.total_bytes_down
                .fetch_add(down_delta, Ordering::Relaxed);
        }
        let book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = book.active_flows.get(&flow_id) {
            if up_delta > 0 {
                entry.bytes_up.fetch_add(up_delta, Ordering::Relaxed);
            }
            if down_delta > 0 {
                entry.bytes_down.fetch_add(down_delta, Ordering::Relaxed);
            }
        }
    }

    /// Finalize an active flow when its pump exits, moving it from `active_flows`
    /// into the bounded `history` ring buffer with its exact final byte counts.
    pub fn finish_flow(&self, flow_id: u64, verdict: FlowVerdict, reason: impl Into<String>) {
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = book.active_flows.remove(&flow_id) {
            let mut rec = entry.snapshot_record();
            rec.ended_at_unix_ms = Some(unix_now_ms());
            rec.verdict = verdict;
            rec.reason = reason.into();
            if verdict.is_blocked() {
                book.blocked_flows += 1;
            }
            push_bounded_history(&mut book.history, rec);
        }
    }

    /// Immediately kill a single active flow by `flow_id`. Returns `true` if found & signaled.
    pub fn kill_flow(&self, flow_id: u64) -> bool {
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = book.active_flows.remove(&flow_id) {
            let _ = entry.kill_tx.send(true);
            book.blocked_flows += 1;
            let mut rec = entry.snapshot_record();
            rec.verdict = FlowVerdict::KilledByUser;
            rec.reason = "已被用户手动断开".into();
            rec.ended_at_unix_ms = Some(unix_now_ms());
            push_bounded_history(&mut book.history, rec);
            return true;
        }
        false
    }

    /// Re-evaluate every currently active flow in `active_flows` against the live
    /// [`TrafficPolicyConfig`]:
    /// - Stage 2.5 (location telemetry / anti-GLS / STUN-TURN): enforced in ALL modes
    ///   whenever `anti_location_level != Off`.
    /// - `Observe`: kills 0 non-telemetry flows.
    /// - `DenyList`: kills flows matching any `Deny` rule (respecting `app_scope`).
    /// - `AllowList`: kills all active flows not permitted by an `Allow` rule or
    ///   matched by a `Deny` rule (respecting `app_scope`).
    pub fn enforce_policy_on_active_flows(&self) -> usize {
        let cfg = self.policy();
        let filter = self
            .anti_location_filter
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if cfg.mode == TrafficPolicyMode::Observe && !cfg.anti_location_level.is_enabled() {
            return 0;
        }
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        let to_kill: Vec<(u64, FlowVerdict, String)> = book
            .active_flows
            .iter()
            .filter_map(|(&fid, entry)| {
                if cfg.anti_location_level.is_enabled() {
                    if let Some(blk) = filter.evaluate(
                        cfg.anti_location_level,
                        &entry.record.host,
                        entry.record.port,
                    ) {
                        self.location_telemetry_blocked_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Some((
                            fid,
                            FlowVerdict::BlockedLocationTelemetry,
                            format!("{E_LOCATION_TELEMETRY_BLOCKED}: {}", blk.reason),
                        ));
                    }
                }
                if cfg.mode == TrafficPolicyMode::Observe {
                    return None;
                }
                match evaluate_policy_only(&cfg, entry.record.app_tag, &entry.record.host) {
                    InterceptDecision::Allow { .. } => None,
                    InterceptDecision::Deny { reason, .. } => {
                        Some((fid, FlowVerdict::KilledByUser, reason))
                    }
                }
            })
            .collect();
        let now = unix_now_ms();
        let mut killed = 0usize;
        for (fid, verdict, reason) in to_kill {
            if let Some(entry) = book.active_flows.remove(&fid) {
                let _ = entry.kill_tx.send(true);
                killed += 1;
                book.blocked_flows += 1;
                let mut rec = entry.snapshot_record();
                rec.verdict = verdict;
                rec.reason = reason;
                rec.ended_at_unix_ms = Some(now);
                push_bounded_history(&mut book.history, rec);
            }
        }
        killed
    }

    /// Kill every currently active flow whose host matches `pattern`.
    pub fn kill_matching_active_flows(&self, pattern: &str) -> usize {
        let mut book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        let matching_ids: Vec<u64> = book
            .active_flows
            .iter()
            .filter(|(_, entry)| domain_matches_pattern(&entry.record.host, pattern))
            .map(|(&fid, _)| fid)
            .collect();
        let now = unix_now_ms();
        let mut killed = 0usize;
        for id in matching_ids {
            if let Some(entry) = book.active_flows.remove(&id) {
                let _ = entry.kill_tx.send(true);
                killed += 1;
                book.blocked_flows += 1;
                let mut rec = entry.snapshot_record();
                rec.verdict = FlowVerdict::KilledByUser;
                rec.reason = format!("命中新增阻断规则 ({pattern})");
                rec.ended_at_unix_ms = Some(now);
                push_bounded_history(&mut book.history, rec);
            }
        }
        killed
    }

    /// Build a zero-secret snapshot for `traffic.snapshot` RPC (newest flows first),
    /// always including active flows and clamping `limit <= MAX_SNAPSHOT_LIMIT` (256).
    pub fn snapshot(&self, limit: usize) -> TrafficSnapshot {
        let cap = limit.clamp(1, MAX_SNAPSHOT_LIMIT);
        let policy = self.policy();
        let book = self.book.lock().unwrap_or_else(|e| e.into_inner());
        let active_count = book.active_flows.len();

        let mut active_records: Vec<FlowRecord> = book
            .active_flows
            .values()
            .map(ActiveFlowEntry::snapshot_record)
            .collect();
        active_records.sort_unstable_by(|a, b| b.flow_id.cmp(&a.flow_id));
        active_records.truncate(cap);

        let rem = cap.saturating_sub(active_records.len());
        let mut flows = active_records;
        if rem > 0 {
            flows.extend(book.history.iter().rev().take(rem).cloned());
        }
        flows.sort_unstable_by(|a, b| b.flow_id.cmp(&a.flow_id));

        TrafficSnapshot {
            policy,
            active_count,
            total_flows: book.total_flows,
            blocked_flows: book.blocked_flows,
            location_telemetry_blocked_total: self.location_telemetry_blocked_total(),
            total_bytes_up: self.total_bytes_up.load(Ordering::Relaxed),
            total_bytes_down: self.total_bytes_down.load(Ordering::Relaxed),
            flows,
        }
    }
}

fn evaluate_policy_only(
    cfg: &TrafficPolicyConfig,
    app_tag: AppTag,
    host: &str,
) -> InterceptDecision {
    // Deny rules ALWAYS take precedence in DenyList & AllowList modes.
    if cfg.mode != TrafficPolicyMode::Observe {
        for rule in &cfg.rules {
            if rule.action == RuleAction::Deny && rule.matches(host, app_tag) {
                return InterceptDecision::Deny {
                    verdict: FlowVerdict::BlockedPolicy,
                    reason: format!("命中阻断规则 ({})", rule.pattern),
                    rule_id: Some(rule.id.clone()),
                };
            }
        }
    }

    match cfg.mode {
        TrafficPolicyMode::Observe | TrafficPolicyMode::DenyList => {
            let matched = cfg
                .rules
                .iter()
                .find(|r| r.action == RuleAction::Allow && r.matches(host, app_tag))
                .map(|r| r.id.clone());
            InterceptDecision::Allow { rule_id: matched }
        }
        TrafficPolicyMode::AllowList => {
            if let Some(rule) = cfg
                .rules
                .iter()
                .find(|r| r.action == RuleAction::Allow && r.matches(host, app_tag))
            {
                InterceptDecision::Allow {
                    rule_id: Some(rule.id.clone()),
                }
            } else {
                InterceptDecision::Deny {
                    verdict: FlowVerdict::BlockedPolicy,
                    reason: format!("严格白名单阻断未授权目标：{host}"),
                    rule_id: None,
                }
            }
        }
    }
}

fn push_bounded_history(history: &mut VecDeque<FlowRecord>, rec: FlowRecord) {
    if history.len() >= MAX_FLOW_HISTORY {
        history.pop_front();
    }
    history.push_back(rec);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_client_hello_handshake(sni: Option<&str>) -> Vec<u8> {
        let mut ext = Vec::new();
        if let Some(name) = sni {
            let nb = name.as_bytes();
            let list_len = 1 + 2 + nb.len();
            ext.extend_from_slice(&0x0000u16.to_be_bytes());
            ext.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
            ext.extend_from_slice(&(list_len as u16).to_be_bytes());
            ext.push(0x00); // host_name
            ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
            ext.extend_from_slice(nb);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(0x00); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0x01); // compression_methods len
        body.push(0x00); // null compression
        if !ext.is_empty() {
            body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            body.extend_from_slice(&ext);
        }

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_tls_records(hs: &[u8], chunk_size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in hs.chunks(chunk_size) {
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    fn build_synthetic_client_hello(sni: Option<&str>) -> Vec<u8> {
        let hs = build_synthetic_client_hello_handshake(sni);
        wrap_tls_records(&hs, hs.len().max(1))
    }

    #[test]
    fn tls_sni_parser_extracts_matching_reassembles_fragments_and_flags_attacks() {
        let hello = build_synthetic_client_hello(Some("api.anthropic.com"));
        let res = parse_tls_client_hello_sni(&hello);
        assert_eq!(res, SniInspectResult::Found("api.anthropic.com".into()));
        assert_eq!(
            verify_sni_consistency("api.anthropic.com", 443, true, &res),
            Ok(Some("api.anthropic.com".into()))
        );

        // Domain fronting attempt: CONNECT claims api.anthropic.com, SNI claims evil.example.com.
        let evil = build_synthetic_client_hello(Some("evil.example.com"));
        let evil_res = parse_tls_client_hello_sni(&evil);
        assert_eq!(
            verify_sni_consistency("api.anthropic.com", 443, true, &evil_res),
            Err("E_SNI_HOST_MISMATCH")
        );

        // Multi-record fragmented ClientHello: partial first record MUST return NeedMoreBytes
        // (NEVER NoSniExtension!), and once all records arrive, SNI is extracted!
        let evil_hs = build_synthetic_client_hello_handshake(Some("evil.fronting.example"));
        let frag_evil = wrap_tls_records(&evil_hs, 20);
        // Only first 2 records (40 handshake bytes, missing extensions) -> NeedMoreBytes!
        assert_eq!(
            parse_tls_client_hello_sni(&frag_evil[..50]),
            SniInspectResult::NeedMoreBytes
        );
        // NeedMoreBytes ALWAYS fails closed in verify_sni_consistency!
        assert!(verify_sni_consistency("api.anthropic.com", 443, true, &SniInspectResult::NeedMoreBytes).is_err());
        // Full fragmented records -> Found("evil.fronting.example")!
        let full_frag_res = parse_tls_client_hello_sni(&frag_evil);
        assert_eq!(
            full_frag_res,
            SniInspectResult::Found("evil.fronting.example".into())
        );
        assert_eq!(
            verify_sni_consistency("api.anthropic.com", 443, true, &full_frag_res),
            Err("E_SNI_HOST_MISMATCH")
        );

        // Plain HTTP is NotTls; on port 443 domain target with require_sni_match=true it is REJECTED.
        assert_eq!(
            parse_tls_client_hello_sni(b"GET / HTTP/1.1\r\n"),
            SniInspectResult::NotTls
        );
        assert_eq!(
            verify_sni_consistency("api.anthropic.com", 443, true, &SniInspectResult::NotTls),
            Err("E_SNI_NOT_TLS")
        );
        // Non-443 port allows non-TLS (e.g. HTTP on port 80).
        assert_eq!(
            verify_sni_consistency("api.anthropic.com", 80, true, &SniInspectResult::NotTls),
            Ok(None)
        );
        // ClientHello without SNI returns NoSniExtension; rejected on 443 domain, allowed on IP literal.
        let no_sni = build_synthetic_client_hello(None);
        assert_eq!(
            parse_tls_client_hello_sni(&no_sni),
            SniInspectResult::NoSniExtension
        );
        assert_eq!(
            verify_sni_consistency("api.anthropic.com", 443, true, &SniInspectResult::NoSniExtension),
            Err("E_SNI_MISSING")
        );
        assert_eq!(
            verify_sni_consistency("1.1.1.1", 443, true, &SniInspectResult::NoSniExtension),
            Ok(None)
        );
    }

    #[test]
    fn tls_sni_parser_rejects_duplicate_sni_extension_and_duplicate_hostname() {
        let make_sni_ext = |name: &str| {
            let nb = name.as_bytes();
            let list_len = 1 + 2 + nb.len();
            let mut ext = Vec::new();
            ext.extend_from_slice(&0x0000u16.to_be_bytes());
            ext.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
            ext.extend_from_slice(&(list_len as u16).to_be_bytes());
            ext.push(0x00);
            ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
            ext.extend_from_slice(nb);
            ext
        };
        let wrap_ext = |ext: &[u8]| {
            let mut body = Vec::new();
            body.extend_from_slice(&[0x03, 0x03]);
            body.extend_from_slice(&[0x42; 32]);
            body.push(0x00);
            body.extend_from_slice(&2u16.to_be_bytes());
            body.extend_from_slice(&[0x13, 0x01]);
            body.push(0x01);
            body.push(0x00);
            body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            body.extend_from_slice(ext);
            let mut hs = vec![0x01];
            let len = body.len();
            hs.push(((len >> 16) & 0xff) as u8);
            hs.push(((len >> 8) & 0xff) as u8);
            hs.push((len & 0xff) as u8);
            hs.extend_from_slice(&body);
            wrap_tls_records(&hs, hs.len())
        };

        // Duplicate 0x0000 server_name extensions
        let mut dup_ext = make_sni_ext("api.anthropic.com");
        dup_ext.extend_from_slice(&make_sni_ext("evil.example.com"));
        assert_eq!(
            parse_tls_client_hello_sni(&wrap_ext(&dup_ext)),
            SniInspectResult::MalformedTls
        );

        // Single 0x0000 extension with two host_name entries
        let n1 = b"api.anthropic.com";
        let n2 = b"evil.example.com";
        let list_len = (3 + n1.len()) + (3 + n2.len());
        let mut two_hosts = Vec::new();
        two_hosts.extend_from_slice(&0x0000u16.to_be_bytes());
        two_hosts.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
        two_hosts.extend_from_slice(&(list_len as u16).to_be_bytes());
        two_hosts.push(0x00);
        two_hosts.extend_from_slice(&(n1.len() as u16).to_be_bytes());
        two_hosts.extend_from_slice(n1);
        two_hosts.push(0x00);
        two_hosts.extend_from_slice(&(n2.len() as u16).to_be_bytes());
        two_hosts.extend_from_slice(n2);
        assert_eq!(
            parse_tls_client_hello_sni(&wrap_ext(&two_hosts)),
            SniInspectResult::MalformedTls
        );
    }

    #[test]
    fn classify_app_tag_anti_spoofing_and_claude_code_precedence() {
        // Ad-hoc spoofed signing_id in /tmp must NOT impersonate ClaudeDesktop!
        assert_eq!(
            classify_app_tag(
                true,
                CS_VALID | CS_ADHOC,
                "",
                "com.anthropic.claudefordesktop",
                "/tmp/Claude.app/Contents/MacOS/evil"
            ),
            AppTag::ProtectedOther
        );
        // Real Anthropic-signed Claude Code inside Claude.app MUST be ClaudeCode (never ClaudeDesktop)!
        assert_eq!(
            classify_app_tag(
                true,
                CS_VALID,
                TEAM_ANTHROPIC,
                "com.anthropic.claude-code",
                "/Applications/Claude.app/Contents/Helpers/claude-code"
            ),
            AppTag::ClaudeCode
        );
        // Real Anthropic-signed Claude Desktop
        assert_eq!(
            classify_app_tag(
                true,
                CS_VALID,
                TEAM_ANTHROPIC,
                "com.anthropic.claudefordesktop",
                "/Applications/Claude.app/Contents/MacOS/Claude"
            ),
            AppTag::ClaudeDesktop
        );
        // Real Google-signed Chrome
        assert_eq!(
            classify_app_tag(
                true,
                CS_VALID,
                TEAM_GOOGLE,
                "com.google.Chrome",
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
            ),
            AppTag::ProtectedChrome
        );
        // Unprotected GID always Unprotected regardless of signing
        assert_eq!(
            classify_app_tag(
                false,
                CS_VALID,
                TEAM_ANTHROPIC,
                "com.anthropic.claudefordesktop",
                "/Applications/Claude.app/Contents/MacOS/Claude"
            ),
            AppTag::Unprotected
        );
    }

    #[test]
    fn traffic_policy_validation_corrupt_fail_closed_and_active_enforcement() {
        // Pattern validation: reject "*..", leading/consecutive dots, duplicate ids, oversized notes; allow '_' and IPv6.
        assert!(TrafficRule {
            id: "bad1".into(),
            pattern: "*..".into(),
            action: RuleAction::Deny,
            app_scope: None,
            builtin: false,
            note: None,
        }
        .validate()
        .is_err());
        assert!(TrafficRule {
            id: "bad2".into(),
            pattern: "a..b.com".into(),
            action: RuleAction::Deny,
            app_scope: None,
            builtin: false,
            note: None,
        }
        .validate()
        .is_err());
        assert!(TrafficRule {
            id: "ok-underscore".into(),
            pattern: "_dmarc.example.com".into(),
            action: RuleAction::Allow,
            app_scope: None,
            builtin: false,
            note: Some("a".repeat(256)),
        }
        .validate()
        .is_ok());
        assert!(TrafficRule {
            id: "bad-note".into(),
            pattern: "example.com".into(),
            action: RuleAction::Allow,
            app_scope: None,
            builtin: false,
            note: Some("a".repeat(257)),
        }
        .validate()
        .is_err());
        // IPv6 normalization matching
        assert!(domain_matches_pattern(
            "2606:4700:4700:0:0:0:0:1111",
            "2606:4700:4700::1111"
        ));

        // Corrupt policy on disk MUST fail closed to empty AllowList (never Observe!)
        let tmp = tempfile::TempDir::new().unwrap();
        let pol_path = tmp.path().join(TRAFFIC_POLICY_FILE);
        fs::write(&pol_path, b"{corrupt json").unwrap();
        let loaded = TrafficPolicyConfig::load_or_default(&pol_path);
        assert_eq!(loaded.mode, TrafficPolicyMode::AllowList);
        assert!(loaded.rules.is_empty());

        let mon = Arc::new(TrafficMonitor::new(None, Arc::new(NoopClientAttributor)));

        // Stage-1 SSRF still blocked in Observe mode.
        assert!(matches!(
            mon.evaluate_request(None, "169.254.169.254", 80),
            InterceptDecision::Deny {
                verdict: FlowVerdict::BlockedSsrf,
                ..
            }
        ));

        // Register active flows for different apps + verify RAII guard & enforce_policy_on_active_flows!
        let cc_owner = ClientOwnerInfo {
            pid: 100,
            uid: 501,
            gid: 60501,
            is_protected_gid: true,
            birth_us: 1,
            cs_flags: CS_VALID,
            team_id: TEAM_ANTHROPIC.into(),
            signing_id: "com.anthropic.claude-code".into(),
            exe_path: "/opt/homebrew/bin/claude".into(),
            exe_name: "claude".into(),
            app_tag: AppTag::ClaudeCode,
        };
        let cd_owner = ClientOwnerInfo {
            pid: 101,
            uid: 501,
            gid: 60501,
            is_protected_gid: true,
            birth_us: 2,
            cs_flags: CS_VALID,
            team_id: TEAM_ANTHROPIC.into(),
            signing_id: "com.anthropic.claudefordesktop".into(),
            exe_path: "/Applications/Claude.app/Contents/MacOS/Claude".into(),
            exe_name: "Claude".into(),
            app_tag: AppTag::ClaudeDesktop,
        };

        let (g_cc, rx_cc) = mon.register_active_guard(
            Some(&cc_owner),
            "evil.example.com",
            443,
            None,
            "connect",
            "tokyo",
            None,
            Some(10),
        );
        let (g_cd, rx_cd) = mon.register_active_guard(
            Some(&cd_owner),
            "api.anthropic.com",
            443,
            None,
            "connect",
            "tokyo",
            None,
            Some(10),
        );

        // Switch to AllowList -> enforce_policy_on_active_flows kills evil.example.com but keeps api.anthropic.com!
        let mut cfg = TrafficPolicyConfig::default();
        cfg.mode = TrafficPolicyMode::AllowList;
        mon.set_policy(cfg).unwrap();
        assert_eq!(mon.enforce_policy_on_active_flows(), 1);
        assert!(*rx_cc.borrow());
        assert!(!*rx_cd.borrow());

        // UpstreamError must NOT inflate blocked_flows!
        let before_blocked = mon.snapshot(10).blocked_flows;
        mon.record_blocked(
            None,
            "api.anthropic.com",
            443,
            None,
            "connect",
            "tokyo",
            FlowVerdict::UpstreamError,
            "connect timeout",
            None,
        );
        assert_eq!(mon.snapshot(10).blocked_flows, before_blocked);

        // Dropping ActiveFlowGuard cleanly finishes the active flow!
        drop(g_cc);
        drop(g_cd);
        assert_eq!(mon.snapshot(10).active_count, 0);
    }

    #[test]
    fn location_telemetry_stage_2_5_blocks_in_all_modes_and_tracks_totals() {
        let mon = Arc::new(TrafficMonitor::new(None, Arc::new(NoopClientAttributor)));

        // Legacy 0.7.0 JSON without anti_location_level must deserialize cleanly!
        let legacy: TrafficPolicyConfig =
            serde_json::from_str(r#"{"mode":"observe","rules":[]}"#).unwrap();
        assert_eq!(legacy.anti_location_level, AntiLocationLevel::Standard);

        // Even in Observe mode, Stage 2.5 blocks GLS / Apple / China geo SDK / STUN before dial.
        let decision = mon.evaluate_request(None, "locationreporting-pa.googleapis.com", 443);
        match decision {
            InterceptDecision::Deny {
                verdict, reason, ..
            } => {
                assert_eq!(verdict, FlowVerdict::BlockedLocationTelemetry);
                assert!(reason.contains(E_LOCATION_TELEMETRY_BLOCKED));
            }
            other => panic!("expected location telemetry block, got {other:?}"),
        }
        assert!(matches!(
            mon.evaluate_request(None, "gs-loc.apple.com", 443),
            InterceptDecision::Deny {
                verdict: FlowVerdict::BlockedLocationTelemetry,
                ..
            }
        ));
        assert!(matches!(
            mon.evaluate_request(None, "loc.map.baidu.com", 443),
            InterceptDecision::Deny {
                verdict: FlowVerdict::BlockedLocationTelemetry,
                ..
            }
        ));
        assert!(matches!(
            mon.evaluate_request(None, "relay.example.net", 3478),
            InterceptDecision::Deny {
                verdict: FlowVerdict::BlockedLocationTelemetry,
                ..
            }
        ));
        assert_eq!(mon.location_telemetry_blocked_total(), 4);

        // Business/AI domains remain allowed.
        assert!(matches!(
            mon.evaluate_request(None, "api.anthropic.com", 443),
            InterceptDecision::Allow { .. }
        ));
        assert!(matches!(
            mon.evaluate_request(None, "generativelanguage.googleapis.com", 443),
            InterceptDecision::Allow { .. }
        ));
        // maps.googleapis.com allowed in Standard, blocked in Paranoid.
        assert!(matches!(
            mon.evaluate_request(None, "maps.googleapis.com", 443),
            InterceptDecision::Allow { .. }
        ));
        assert_eq!(
            mon.set_anti_location_level(AntiLocationLevel::Paranoid)
                .unwrap(),
            AntiLocationLevel::Paranoid
        );
        assert!(matches!(
            mon.evaluate_request(None, "maps.googleapis.com", 443),
            InterceptDecision::Deny {
                verdict: FlowVerdict::BlockedLocationTelemetry,
                ..
            }
        ));
        assert_eq!(mon.location_telemetry_blocked_total(), 5);

        // Upgrading from Off -> Standard kills active location telemetry flow cleanly.
        mon.set_anti_location_level(AntiLocationLevel::Off).unwrap();
        let (g_loc, rx_loc) = mon.register_active_guard(
            None,
            "gs-loc.apple.com",
            443,
            None,
            "connect",
            "exit",
            None,
            None,
        );
        let (g_ok, rx_ok) = mon.register_active_guard(
            None,
            "api.anthropic.com",
            443,
            None,
            "connect",
            "exit",
            None,
            None,
        );
        mon.set_anti_location_level(AntiLocationLevel::Standard)
            .unwrap();
        assert!(*rx_loc.borrow());
        assert!(!*rx_ok.borrow());
        assert_eq!(mon.location_telemetry_blocked_total(), 6);
        let status = mon.anti_location_status();
        assert_eq!(status["blocked_total"], 6);
        assert_eq!(status["level"], "standard");
        assert_eq!(status["zero_mitm_verified"], true);
        drop(g_loc);
        drop(g_ok);

        // apply_policy_pack_json switches policy atomically and validates strictly.
        let pack_json = serde_json::json!({
            "mode": "allow_list",
            "require_sni_match": true,
            "strict_protected_inbound": false,
            "anti_location_level": "paranoid",
            "rules": [
                {
                    "id": "ec-amazon",
                    "pattern": "*.amazon.com",
                    "action": "allow",
                    "builtin": true,
                    "note": "Amazon US"
                }
            ]
        });
        let applied = mon.apply_policy_pack_json(&pack_json).unwrap();
        assert_eq!(applied.mode, TrafficPolicyMode::AllowList);
        assert_eq!(applied.anti_location_level, AntiLocationLevel::Paranoid);
        assert!(matches!(
            mon.evaluate_request(None, "sellercentral.amazon.com", 443),
            InterceptDecision::Allow { .. }
        ));
        assert!(matches!(
            mon.evaluate_request(None, "evil.example.com", 443),
            InterceptDecision::Deny {
                verdict: FlowVerdict::BlockedPolicy,
                ..
            }
        ));
    }
}

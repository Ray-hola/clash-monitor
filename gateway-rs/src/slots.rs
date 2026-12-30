//! Multi-slot isolated concurrent proxy manager (`1..=32` slots) for Clash Monitor (`cm-core` v2).
//!
//! Architectural & security invariants:
//! - Manages up to [`MAX_SLOTS`] (`32`) strictly isolated proxy slots persisted
//!   atomically (`0o600`, `O_CREAT|O_EXCL|O_NOFOLLOW` temp file + `sync_all` +
//!   `rename`, symlink refusal on both load and save) at
//!   `<support_dir>/managed/slots.json`.
//! - Each slot owns an independent `127.0.0.1:<port>` loopback listener,
//!   independent [`crate::gate::Gate`], independent [`crate::intercept::TrafficMonitor`],
//!   independent revocation epoch, independent outbound driver binding, and
//!   per-slot volatile-zeroized [`SlotCredential`].
//! - Revoking or stopping Slot B immediately triggers Slot B's [`Gate::block`]
//!   / `on_gate_revoked` and drops all active Slot B connections while leaving
//!   Slot A 100% live and unaffected.
//! - Zero secrets in [`SlotSummary`], [`BrowserIntegrationBundle`], `Debug`,
//!   `Display`, logs, or HTTP `407` responses.
//! - Constant-time credential verification (`ct_eq_slices`) for both HTTP Basic
//!   Auth (`Proxy-Authorization`) and SOCKS5 RFC 1929 (`0x02`), strictly reusing
//!   [`crate::layer2`] HTTP `CONNECT` parsing and SSRF target validation with
//!   zero local DNS (`ATYP=0x03`).
//! - Zero MITM / zero self-signed CA; optional Stage-4 zero-MITM TLS SNI
//!   consistency verification on HTTPS port `443` before upstream dial.

use crate::clock::{Clock, SystemMonotonicClock};
use crate::gate::{
    Direction, FencedShutdownOutcome, FencedWriteOutcome, Gate, GateConfig, PumpBuffer, PumpState,
    WatchState,
};
use crate::intercept::{
    parse_tls_client_hello_sni, verify_sni_consistency, FlowVerdict, InterceptDecision,
    NoopClientAttributor, SniInspectResult, TrafficMonitor, MAX_SNI_PEEK_BYTES,
};
use crate::ipc::{ct_eq_slices, SessionSecret, MAX_SECRET_LEN};
use crate::layer2::{
    parse_connect_request, validate_target_addr, Layer2Error, ParseConnectOutcome, TargetAddr,
    TargetHost, UpstreamMode, HTTP_200_ESTABLISHED, HTTP_405_RESPONSE, MAX_CONNECT_HEADERS,
    MAX_CONNECT_HEADER_BYTES, SOCKS5_ATYP_DOMAIN, SOCKS5_ATYP_IPV4, SOCKS5_ATYP_IPV6,
    SOCKS5_AUTH_NONE, SOCKS5_AUTH_NO_ACCEPTABLE, SOCKS5_AUTH_STATUS_OK, SOCKS5_AUTH_USERPASS,
    SOCKS5_CMD_CONNECT, SOCKS5_REP_ATYP_NOT_SUPPORTED, SOCKS5_REP_COMMAND_NOT_SUPPORTED,
    SOCKS5_REP_GENERAL_FAILURE, SOCKS5_REP_NOT_ALLOWED, SOCKS5_REP_SUCCEEDED,
    SOCKS5_USERPASS_VERSION, SOCKS5_VERSION,
};
use crate::os_isolation::{
    default_os_isolation_backend, validate_slot_id_slug, validate_slot_listen_port,
    OsIsolationBackend,
};
use crate::outbound::{OutboundDriver, OutboundStream};
use crate::types::NS_PER_SEC;
use base64::Engine as _;
pub use cm_proto::policy::{AntiLocationLevel, EgressPinPolicy, IpHealthState, SlotTier};
use cm_proto::ssrf::{validate_target_with_opts, ValidatedTarget};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{compiler_fence, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Hard upper bound on concurrent isolated slots managed by [`SlotManager`].
pub const MAX_SLOTS: usize = 32;

/// Filename persisted inside `<support_dir>/managed/`.
pub const SLOTS_FILE: &str = "slots.json";

/// Maximum serialized `slots.json` file size (`256 KiB`).
pub const MAX_SLOTS_FILE_BYTES: usize = 256 * 1024;

/// Maximum UTF-8 byte length of a slot display name.
pub const MAX_SLOT_NAME_BYTES: usize = 128;

/// Maximum UTF-8 byte length of optional identifier/hint fields.
const MAX_SLOT_HINT_BYTES: usize = 64;

/// Client-side proxy handshake timeout (`5s`).
pub const SLOT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Outbound driver dial timeout (`10s`).
pub const SLOT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Default standalone lease horizon (365 days in monotonic ns) when a slot is
/// started without an external short-lease controller. Callers (e.g. `service.rs`)
/// may tighten or renew this at any time via [`SlotManager::permit_slot_lease`].
const DEFAULT_STANDALONE_LEASE_NS: u64 = 365 * 86_400 * NS_PER_SEC;

/// Current on-disk schema version for `slots.json`.
const SLOTS_SCHEMA_VERSION: u32 = 1;

/// Static HTTP `407 Proxy Authentication Required` response for per-slot
/// loopback client auth failures. NEVER echoes any username or password.
const HTTP_407_SLOT_AUTH_REQUIRED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"cm-slot\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

const HTTP_400_BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

const HTTP_403_FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

const HTTP_431_TOO_LARGE: &[u8] =
    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

const HTTP_502_BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

static SLOTS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 1. Volatile Zeroization & Redacted Per-Slot Credentials
// ---------------------------------------------------------------------------

#[inline(never)]
fn volatile_zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed `&mut u8`.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn volatile_zeroize_vec(vec: &mut Vec<u8>) {
    let cap = vec.capacity();
    if cap > 0 {
        let ptr = vec.as_mut_ptr();
        for i in 0..cap {
            // SAFETY: `0..cap` lies strictly inside `vec`'s owned allocation of `u8`.
            unsafe {
                std::ptr::write_volatile(ptr.add(i), 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
    vec.clear();
}

#[inline(never)]
fn volatile_zeroize_string(s: &mut String) {
    // SAFETY: `volatile_zeroize_vec` zeroes `0..capacity` and clears length to 0,
    // which is valid UTF-8.
    let vec = unsafe { s.as_mut_vec() };
    volatile_zeroize_vec(vec);
}

/// Owned byte buffer zeroized via volatile writes on `Drop`.
struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    fn new(v: Vec<u8>) -> Self {
        Self(v)
    }

    fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        volatile_zeroize_vec(&mut self.0);
    }
}

/// Per-slot HTTP Basic / SOCKS5 RFC 1929 proxy credential.
///
/// Security invariants:
/// - Both [`fmt::Debug`] and [`fmt::Display`] emit `[REDACTED]` with zero
///   username, password, or length leakage.
/// - Does NOT implement `Serialize` so it can never enter [`SlotSummary`],
///   [`BrowserIntegrationBundle`], logs, or RPC status broadcasts.
/// - All comparisons (`ct_eq`, `verify_user_pass`, `verify_basic_auth_header`)
///   execute in constant time via `ct_eq_slices`.
/// - Volatile `write_volatile` zeroization on [`Drop`].
pub struct SlotCredential {
    username: String,
    password: SessionSecret,
}

impl SlotCredential {
    /// Validate and construct a [`SlotCredential`].
    pub fn new(username: impl Into<String>, password: impl Into<Vec<u8>>) -> Result<Self, String> {
        let mut username = username.into();
        let mut raw_pw = password.into();

        if username.is_empty() || username.len() > MAX_SECRET_LEN {
            volatile_zeroize_string(&mut username);
            volatile_zeroize_vec(&mut raw_pw);
            return Err("slot credential username length must be 1..=255 bytes".to_string());
        }
        if username
            .as_bytes()
            .iter()
            .any(|&b| b < 0x20 || b == 0x7f || b == b':')
        {
            volatile_zeroize_string(&mut username);
            volatile_zeroize_vec(&mut raw_pw);
            return Err(
                "slot credential username contains forbidden control char or ':'".to_string(),
            );
        }

        let secret = match SessionSecret::new(raw_pw) {
            Ok(s) => s,
            Err(e) => {
                volatile_zeroize_string(&mut username);
                return Err(format!("invalid slot credential password: {e}"));
            }
        };

        Ok(Self {
            username,
            password: secret,
        })
    }

    /// Generate a fresh per-slot CSPRNG credential (`slot_<slot_id>` + 256-bit
    /// hex password from `/dev/urandom`).
    pub fn generate(slot_id: &str) -> Result<Self, String> {
        validate_slot_id_slug(slot_id)?;
        let username = format!("slot_{slot_id}");
        let secret = SessionSecret::generate()
            .map_err(|e| format!("failed to generate slot credential: {e}"))?;
        Ok(Self {
            username,
            password: secret,
        })
    }

    /// Non-secret username label (e.g., `slot_us-amazon-1`).
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Expose the redacted [`SessionSecret`] password wrapper strictly for
    /// local wire/probe authentication (e.g. passing per-slot `proxy_auth`
    /// over stdin to `cfc-checks geo-drift`). Callers MUST NEVER log, persist,
    /// or return the exposed bytes in RPC responses.
    pub fn password(&self) -> &SessionSecret {
        &self.password
    }

    /// Non-reversible domain-separated SHA-256 fingerprint of the password,
    /// safe for rotation verification and UI display.
    pub fn password_fingerprint_sha256(&self) -> String {
        self.password.fingerprint_sha256()
    }

    /// Constant-time equality comparison against another [`SlotCredential`].
    pub fn ct_eq(&self, other: &Self) -> bool {
        let user_ok = ct_eq_slices(self.username.as_bytes(), other.username.as_bytes());
        let pass_ok = self.password.ct_eq(&other.password);
        user_ok & pass_ok
    }

    /// Constant-time verification of candidate `(username, password)` bytes.
    pub fn verify_user_pass(&self, candidate_user: &[u8], candidate_pass: &[u8]) -> bool {
        let user_ok = ct_eq_slices(self.username.as_bytes(), candidate_user);
        let pass_ok = self.password.ct_eq_bytes(candidate_pass);
        user_ok & pass_ok
    }

    /// Constant-time verification of an HTTP `Proxy-Authorization` header value
    /// (`Basic <base64(username:password)>`). Decoded bytes are volatile-zeroized
    /// immediately before returning.
    pub fn verify_basic_auth_header(&self, raw_header_value: &[u8]) -> bool {
        let trimmed = trim_http_ows(raw_header_value);
        // Must start with ASCII case-insensitive "Basic" followed by at least one SP/HTAB.
        if trimmed.len() < 7 {
            return false;
        }
        if !trimmed[..5].eq_ignore_ascii_case(b"Basic") {
            return false;
        }
        if trimmed[5] != b' ' && trimmed[5] != b'\t' {
            return false;
        }
        let b64 = trim_http_ows(&trimmed[6..]);
        if b64.is_empty() || b64.len() > 1024 {
            return false;
        }
        let Ok(decoded_vec) = base64::engine::general_purpose::STANDARD.decode(b64) else {
            return false;
        };
        let decoded = ZeroizingBytes::new(decoded_vec);
        let Some(colon) = decoded.as_slice().iter().position(|&b| b == b':') else {
            return false;
        };
        let user = &decoded.as_slice()[..colon];
        let pass = &decoded.as_slice()[colon + 1..];
        self.verify_user_pass(user, pass)
    }

    /// Internal helper used ONLY by `0o600` atomic `slots.json` persistence.
    fn to_persisted(&self) -> Result<PersistedSlotCredential, String> {
        let pw_str = std::str::from_utf8(self.password.expose_bytes())
            .map_err(|_| "slot password is not valid UTF-8 for persistence".to_string())?
            .to_owned();
        Ok(PersistedSlotCredential {
            username: self.username.clone(),
            password: pw_str,
        })
    }
}

impl fmt::Debug for SlotCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SlotCredential([REDACTED])")
    }
}

impl fmt::Display for SlotCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SlotCredential {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for SlotCredential {}

impl Drop for SlotCredential {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.username);
        // `self.password` (`SessionSecret`) volatile-zeroizes itself on Drop.
    }
}

// ---------------------------------------------------------------------------
// 2. Policy & Tier Health Enforcement (Backed by `cm_proto::policy`)
// ---------------------------------------------------------------------------

/// Fail-closed tier health gate delegating eligibility to
/// [`cm_proto::policy::IpHealthState::is_eligible_for_tier`].
///
/// Guarantees that polluted, drifted, quarantined, unverified, or recovering
/// exit IPs can NEVER be bound to a [`SlotTier::HighRiskClean`] slot:
/// - [`SlotTier::HighRiskClean`]: permits ONLY [`IpHealthState::Healthy`];
///   refuses `GeoDrifted`, `Compromised`, `Quarantined`, `RecoveryPending`, and `Unverified`.
/// - [`SlotTier::Standard`]: permits `Healthy`, `Unverified`, `RecoveryPending`;
///   refuses `GeoDrifted`, `Compromised`, `Quarantined`.
/// - [`SlotTier::Quarantine`]: permits isolated diagnostic/quarantine slots.
pub fn enforce_tier_health_check(
    tier: SlotTier,
    health_state: IpHealthState,
) -> Result<(), String> {
    if health_state.is_eligible_for_tier(tier) {
        return Ok(());
    }
    Err(format!(
        "E_TIER_HEALTH_DENIED: {} slot refuses IP in state '{}' (tier eligibility check failed closed)",
        tier.as_str(),
        health_state.as_str()
    ))
}

// ---------------------------------------------------------------------------
// 3. Slot Configuration, Status, Redacted Summary & Browser Integration Bundle
// ---------------------------------------------------------------------------

fn default_policy_pack_id() -> String {
    "privacy_audit".to_string()
}

fn default_true() -> bool {
    true
}

/// Declarative configuration for one isolated proxy slot (zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotConfig {
    /// Validated lowercase slug (`[a-z0-9_-]{1,32}`).
    pub slot_id: String,
    /// Human-readable display name (e.g. `"US Amazon Store #1"`, `"Claude Pro Dev"`).
    pub name: String,
    /// Risk tier controlling IP hygiene admission.
    #[serde(default)]
    pub tier: SlotTier,
    /// Local loopback listen port (`0` = OS ephemeral `127.0.0.1:0`, or `1024..=65535`).
    #[serde(default)]
    pub listen_port: u16,
    /// Bound outbound node or multi-hop chain identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_or_chain_id: Option<String>,
    /// Policy pack template identifier (e.g. `"privacy_audit"`, `"cross_border_ecommerce"`, `"claude_ai_strict"`).
    #[serde(default = "default_policy_pack_id")]
    pub policy_pack_id: String,
    /// Optional egress pinning policy for this slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_pin: Option<EgressPinPolicy>,
    /// Anti-location-poisoning shield strictness for this slot.
    #[serde(default)]
    pub anti_location_level: AntiLocationLevel,
    /// Enforce constant-time HTTP Basic / SOCKS5 RFC 1929 auth on the slot's loopback listener.
    #[serde(default = "default_true")]
    pub require_proxy_auth: bool,
    /// Optional fingerprint browser / profile hint (`"adspower"`, `"hubstudio"`, `"bitbrowser"`, `"camoufox"`, `"chrome_isolated"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_browser_profile_hint: Option<String>,
    /// Optional OS protected GID for kernel-enforced macOS PF isolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_gid: Option<u32>,
}

impl SlotConfig {
    /// Construct a minimal validated-ready configuration with safe defaults.
    pub fn new(slot_id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            slot_id: slot_id.into(),
            name: name.into(),
            tier: SlotTier::Standard,
            listen_port: 0,
            node_or_chain_id: None,
            policy_pack_id: default_policy_pack_id(),
            egress_pin: None,
            anti_location_level: AntiLocationLevel::Standard,
            require_proxy_auth: true,
            allow_browser_profile_hint: None,
            protected_gid: None,
        }
    }

    /// Validate all fields fail-closed.
    pub fn validate(&self) -> Result<(), String> {
        validate_slot_id_slug(&self.slot_id)?;
        validate_slot_listen_port(self.listen_port)?;

        let trimmed_name = self.name.trim();
        if trimmed_name.is_empty() || self.name.len() > MAX_SLOT_NAME_BYTES {
            return Err(format!(
                "slot name must be 1..={MAX_SLOT_NAME_BYTES} non-empty bytes"
            ));
        }
        if self.name.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("slot name contains forbidden control characters".to_string());
        }

        if self.policy_pack_id.is_empty()
            || self.policy_pack_id.len() > MAX_SLOT_HINT_BYTES
            || !self
                .policy_pack_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!(
                "invalid policy_pack_id '{}': must be 1..={MAX_SLOT_HINT_BYTES} [a-zA-Z0-9_-]",
                self.policy_pack_id
            ));
        }
        if crate::policy_packs::get_policy_pack(&self.policy_pack_id).is_none() {
            return Err(format!(
                "unknown policy_pack_id '{}': refusing fail-open fallback to default Observe policy",
                self.policy_pack_id
            ));
        }

        if let Some(ref node_id) = self.node_or_chain_id {
            if node_id.trim().is_empty()
                || node_id.len() > MAX_SLOT_NAME_BYTES
                || node_id.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err("invalid node_or_chain_id".to_string());
            }
        }

        if let Some(ref hint) = self.allow_browser_profile_hint {
            if hint.is_empty()
                || hint.len() > MAX_SLOT_HINT_BYTES
                || !hint
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            {
                return Err(format!(
                    "invalid allow_browser_profile_hint '{hint}': must be lowercase [a-z0-9_-]"
                ));
            }
        }

        if let Some(ref pin) = self.egress_pin {
            pin.validate()
                .map_err(|e| format!("invalid egress_pin policy: {e}"))?;
        }

        Ok(())
    }
}

/// Live operational status of a proxy slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotStatus {
    #[default]
    Stopped,
    Running,
    Revoked,
    Error,
}

/// Zero-secret observable summary of a slot for UI, CLI, and RPC snapshots.
///
/// Security invariant: NEVER contains passwords or raw credential material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotSummary {
    pub slot_id: String,
    pub name: String,
    pub tier: SlotTier,
    pub status: SlotStatus,
    pub configured_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_or_chain_id: Option<String>,
    pub policy_pack_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_pin: Option<EgressPinPolicy>,
    pub anti_location_level: AntiLocationLevel,
    pub require_proxy_auth: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_username: Option<String>,
    pub password_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_fingerprint_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_browser_profile_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_gid: Option<u32>,
    pub revocation_epoch: u64,
    pub active_flows: usize,
    pub bytes_up: u64,
    pub bytes_down: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Setup hint for connecting a fingerprint browser or isolated Chromium profile
/// to a dedicated slot loopback endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserProfileHint {
    pub browser: String,
    pub display_name: String,
    pub proxy_protocol: String,
    pub setup_steps: Vec<String>,
    pub recommended_settings: Vec<String>,
}

/// Zero-secret browser & fingerprint-browser integration bundle returned by
/// [`SlotManager::export_browser_integration`].
///
/// Security invariant: `http_proxy_uri` and `socks5_proxy_uri` NEVER embed
/// passwords; `password_configured` indicates auth readiness while keeping the
/// default snapshot 100% secret-free.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserIntegrationBundle {
    pub slot_id: String,
    pub slot_name: String,
    pub tier: SlotTier,
    pub listen_host: String,
    pub listen_port: u16,
    pub http_proxy_uri: String,
    pub socks5_proxy_uri: String,
    pub require_proxy_auth: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_username: Option<String>,
    pub password_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_fingerprint_sha256: Option<String>,
    pub chromium_policy_json: serde_json::Value,
    pub chromium_launch_args: Vec<String>,
    pub browser_hints: Vec<BrowserProfileHint>,
    pub isolation_mode: String,
    pub isolation_boundary_note: String,
}

// ---------------------------------------------------------------------------
// 4. Atomic `0o600` Persistence (`<support_dir>/managed/slots.json`)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct PersistedSlotCredential {
    username: String,
    password: String,
}

impl Drop for PersistedSlotCredential {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.username);
        volatile_zeroize_string(&mut self.password);
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedSlotEntry {
    config: SlotConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credential: Option<PersistedSlotCredential>,
}

#[derive(Serialize, Deserialize)]
struct PersistedSlotsFile {
    version: u32,
    slots: Vec<PersistedSlotEntry>,
}

fn ensure_not_symlink(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlink at {label}: {}", path.display()));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("failed to stat {label}: {e}")),
    }
}

fn load_slots_file(path: &Path) -> Result<Vec<(SlotConfig, SlotCredential)>, String> {
    ensure_not_symlink(path, "slots.json")?;
    if let Some(parent) = path.parent() {
        ensure_not_symlink(parent, "managed dir")?;
    }

    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("failed to open slots.json (O_NOFOLLOW): {e}")),
    };

    let meta = file
        .metadata()
        .map_err(|e| format!("failed to inspect slots.json metadata: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("slots.json must be a regular file".to_string());
    }
    if meta.size() > MAX_SLOTS_FILE_BYTES as u64 {
        return Err(format!(
            "slots.json size {} exceeds max {} bytes",
            meta.size(),
            MAX_SLOTS_FILE_BYTES
        ));
    }

    let mut raw = ZeroizingBytes::with_capacity(meta.size() as usize);
    file.take((MAX_SLOTS_FILE_BYTES as u64) + 1)
        .read_to_end(raw.as_mut_vec())
        .map_err(|e| format!("failed to read slots.json: {e}"))?;
    if raw.as_slice().len() > MAX_SLOTS_FILE_BYTES {
        return Err(format!(
            "slots.json exceeds max {MAX_SLOTS_FILE_BYTES} bytes"
        ));
    }

    let persisted: PersistedSlotsFile = serde_json::from_slice(raw.as_slice())
        .map_err(|e| format!("failed to parse slots.json: {e}"))?;
    if persisted.version != SLOTS_SCHEMA_VERSION {
        return Err(format!(
            "unsupported slots.json schema version {}",
            persisted.version
        ));
    }
    if persisted.slots.len() > MAX_SLOTS {
        return Err(format!(
            "slots.json has {} slots (max {MAX_SLOTS})",
            persisted.slots.len()
        ));
    }

    let mut seen_ids = HashSet::with_capacity(persisted.slots.len());
    let mut seen_ports = HashSet::with_capacity(persisted.slots.len());
    let mut out = Vec::with_capacity(persisted.slots.len());

    for entry in persisted.slots {
        entry.config.validate()?;
        if !seen_ids.insert(entry.config.slot_id.clone()) {
            return Err(format!(
                "duplicate slot_id '{}' in slots.json",
                entry.config.slot_id
            ));
        }
        if entry.config.listen_port != 0 && !seen_ports.insert(entry.config.listen_port) {
            return Err(format!(
                "duplicate listen_port {} in slots.json",
                entry.config.listen_port
            ));
        }
        let cred = match entry.credential {
            Some(ref c) => SlotCredential::new(c.username.as_str(), c.password.as_bytes().to_vec())?,
            None => SlotCredential::generate(&entry.config.slot_id)?,
        };
        out.push((entry.config, cred));
    }

    Ok(out)
}

fn save_slots_file_atomic(path: &Path, entries: &[PersistedSlotEntry]) -> Result<(), String> {
    if entries.len() > MAX_SLOTS {
        return Err(format!(
            "cannot persist {} slots (max {MAX_SLOTS})",
            entries.len()
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| "slots.json path has no parent directory".to_string())?;
    ensure_not_symlink(parent, "managed dir")?;
    ensure_not_symlink(path, "slots.json")?;

    fs::create_dir_all(parent).map_err(|e| format!("failed to create managed dir: {e}"))?;
    let _ = fs::set_permissions(parent, Permissions::from_mode(0o700));
    ensure_not_symlink(parent, "managed dir")?;

    let wrapper = serde_json::json!({
        "version": SLOTS_SCHEMA_VERSION,
        "slots": entries,
    });
    let serialized = ZeroizingBytes::new(
        serde_json::to_vec_pretty(&wrapper)
            .map_err(|e| format!("failed to serialize slots.json: {e}"))?,
    );
    if serialized.as_slice().len() > MAX_SLOTS_FILE_BYTES {
        return Err(format!(
            "serialized slots.json {} bytes exceeds max {MAX_SLOTS_FILE_BYTES} bytes",
            serialized.as_slice().len()
        ));
    }

    let seq = SLOTS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{SLOTS_FILE}.tmp.{}.{}.{}",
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
        .map_err(|e| format!("failed to create atomic temp file: {e}"))?;

    let write_res = f
        .write_all(serialized.as_slice())
        .and_then(|_| f.sync_all())
        .and_then(|_| fs::set_permissions(&tmp, Permissions::from_mode(0o600)));
    drop(f);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write slots.json temp file: {e}"));
    }

    // Re-check target symlink right before rename.
    if let Err(e) = ensure_not_symlink(path, "slots.json") {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to rename slots.json atomically: {e}"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. Runtime Slot Handle & Multi-Slot Manager
// ---------------------------------------------------------------------------

/// Runtime state and isolated control primitives for a single proxy slot.
pub struct SlotHandle {
    config: SlotConfig,
    credential: Arc<SlotCredential>,
    gate: Arc<Gate>,
    traffic_monitor: Arc<TrafficMonitor>,
    driver: Option<Arc<dyn OutboundDriver>>,
    revocation_epoch: Arc<AtomicU64>,
    active_flows: Arc<AtomicUsize>,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
    stop_tx: Option<watch::Sender<bool>>,
    listener_task: Option<tokio::task::JoinHandle<()>>,
    bound_addr: Option<SocketAddr>,
    status: SlotStatus,
    last_error: Option<String>,
}

impl fmt::Debug for SlotHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotHandle")
            .field("slot_id", &self.config.slot_id)
            .field("tier", &self.config.tier)
            .field("status", &self.status)
            .field("bound_addr", &self.bound_addr)
            .field("credential", &self.credential)
            .field("revocation_epoch", &self.revocation_epoch.load(Ordering::Acquire))
            .field("active_flows", &self.active_flows.load(Ordering::Acquire))
            .finish()
    }
}

impl SlotHandle {
    fn new(config: SlotConfig, credential: SlotCredential, clock: Arc<dyn Clock>) -> Self {
        let traffic_monitor = Arc::new(TrafficMonitor::new(
            None,
            Arc::new(NoopClientAttributor),
        ));
        let gate = Gate::new(
            GateConfig::new(UpstreamMode::ManagedUnconfigured)
                .with_clock(clock)
                .with_traffic_monitor(Arc::clone(&traffic_monitor)),
        );
        Self {
            config,
            credential: Arc::new(credential),
            gate,
            traffic_monitor,
            driver: None,
            revocation_epoch: Arc::new(AtomicU64::new(0)),
            active_flows: Arc::new(AtomicUsize::new(0)),
            bytes_up: Arc::new(AtomicU64::new(0)),
            bytes_down: Arc::new(AtomicU64::new(0)),
            stop_tx: None,
            listener_task: None,
            bound_addr: None,
            status: SlotStatus::Stopped,
            last_error: None,
        }
    }

    /// Build a zero-secret [`SlotSummary`] for this slot.
    pub fn summary(&self) -> SlotSummary {
        SlotSummary {
            slot_id: self.config.slot_id.clone(),
            name: self.config.name.clone(),
            tier: self.config.tier,
            status: self.status,
            configured_port: self.config.listen_port,
            bound_addr: self.bound_addr.map(|a| a.to_string()),
            node_or_chain_id: self.config.node_or_chain_id.clone(),
            policy_pack_id: self.config.policy_pack_id.clone(),
            egress_pin: self.config.egress_pin.clone(),
            anti_location_level: self.config.anti_location_level,
            require_proxy_auth: self.config.require_proxy_auth,
            auth_username: if self.config.require_proxy_auth {
                Some(self.credential.username().to_string())
            } else {
                None
            },
            password_configured: true,
            password_fingerprint_sha256: Some(self.credential.password_fingerprint_sha256()),
            allow_browser_profile_hint: self.config.allow_browser_profile_hint.clone(),
            protected_gid: self.config.protected_gid,
            revocation_epoch: self.revocation_epoch.load(Ordering::Acquire),
            active_flows: self.active_flows.load(Ordering::Acquire),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            last_error: self.last_error.clone(),
        }
    }

    fn teardown_runtime(&mut self, reason: &str, new_status: SlotStatus) {
        self.revocation_epoch.fetch_add(1, Ordering::AcqRel);
        if let Some(stop_tx) = self.stop_tx.take() {
            let _ = stop_tx.send(true);
        }
        // Trigger Gate linearizable revocation (also invokes `driver.on_gate_revoked`).
        match new_status {
            SlotStatus::Revoked => {
                let _ = self.gate.block(reason);
                // Ensure bound driver receives `on_gate_revoked` even if gate had no direct driver installed.
                if let Some(ref drv) = self.driver {
                    if self.gate.snapshot_fence().upstream.mode.direct_driver().is_none() {
                        drv.on_gate_revoked(reason);
                    }
                }
            }
            _ => {
                let _ = self.gate.close(reason);
            }
        }
        if let Some(task) = self.listener_task.take() {
            task.abort();
        }
        self.bound_addr = None;
        self.driver = None;
        self.status = new_status;
        self.last_error = if matches!(new_status, SlotStatus::Revoked | SlotStatus::Error) {
            Some(reason.to_string())
        } else {
            None
        };
    }
}

/// Manages `1..=32` isolated concurrent proxy slots with atomic `0o600`
/// persistence, port collision checks, tier health enforcement, and per-slot
/// revocation isolation.
pub struct SlotManager {
    slots: StdMutex<BTreeMap<String, SlotHandle>>,
    slots_path: Option<PathBuf>,
    os_isolation: Arc<dyn OsIsolationBackend>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for SlotManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.slots.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("SlotManager")
            .field("slot_count", &count)
            .field("slots_path", &self.slots_path)
            .field("isolation_mode", &self.os_isolation.isolation_mode_label())
            .finish()
    }
}

impl SlotManager {
    /// Open or initialize a persistent [`SlotManager`] backed by
    /// `<support_dir>/managed/slots.json`.
    pub fn open(
        support_dir: Option<&Path>,
        os_isolation: Arc<dyn OsIsolationBackend>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, String> {
        let slots_path = support_dir.map(|d| d.join("managed").join(SLOTS_FILE));
        let mut map = BTreeMap::new();
        if let Some(ref path) = slots_path {
            let loaded = load_slots_file(path)?;
            for (cfg, cred) in loaded {
                let slot_id = cfg.slot_id.clone();
                map.insert(slot_id, SlotHandle::new(cfg, cred, Arc::clone(&clock)));
            }
        }
        Ok(Self {
            slots: StdMutex::new(map),
            slots_path,
            os_isolation,
            clock,
        })
    }

    /// Construct a default in-memory or disk-backed manager using the host's
    /// default [`OsIsolationBackend`] and [`SystemMonotonicClock`].
    pub fn new(support_dir: Option<&Path>) -> Result<Self, String> {
        Self::open(
            support_dir,
            default_os_isolation_backend(),
            Arc::new(SystemMonotonicClock::new()),
        )
    }

    /// Access the configured OS isolation backend descriptor.
    pub fn os_isolation(&self) -> &Arc<dyn OsIsolationBackend> {
        &self.os_isolation
    }

    /// Create and persist a new isolated slot (`1..=MAX_SLOTS`), rejecting
    /// invalid slugs, port collisions, and exceeding [`MAX_SLOTS`].
    ///
    /// If `credential` is `None`, a fresh CSPRNG [`SlotCredential`] is generated.
    pub fn create_slot(
        &self,
        config: SlotConfig,
        credential: Option<SlotCredential>,
    ) -> Result<SlotSummary, String> {
        config.validate()?;
        self.os_isolation.validate_slot_binding(
            &config.slot_id,
            config.listen_port,
            config.protected_gid,
        )?;

        let cred = match credential {
            Some(c) => c,
            None => SlotCredential::generate(&config.slot_id)?,
        };

        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_SLOTS {
            return Err(format!("maximum slot cap reached ({MAX_SLOTS})"));
        }
        if guard.contains_key(&config.slot_id) {
            return Err(format!("slot '{}' already exists", config.slot_id));
        }
        check_port_collision_locked(&guard, None, config.listen_port)?;

        let slot_id = config.slot_id.clone();
        let handle = SlotHandle::new(config, cred, Arc::clone(&self.clock));
        let summary = handle.summary();
        guard.insert(slot_id.clone(), handle);

        if let Err(e) = self.persist_locked(&guard) {
            guard.remove(&slot_id);
            return Err(e);
        }
        Ok(summary)
    }

    /// Update a stopped slot's configuration (fails closed if the slot is
    /// currently running, or on port collision / invalid config).
    pub fn update_slot_config(&self, config: SlotConfig) -> Result<SlotSummary, String> {
        config.validate()?;
        self.os_isolation.validate_slot_binding(
            &config.slot_id,
            config.listen_port,
            config.protected_gid,
        )?;

        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        check_port_collision_locked(&guard, Some(&config.slot_id), config.listen_port)?;

        let slot = guard
            .get_mut(&config.slot_id)
            .ok_or_else(|| format!("slot '{}' not found", config.slot_id))?;
        if slot.status == SlotStatus::Running {
            return Err(format!(
                "slot '{}' is currently running; stop or revoke it before mutating config",
                config.slot_id
            ));
        }

        let old_cfg = std::mem::replace(&mut slot.config, config);
        let summary = slot.summary();
        if let Err(e) = self.persist_locked(&guard) {
            if let Some(s) = guard.get_mut(&old_cfg.slot_id) {
                s.config = old_cfg;
            }
            return Err(e);
        }
        Ok(summary)
    }

    /// Rotate a slot's per-slot proxy credential with a fresh CSPRNG secret.
    /// If the slot is running, revokes it fail-closed so stale connections
    /// cannot survive credential rotation.
    pub fn rotate_slot_credential(&self, slot_id: &str) -> Result<SlotSummary, String> {
        let new_cred = SlotCredential::generate(slot_id)?;
        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let slot = guard
            .get_mut(slot_id)
            .ok_or_else(|| format!("slot '{slot_id}' not found"))?;
        if slot.status == SlotStatus::Running {
            slot.teardown_runtime("slot credential rotated", SlotStatus::Revoked);
        }
        let old_cred = std::mem::replace(&mut slot.credential, Arc::new(new_cred));
        let summary = slot.summary();
        if let Err(e) = self.persist_locked(&guard) {
            if let Some(s) = guard.get_mut(slot_id) {
                s.credential = old_cred;
            }
            return Err(e);
        }
        Ok(summary)
    }

    /// Start an isolated slot listener on `127.0.0.1:<listen_port>` bound to
    /// `driver`, enforcing [`enforce_tier_health_check`] and
    /// [`OsIsolationBackend::validate_slot_binding`] fail-closed before bind.
    ///
    /// Security invariant (TOCTOU-free commit):
    /// - Snapshots `start_epoch = slot.revocation_epoch.load(Ordering::Acquire)`,
    ///   `cfg`, and `cred` under `self.slots` before binding.
    /// - NEVER permits the new [`Gate`] or spawns `run_slot_accept_loop` until
    ///   Phase 4 re-acquires `self.slots` and verifies the slot was neither
    ///   started concurrently, revoked/stopped (`revocation_epoch != start_epoch`),
    ///   reconfigured (`slot.config != cfg`), nor credential-rotated
    ///   (`!Arc::ptr_eq(&slot.credential, &cred)`).
    pub async fn start_slot(
        &self,
        slot_id: &str,
        driver: Arc<dyn OutboundDriver>,
        ip_health_state: IpHealthState,
    ) -> Result<SlotSummary, String> {
        self.start_slot_inner(slot_id, driver, ip_health_state, || {})
            .await
    }

    async fn start_slot_inner<F>(
        &self,
        slot_id: &str,
        driver: Arc<dyn OutboundDriver>,
        ip_health_state: IpHealthState,
        on_pre_commit: F,
    ) -> Result<SlotSummary, String>
    where
        F: FnOnce(),
    {
        // Phase 1: Validate tier health, OS isolation, and port collisions before binding,
        // and snapshot the exact revocation epoch, config, and credential pointer.
        let (
            cfg,
            cred,
            traffic_monitor,
            start_epoch,
            active_flows,
            bytes_up,
            bytes_down,
        ) = {
            let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            let slot = guard
                .get(slot_id)
                .ok_or_else(|| format!("slot '{slot_id}' not found"))?;
            if slot.status == SlotStatus::Running {
                return Err(format!("slot '{slot_id}' is already running"));
            }
            enforce_tier_health_check(slot.config.tier, ip_health_state)?;
            self.os_isolation.validate_slot_binding(
                &slot.config.slot_id,
                slot.config.listen_port,
                slot.config.protected_gid,
            )?;
            check_port_collision_locked(&guard, Some(slot_id), slot.config.listen_port)?;
            (
                slot.config.clone(),
                Arc::clone(&slot.credential),
                Arc::clone(&slot.traffic_monitor),
                slot.revocation_epoch.load(Ordering::Acquire),
                Arc::clone(&slot.active_flows),
                Arc::clone(&slot.bytes_up),
                Arc::clone(&slot.bytes_down),
            )
        };

        // Phase 2: Bind strictly on 127.0.0.1:<listen_port> (never 0.0.0.0!).
        let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, cfg.listen_port));
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("failed to bind slot '{slot_id}' on {bind_addr}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("failed to inspect bound addr for slot '{slot_id}': {e}"))?;

        // Test seam (no-op in production) to deterministically inject concurrent
        // revoke/rotate/update operations between bind and Phase 4 commit.
        on_pre_commit();

        // Phase 3: Build an independent Gate (starts Blocked; NOT permitted or
        // accepting connections yet until Phase 4 succeeds under lock!).
        let gate = Gate::new(
            GateConfig::new(UpstreamMode::DirectOutbound(Arc::clone(&driver)))
                .with_clock(Arc::clone(&self.clock))
                .with_traffic_monitor(Arc::clone(&traffic_monitor)),
        );

        // Phase 4: Re-verify ALL invariants under lock BEFORE permitting Gate or
        // spawning the accept loop. Fail closed on ANY concurrent mutation!
        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = check_port_collision_locked(&guard, Some(slot_id), local_addr.port()) {
            let _ = gate.close("port collision during startup");
            drop(listener);
            return Err(e);
        }

        let Some(slot) = guard.get_mut(slot_id) else {
            let _ = gate.close("slot removed during startup");
            drop(listener);
            return Err(format!("slot '{slot_id}' was removed during startup"));
        };
        if slot.status == SlotStatus::Running {
            let _ = gate.close("concurrent startup conflict");
            drop(listener);
            return Err(format!("slot '{slot_id}' is already running"));
        }
        if slot.revocation_epoch.load(Ordering::Acquire) != start_epoch {
            let _ = gate.close("slot revoked or stopped concurrently during startup");
            drop(listener);
            return Err(format!(
                "slot '{slot_id}' was revoked or stopped concurrently during startup (fail-closed)"
            ));
        }
        if slot.config != cfg {
            let _ = gate.close("slot config modified concurrently during startup");
            drop(listener);
            return Err(format!(
                "slot '{slot_id}' configuration changed concurrently during startup (fail-closed)"
            ));
        }
        if !Arc::ptr_eq(&slot.credential, &cred) {
            let _ = gate.close("slot credential rotated concurrently during startup");
            drop(listener);
            return Err(format!(
                "slot '{slot_id}' credential rotated concurrently during startup (fail-closed)"
            ));
        }

        let valid_until_ns = self
            .clock
            .now_ns()
            .saturating_add(DEFAULT_STANDALONE_LEASE_NS);
        if !gate.permit(valid_until_ns, format!("slot '{slot_id}' started")) {
            let _ = gate.close("failed to arm Gate lease");
            drop(listener);
            return Err(format!("failed to arm Gate lease for slot '{slot_id}'"));
        }

        let (stop_tx, stop_rx) = watch::channel(false);
        let accept_ctx = SlotAcceptContext {
            slot_id: cfg.slot_id.clone(),
            require_proxy_auth: cfg.require_proxy_auth,
            credential: cred,
            gate: Arc::clone(&gate),
            traffic_monitor: Arc::clone(&traffic_monitor),
            driver: Arc::clone(&driver),
            active_flows,
            bytes_up,
            bytes_down,
            clock: Arc::clone(&self.clock),
        };
        let task = tokio::spawn(run_slot_accept_loop(listener, accept_ctx, stop_rx));

        slot.gate = gate;
        slot.driver = Some(driver);
        slot.stop_tx = Some(stop_tx);
        slot.listener_task = Some(task);
        slot.bound_addr = Some(local_addr);
        slot.status = SlotStatus::Running;
        slot.last_error = None;
        Ok(slot.summary())
    }

    /// Update/renew a running slot's monotonic [`Gate`] lease deadline.
    pub fn permit_slot_lease(
        &self,
        slot_id: &str,
        valid_until_ns: u64,
        reason: impl Into<String>,
    ) -> Result<bool, String> {
        let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let slot = guard
            .get(slot_id)
            .ok_or_else(|| format!("slot '{slot_id}' not found"))?;
        Ok(slot.gate.permit(valid_until_ns, reason))
    }

    /// Immediately revoke a single slot: blocks its independent [`Gate`],
    /// invokes its outbound driver's `on_gate_revoked`, terminates all active
    /// connections on THAT slot, and leaves all other slots 100% untouched.
    pub fn revoke_slot(&self, slot_id: &str, reason: impl Into<String>) -> Result<SlotSummary, String> {
        let reason = reason.into();
        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let slot = guard
            .get_mut(slot_id)
            .ok_or_else(|| format!("slot '{slot_id}' not found"))?;
        slot.teardown_runtime(&reason, SlotStatus::Revoked);
        Ok(slot.summary())
    }

    /// Cleanly stop a single slot without affecting any other slot.
    pub fn stop_slot(&self, slot_id: &str, reason: impl Into<String>) -> Result<SlotSummary, String> {
        let reason = reason.into();
        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let slot = guard
            .get_mut(slot_id)
            .ok_or_else(|| format!("slot '{slot_id}' not found"))?;
        slot.teardown_runtime(&reason, SlotStatus::Stopped);
        Ok(slot.summary())
    }

    /// Stop and permanently delete a slot from memory and `slots.json`.
    pub fn remove_slot(&self, slot_id: &str) -> Result<(), String> {
        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let mut removed = guard
            .remove(slot_id)
            .ok_or_else(|| format!("slot '{slot_id}' not found"))?;
        removed.teardown_runtime("slot removed", SlotStatus::Stopped);
        if let Err(e) = self.persist_locked(&guard) {
            guard.insert(slot_id.to_string(), removed);
            return Err(e);
        }
        Ok(())
    }

    /// Return a zero-secret summary for a single slot.
    pub fn get_slot_summary(&self, slot_id: &str) -> Option<SlotSummary> {
        let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(slot_id).map(SlotHandle::summary)
    }

    /// Return zero-secret summaries for all configured slots (sorted by `slot_id`).
    pub fn list_slots(&self) -> Vec<SlotSummary> {
        let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        guard.values().map(SlotHandle::summary).collect()
    }

    /// Access a slot's independent [`TrafficMonitor`] (e.g. for applying policy packs
    /// or inspecting per-slot flows).
    pub fn slot_traffic_monitor(&self, slot_id: &str) -> Option<Arc<TrafficMonitor>> {
        let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(slot_id)
            .map(|s| Arc::clone(&s.traffic_monitor))
    }

    /// Access a slot's independent [`Gate`].
    pub fn slot_gate(&self, slot_id: &str) -> Option<Arc<Gate>> {
        let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(slot_id).map(|s| Arc::clone(&s.gate))
    }

    /// Access a slot's redacted [`SlotCredential`] strictly for local
    /// authenticated loopback probes (never for logs, broadcasts, or RPC replies).
    pub fn slot_credential(&self, slot_id: &str) -> Option<Arc<SlotCredential>> {
        let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(slot_id).map(|s| Arc::clone(&s.credential))
    }

    /// Export a zero-secret browser & fingerprint-browser integration bundle
    /// (`AdsPower`, `HubStudio`, `BitBrowser`, `Camoufox`, isolated Chromium).
    pub fn export_browser_integration(
        &self,
        slot_id: &str,
    ) -> Result<BrowserIntegrationBundle, String> {
        let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let slot = guard
            .get(slot_id)
            .ok_or_else(|| format!("slot '{slot_id}' not found"))?;

        let port = slot
            .bound_addr
            .map(|a| a.port())
            .unwrap_or(slot.config.listen_port);
        let listen_host = "127.0.0.1".to_string();
        let http_proxy_uri = format!("http://{listen_host}:{port}");
        let socks5_proxy_uri = format!("socks5h://{listen_host}:{port}");

        let auth_username = if slot.config.require_proxy_auth {
            Some(slot.credential.username().to_string())
        } else {
            None
        };

        let chromium_policy_json = serde_json::json!({
            "DefaultGeolocationSetting": 2,
            "WebRtcIPHandlingPolicy": "disable_non_proxied_udp",
            "WebRtcUdpPortRange": "0-0",
            "NetworkPredictionOptions": 2,
            "DnsOverHttpsMode": "off",
            "BuiltInDnsClientEnabled": false,
            "ProxyMode": "fixed_servers",
            "ProxyServer": http_proxy_uri,
        });

        let chromium_launch_args = vec![
            format!("--proxy-server={http_proxy_uri}"),
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string(),
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
            "--enforce-webrtc-ip-permission-check".to_string(),
        ];

        let auth_hint = if slot.config.require_proxy_auth {
            format!(
                "Proxy auth REQUIRED: set username '{}' and retrieve this slot's secret password via local reveal/keychain (never embedded in default exports).",
                slot.credential.username()
            )
        } else {
            "Proxy auth disabled on this slot (recommended only when OS PF gid-group lockdown is active).".to_string()
        };

        let browser_hints = vec![
            BrowserProfileHint {
                browser: "adspower".to_string(),
                display_name: "AdsPower".to_string(),
                proxy_protocol: "HTTP or SOCKS5".to_string(),
                setup_steps: vec![
                    format!("Proxy Type: HTTP ({http_proxy_uri}) or SOCKS5 ({socks5_proxy_uri})"),
                    format!("Host: {listen_host}, Port: {port}"),
                    auth_hint.clone(),
                ],
                recommended_settings: vec![
                    "WebRTC: Disabled".to_string(),
                    "Geolocation: Disabled / Ask (never leak host Wi-Fi/GPS)".to_string(),
                    "Timezone & Language: Match pinned egress country".to_string(),
                ],
            },
            BrowserProfileHint {
                browser: "hubstudio".to_string(),
                display_name: "HubStudio".to_string(),
                proxy_protocol: "HTTP or SOCKS5".to_string(),
                setup_steps: vec![
                    format!("Custom Proxy -> SOCKS5 ({listen_host}:{port}) or HTTP ({listen_host}:{port})"),
                    auth_hint.clone(),
                ],
                recommended_settings: vec![
                    "WebRTC: Disabled".to_string(),
                    "Geolocation: Block".to_string(),
                    "Disable local DNS leaks (remote DNS via SOCKS5 ATYP=0x03)".to_string(),
                ],
            },
            BrowserProfileHint {
                browser: "bitbrowser".to_string(),
                display_name: "BitBrowser".to_string(),
                proxy_protocol: "HTTP or SOCKS5".to_string(),
                setup_steps: vec![
                    format!("Proxy Mode: Custom -> {listen_host}:{port} (HTTP CONNECT or SOCKS5)"),
                    auth_hint.clone(),
                ],
                recommended_settings: vec![
                    "WebRTC: Disabled".to_string(),
                    "Geolocation: Forbidden".to_string(),
                    "Bind one store/account profile per slot to prevent cross-contamination".to_string(),
                ],
            },
            BrowserProfileHint {
                browser: "camoufox".to_string(),
                display_name: "Camoufox".to_string(),
                proxy_protocol: "SOCKS5 (remote DNS)".to_string(),
                setup_steps: vec![
                    format!("Configure proxy server: {socks5_proxy_uri}"),
                    auth_hint.clone(),
                ],
                recommended_settings: vec![
                    "network.proxy.socks_remote_dns = true".to_string(),
                    "geo.enabled = false".to_string(),
                    "media.peerconnection.enabled = false".to_string(),
                ],
            },
            BrowserProfileHint {
                browser: "chrome_isolated".to_string(),
                display_name: "Isolated Chromium".to_string(),
                proxy_protocol: "HTTP CONNECT".to_string(),
                setup_steps: vec![
                    format!("Launch with dedicated --user-data-dir and --proxy-server={http_proxy_uri}"),
                    "Install chromium_policy_json into the isolated browser profile/policy store".to_string(),
                    auth_hint,
                ],
                recommended_settings: vec![
                    "DefaultGeolocationSetting = 2 (block all)".to_string(),
                    "WebRtcIPHandlingPolicy = disable_non_proxied_udp".to_string(),
                    "Host resolver rules block local DNS fallback".to_string(),
                ],
            },
        ];

        Ok(BrowserIntegrationBundle {
            slot_id: slot.config.slot_id.clone(),
            slot_name: slot.config.name.clone(),
            tier: slot.config.tier,
            listen_host,
            listen_port: port,
            http_proxy_uri,
            socks5_proxy_uri,
            require_proxy_auth: slot.config.require_proxy_auth,
            auth_username,
            password_configured: true,
            password_fingerprint_sha256: Some(slot.credential.password_fingerprint_sha256()),
            chromium_policy_json,
            chromium_launch_args,
            browser_hints,
            isolation_mode: self.os_isolation.isolation_mode_label().to_string(),
            isolation_boundary_note: self.os_isolation.describe_boundary(),
        })
    }

    fn persist_locked(&self, guard: &BTreeMap<String, SlotHandle>) -> Result<(), String> {
        let Some(ref path) = self.slots_path else {
            return Ok(());
        };
        let mut entries = Vec::with_capacity(guard.len());
        for slot in guard.values() {
            entries.push(PersistedSlotEntry {
                config: slot.config.clone(),
                credential: Some(slot.credential.to_persisted()?),
            });
        }
        save_slots_file_atomic(path, &entries)
    }
}

fn check_port_collision_locked(
    guard: &BTreeMap<String, SlotHandle>,
    ignore_slot_id: Option<&str>,
    candidate_port: u16,
) -> Result<(), String> {
    if candidate_port == 0 {
        return Ok(());
    }
    for (id, existing) in guard.iter() {
        if ignore_slot_id == Some(id.as_str()) {
            continue;
        }
        if existing.config.listen_port == candidate_port {
            return Err(format!(
                "port collision: listen_port {candidate_port} is already configured by slot '{id}'"
            ));
        }
        if let Some(bound) = existing.bound_addr {
            if bound.port() == candidate_port {
                return Err(format!(
                    "port collision: port {candidate_port} is actively bound by slot '{id}'"
                ));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. Per-Slot Independent Loopback Proxy Listener & Cancellation-Safe Pump
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SlotAcceptContext {
    slot_id: String,
    require_proxy_auth: bool,
    credential: Arc<SlotCredential>,
    gate: Arc<Gate>,
    traffic_monitor: Arc<TrafficMonitor>,
    driver: Arc<dyn OutboundDriver>,
    active_flows: Arc<AtomicUsize>,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
    clock: Arc<dyn Clock>,
}

struct ActiveFlowCountGuard(Arc<AtomicUsize>);

impl ActiveFlowCountGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

impl Drop for ActiveFlowCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn run_slot_accept_loop(
    listener: TcpListener,
    ctx: SlotAcceptContext,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut gate_watch = ctx.gate.subscribe();
    loop {
        if *stop_rx.borrow() || matches!(*gate_watch.borrow(), WatchState::Closed) {
            return;
        }
        let accepted = tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    return;
                }
                continue;
            }
            changed = gate_watch.changed() => {
                if changed.is_err()
                    || matches!(*gate_watch.borrow_and_update(), WatchState::Closed)
                {
                    return;
                }
                continue;
            }
            res = listener.accept() => res,
        };

        match accepted {
            Ok((client, _peer)) => {
                let conn_ctx = ctx.clone();
                let conn_stop = stop_rx.clone();
                tokio::spawn(async move {
                    handle_slot_connection(client, conn_ctx, conn_stop).await;
                });
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotClientProto {
    HttpConnect,
    Socks5,
}

struct ParsedSlotRequest {
    proto: SlotClientProto,
    target: TargetAddr,
    leftover: Vec<u8>,
}

fn trim_http_ows(mut slice: &[u8]) -> &[u8] {
    while let Some(&first) = slice.first() {
        if first == b' ' || first == b'\t' {
            slice = &slice[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = slice.last() {
        if last == b' ' || last == b'\t' {
            slice = &slice[..slice.len() - 1];
        } else {
            break;
        }
    }
    slice
}

/// Inspect raw HTTP `CONNECT` headers for `Proxy-Authorization` strictly BEFORE
/// `layer2::parse_connect_request` strips it. Fails closed on missing, invalid,
/// or duplicate `Proxy-Authorization` headers.
fn verify_http_connect_auth(
    header_block: &[u8],
    credential: &SlotCredential,
) -> Result<(), &'static str> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_CONNECT_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    let config = httparse::ParserConfig::default();
    match config.parse_request(&mut req, header_block) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err("malformed HTTP request during auth check"),
    }

    let mut matched_count = 0usize;
    let mut auth_valid = false;
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("proxy-authorization") {
            matched_count += 1;
            if matched_count == 1 {
                auth_valid = credential.verify_basic_auth_header(h.value);
            } else {
                // Reject duplicate Proxy-Authorization headers fail-closed.
                auth_valid = false;
            }
        }
    }

    if matched_count == 1 && auth_valid {
        Ok(())
    } else {
        Err("proxy authentication required")
    }
}

async fn write_all_bounded(stream: &mut TcpStream, data: &[u8]) {
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(data)).await;
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.flush()).await;
}

async fn parse_slot_http_connect(
    client: &mut TcpStream,
    initial: ZeroizingBytes,
    require_proxy_auth: bool,
    credential: &SlotCredential,
    deadline: tokio::time::Instant,
) -> Result<ParsedSlotRequest, ()> {
    let mut buf = initial;
    let mut scratch = [0u8; 4096];

    loop {
        // Locate header boundary (`\r\n\r\n`) within MAX_CONNECT_HEADER_BYTES.
        let header_end = buf
            .as_slice()
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|idx| idx + 4);

        if let Some(end_pos) = header_end {
            if end_pos > MAX_CONNECT_HEADER_BYTES {
                write_all_bounded(client, HTTP_431_TOO_LARGE).await;
                return Err(());
            }

            // First check method & framing; if plaintext HTTP (e.g. GET/POST), reply 405!
            // If CONNECT with auth required, check Proxy-Authorization BEFORE exposing 403 target details!
            let head_slice = &buf.as_slice()[..end_pos];
            if require_proxy_auth {
                let mut probe_headers = [httparse::EMPTY_HEADER; MAX_CONNECT_HEADERS];
                let mut probe_req = httparse::Request::new(&mut probe_headers);
                match httparse::ParserConfig::default().parse_request(&mut probe_req, head_slice) {
                    Ok(httparse::Status::Complete(_)) => {
                        if let Some(method) = probe_req.method {
                            if method != "CONNECT" {
                                write_all_bounded(client, HTTP_405_RESPONSE).await;
                                return Err(());
                            }
                        }
                    }
                    Err(httparse::Error::TooManyHeaders) => {
                        write_all_bounded(client, HTTP_431_TOO_LARGE).await;
                        return Err(());
                    }
                    _ => {
                        write_all_bounded(client, HTTP_400_BAD_REQUEST).await;
                        return Err(());
                    }
                }
                if verify_http_connect_auth(head_slice, credential).is_err() {
                    write_all_bounded(client, HTTP_407_SLOT_AUTH_REQUIRED).await;
                    return Err(());
                }
            }

            // Reuse strict `layer2::parse_connect_request` for CRLF, CONNECT-only,
            // Transfer-Encoding / Content-Length, Host consistency, Proxy-Authorization
            // stripping, and SSRF target rejection!
            match parse_connect_request(head_slice) {
                Ok(ParseConnectOutcome::Complete(parsed)) => {
                    let leftover = buf.as_slice()[parsed.header_len..].to_vec();
                    // `buf` (`ZeroizingBytes`) drops here and volatile-zeroizes raw headers!
                    return Ok(ParsedSlotRequest {
                        proto: SlotClientProto::HttpConnect,
                        target: parsed.target,
                        leftover,
                    });
                }
                Ok(ParseConnectOutcome::Partial) => {
                    write_all_bounded(client, HTTP_400_BAD_REQUEST).await;
                    return Err(());
                }
                Err(err) => {
                    if let Some(resp) = err.http_client_response() {
                        write_all_bounded(client, resp).await;
                    }
                    return Err(());
                }
            }
        }

        if buf.as_slice().len() >= MAX_CONNECT_HEADER_BYTES {
            write_all_bounded(client, HTTP_431_TOO_LARGE).await;
            return Err(());
        }

        // Run partial parse early so leading newlines / bare LF / >64 headers fail immediately.
        if let Err(err) = parse_connect_request(buf.as_slice()) {
            if let Some(resp) = err.http_client_response() {
                write_all_bounded(client, resp).await;
            }
            return Err(());
        }

        let n = match tokio::time::timeout_at(deadline, client.read(&mut scratch)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                volatile_zeroize_bytes(&mut scratch);
                return Err(());
            }
            Ok(Ok(n)) => n,
        };
        buf.as_mut_vec().extend_from_slice(&scratch[..n]);
        volatile_zeroize_bytes(&mut scratch[..n]);
    }
}

struct PrefixedSlotReader<'a> {
    prebuf: &'a [u8],
    offset: usize,
    stream: &'a mut TcpStream,
}

impl<'a> PrefixedSlotReader<'a> {
    fn new(prebuf: &'a [u8], stream: &'a mut TcpStream) -> Self {
        Self {
            prebuf,
            offset: 0,
            stream,
        }
    }

    fn remaining(&self) -> Vec<u8> {
        self.prebuf[self.offset..].to_vec()
    }

    async fn read_exact_deadline(
        &mut self,
        dst: &mut [u8],
        deadline: tokio::time::Instant,
    ) -> Result<(), ()> {
        let mut filled = 0usize;
        if self.offset < self.prebuf.len() {
            let take = (self.prebuf.len() - self.offset).min(dst.len());
            dst[..take].copy_from_slice(&self.prebuf[self.offset..self.offset + take]);
            self.offset += take;
            filled += take;
        }
        if filled < dst.len() {
            match tokio::time::timeout_at(deadline, self.stream.read_exact(&mut dst[filled..])).await
            {
                Ok(Ok(_)) => {}
                _ => return Err(()),
            }
        }
        Ok(())
    }
}

async fn write_socks5_reply(client: &mut TcpStream, rep: u8) {
    let reply = [
        SOCKS5_VERSION,
        rep,
        0x00,
        SOCKS5_ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    write_all_bounded(client, &reply).await;
}

async fn parse_slot_socks5(
    client: &mut TcpStream,
    initial: ZeroizingBytes,
    require_proxy_auth: bool,
    credential: &SlotCredential,
    deadline: tokio::time::Instant,
) -> Result<ParsedSlotRequest, ()> {
    let mut reader = PrefixedSlotReader::new(initial.as_slice(), client);

    // 1. Greeting: [VER=0x05, NMETHODS, METHODS...]
    let mut hdr = [0u8; 2];
    reader.read_exact_deadline(&mut hdr, deadline).await?;
    if hdr[0] != SOCKS5_VERSION || hdr[1] == 0 {
        return Err(());
    }
    let nmethods = hdr[1] as usize;
    let mut methods = [0u8; 255];
    reader
        .read_exact_deadline(&mut methods[..nmethods], deadline)
        .await?;
    let leftover_after_greeting = reader.remaining();
    drop(reader);

    let required_method = if require_proxy_auth {
        SOCKS5_AUTH_USERPASS
    } else {
        SOCKS5_AUTH_NONE
    };
    if !methods[..nmethods].contains(&required_method) {
        write_all_bounded(client, &[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE]).await;
        return Err(());
    }
    write_all_bounded(client, &[SOCKS5_VERSION, required_method]).await;

    // 2. Optional RFC 1929 Username/Password subnegotiation (constant-time + volatile-zeroized!).
    let leftover_after_auth = if require_proxy_auth {
        let mut reader = PrefixedSlotReader::new(&leftover_after_greeting, client);
        let mut auth_hdr = [0u8; 2];
        reader.read_exact_deadline(&mut auth_hdr, deadline).await?;
        if auth_hdr[0] != SOCKS5_USERPASS_VERSION || auth_hdr[1] == 0 {
            drop(reader);
            write_all_bounded(client, &[SOCKS5_USERPASS_VERSION, 0x01]).await;
            return Err(());
        }
        let ulen = auth_hdr[1] as usize;
        let mut uname = ZeroizingBytes::new(vec![0u8; ulen]);
        reader
            .read_exact_deadline(uname.as_mut_vec(), deadline)
            .await?;

        let mut plen_buf = [0u8; 1];
        reader.read_exact_deadline(&mut plen_buf, deadline).await?;
        if plen_buf[0] == 0 {
            drop(reader);
            write_all_bounded(client, &[SOCKS5_USERPASS_VERSION, 0x01]).await;
            return Err(());
        }
        let plen = plen_buf[0] as usize;
        let mut passwd = ZeroizingBytes::new(vec![0u8; plen]);
        reader
            .read_exact_deadline(passwd.as_mut_vec(), deadline)
            .await?;
        let rem = reader.remaining();
        drop(reader);

        let ok = credential.verify_user_pass(uname.as_slice(), passwd.as_slice());
        drop(uname);
        drop(passwd);
        if !ok {
            write_all_bounded(client, &[SOCKS5_USERPASS_VERSION, 0x01]).await;
            return Err(());
        }
        write_all_bounded(client, &[SOCKS5_USERPASS_VERSION, SOCKS5_AUTH_STATUS_OK]).await;
        rem
    } else {
        leftover_after_greeting
    };

    // 3. SOCKS5 CONNECT request: [0x05, CMD=0x01, RSV=0x00, ATYP, DST.ADDR, DST.PORT]
    let mut reader = PrefixedSlotReader::new(&leftover_after_auth, client);
    let mut req_hdr = [0u8; 4];
    reader.read_exact_deadline(&mut req_hdr, deadline).await?;
    if req_hdr[0] != SOCKS5_VERSION || req_hdr[2] != 0x00 {
        return Err(());
    }
    if req_hdr[1] != SOCKS5_CMD_CONNECT {
        drop(reader);
        write_socks5_reply(client, SOCKS5_REP_COMMAND_NOT_SUPPORTED).await;
        return Err(());
    }

    let target_res = match req_hdr[3] {
        SOCKS5_ATYP_IPV4 => {
            let mut raw = [0u8; 6];
            reader.read_exact_deadline(&mut raw, deadline).await?;
            let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
            let port = u16::from_be_bytes([raw[4], raw[5]]);
            TargetAddr::new(TargetHost::Ipv4(ip), port)
        }
        SOCKS5_ATYP_IPV6 => {
            let mut raw = [0u8; 18];
            reader.read_exact_deadline(&mut raw, deadline).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[..16]);
            let port = u16::from_be_bytes([raw[16], raw[17]]);
            TargetAddr::new(TargetHost::Ipv6(Ipv6Addr::from(octets)), port)
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len_b = [0u8; 1];
            reader.read_exact_deadline(&mut len_b, deadline).await?;
            let dlen = len_b[0] as usize;
            if dlen == 0 {
                Err(Layer2Error::InvalidTarget("empty SOCKS5 domain"))
            } else {
                let mut raw = vec![0u8; dlen + 2];
                reader.read_exact_deadline(&mut raw, deadline).await?;
                let port = u16::from_be_bytes([raw[dlen], raw[dlen + 1]]);
                match std::str::from_utf8(&raw[..dlen]) {
                    Ok(host) => TargetAddr::from_host_and_port(host, port),
                    Err(_) => Err(Layer2Error::InvalidTarget("non-UTF8 SOCKS5 domain")),
                }
            }
        }
        other => Err(Layer2Error::UnsupportedSocks5Atyp(other)),
    };
    let leftover = reader.remaining();
    drop(reader);

    match target_res {
        Ok(target) => {
            if let Err(err) = validate_target_addr(&target) {
                write_socks5_reply(client, err.socks5_client_reply_code()).await;
                return Err(());
            }
            Ok(ParsedSlotRequest {
                proto: SlotClientProto::Socks5,
                target,
                leftover,
            })
        }
        Err(err) => {
            let rep = match err {
                Layer2Error::ForbiddenTarget(_) => SOCKS5_REP_NOT_ALLOWED,
                Layer2Error::UnsupportedSocks5Atyp(_) => SOCKS5_REP_ATYP_NOT_SUPPORTED,
                _ => SOCKS5_REP_GENERAL_FAILURE,
            };
            write_socks5_reply(client, rep).await;
            Err(())
        }
    }
}

async fn wait_slot_revoked(
    conn_gen: u64,
    watch_rx: &mut watch::Receiver<WatchState>,
    stop_rx: &mut watch::Receiver<bool>,
) {
    loop {
        if *stop_rx.borrow() {
            return;
        }
        let st = *watch_rx.borrow();
        match st {
            WatchState::Permitted { generation }
            | WatchState::AuditPaused { generation, .. }
                if generation == conn_gen => {}
            _ => return,
        }
        tokio::select! {
            biased;
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    return;
                }
            }
            res = watch_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
        }
    }
}

fn target_to_validated_proto(target: &TargetAddr) -> Result<ValidatedTarget, String> {
    let host_str = match &target.host {
        TargetHost::Ipv4(ip) => ip.to_string(),
        TargetHost::Ipv6(ip) => ip.to_string(),
        TargetHost::Domain(d) => d.clone(),
    };
    validate_target_with_opts(&host_str, target.port, false).map_err(|e| e.to_string())
}

async fn write_client_established_fenced(
    gate: &Gate,
    conn_gen: u64,
    client: &TcpStream,
    proto: SlotClientProto,
    watch_rx: &mut watch::Receiver<WatchState>,
    stop_rx: &mut watch::Receiver<bool>,
) -> Result<(), ()> {
    let bytes: &[u8] = match proto {
        SlotClientProto::HttpConnect => HTTP_200_ESTABLISHED,
        SlotClientProto::Socks5 => &[
            SOCKS5_VERSION,
            SOCKS5_REP_SUCCEEDED,
            0x00,
            SOCKS5_ATYP_IPV4,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
    };
    let mut pos = 0usize;
    let deadline = tokio::time::Instant::now() + SLOT_HANDSHAKE_TIMEOUT;
    while pos < bytes.len() {
        if *stop_rx.borrow() {
            return Err(());
        }
        match gate.fenced_try_write(conn_gen, Direction::Download, client, &bytes[pos..]) {
            FencedWriteOutcome::Written(n) => pos += n,
            FencedWriteOutcome::WouldBlock => {
                tokio::select! {
                    biased;
                    () = wait_slot_revoked(conn_gen, watch_rx, stop_rx) => return Err(()),
                    res = tokio::time::timeout_at(deadline, client.writable()) => {
                        if !matches!(res, Ok(Ok(()))) {
                            return Err(());
                        }
                    }
                }
            }
            FencedWriteOutcome::AuditPaused => {
                tokio::select! {
                    biased;
                    () = wait_slot_revoked(conn_gen, watch_rx, stop_rx) => return Err(()),
                    _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                }
            }
            FencedWriteOutcome::Revoked
            | FencedWriteOutcome::Expired
            | FencedWriteOutcome::IoError(_) => return Err(()),
        }
    }
    Ok(())
}

async fn handle_slot_connection(
    mut client: TcpStream,
    ctx: SlotAcceptContext,
    mut stop_rx: watch::Receiver<bool>,
) {
    let _ = client.set_nodelay(true);
    let _active_guard = ActiveFlowCountGuard::enter(&ctx.active_flows);

    if *stop_rx.borrow() || !ctx.gate.is_permitted_now() {
        return;
    }
    let conn_gen = ctx.gate.generation();
    let mut watch_rx = ctx.gate.subscribe();
    let hs_deadline = tokio::time::Instant::now() + SLOT_HANDSHAKE_TIMEOUT;

    // Step 1: Read first bytes bounded by timeout + revocation.
    let mut first = [0u8; 4096];
    let first_n = tokio::select! {
        biased;
        () = wait_slot_revoked(conn_gen, &mut watch_rx, &mut stop_rx) => return,
        res = tokio::time::timeout_at(hs_deadline, client.read(&mut first)) => {
            match res {
                Ok(Ok(n)) if n > 0 => n,
                _ => {
                    volatile_zeroize_bytes(&mut first);
                    return;
                }
            }
        }
    };
    let initial = ZeroizingBytes::new(first[..first_n].to_vec());
    volatile_zeroize_bytes(&mut first[..first_n]);
    let lead = initial.as_slice()[0];

    // Step 2: Parse HTTP CONNECT or SOCKS5 with optional constant-time per-slot auth.
    let parsed = if lead == SOCKS5_VERSION {
        tokio::select! {
            biased;
            () = wait_slot_revoked(conn_gen, &mut watch_rx, &mut stop_rx) => return,
            res = parse_slot_socks5(&mut client, initial, ctx.require_proxy_auth, &ctx.credential, hs_deadline) => {
                match res {
                    Ok(p) => p,
                    Err(()) => return,
                }
            }
        }
    } else if lead.is_ascii_alphabetic() {
        tokio::select! {
            biased;
            () = wait_slot_revoked(conn_gen, &mut watch_rx, &mut stop_rx) => return,
            res = parse_slot_http_connect(&mut client, initial, ctx.require_proxy_auth, &ctx.credential, hs_deadline) => {
                match res {
                    Ok(p) => p,
                    Err(()) => return,
                }
            }
        }
    } else {
        // Unknown leading byte: fail closed with 0 bytes sent.
        return;
    };

    let host_str = match &parsed.target.host {
        TargetHost::Ipv4(ip) => ip.to_string(),
        TargetHost::Ipv6(ip) => ip.to_string(),
        TargetHost::Domain(d) => d.clone(),
    };
    let proto_label = match parsed.proto {
        SlotClientProto::HttpConnect => "connect",
        SlotClientProto::Socks5 => "socks5",
    };
    let node_label = format!("slot:{}:{}", ctx.slot_id, ctx.driver.active_node_name());

    // Step 3: Double-check SSRF via `cm_proto::ssrf` + evaluate per-slot TrafficMonitor.
    let validated_target = match target_to_validated_proto(&parsed.target) {
        Ok(vt) => vt,
        Err(reason) => {
            ctx.traffic_monitor.record_blocked(
                None,
                &host_str,
                parsed.target.port,
                None,
                proto_label,
                &node_label,
                FlowVerdict::BlockedSsrf,
                reason,
                None,
            );
            match parsed.proto {
                SlotClientProto::HttpConnect => write_all_bounded(&mut client, HTTP_403_FORBIDDEN).await,
                SlotClientProto::Socks5 => write_socks5_reply(&mut client, SOCKS5_REP_NOT_ALLOWED).await,
            }
            return;
        }
    };

    let matched_rule_id = match ctx
        .traffic_monitor
        .evaluate_request(None, &host_str, parsed.target.port)
    {
        InterceptDecision::Allow { rule_id } => rule_id,
        InterceptDecision::Deny {
            verdict,
            reason,
            rule_id,
        } => {
            ctx.traffic_monitor.record_blocked(
                None,
                &host_str,
                parsed.target.port,
                None,
                proto_label,
                &node_label,
                verdict,
                reason,
                rule_id,
            );
            match parsed.proto {
                SlotClientProto::HttpConnect => write_all_bounded(&mut client, HTTP_403_FORBIDDEN).await,
                SlotClientProto::Socks5 => write_socks5_reply(&mut client, SOCKS5_REP_NOT_ALLOWED).await,
            }
            return;
        }
    };

    if !ctx.gate.is_permitted_now() || ctx.gate.generation() != conn_gen {
        return;
    }

    // Step 4: For strict HTTPS port 443 with `require_sni_match`, peek & verify
    // zero-MITM TLS ClientHello SNI BEFORE dialing outbound (0 upstream bytes on mismatch!).
    let require_sni_match = ctx.traffic_monitor.policy().require_sni_match;
    let mut initial_payload = parsed.leftover;
    let mut sni_observed: Option<String> = None;
    let mut client_eof = false;
    let already_sent_established: bool;

    if require_sni_match && parsed.target.port == 443 {
        if write_client_established_fenced(
            &ctx.gate,
            conn_gen,
            &client,
            parsed.proto,
            &mut watch_rx,
            &mut stop_rx,
        )
        .await
        .is_err()
        {
            return;
        }
        already_sent_established = true;

        let sni_deadline = tokio::time::Instant::now() + SLOT_HANDSHAKE_TIMEOUT;
        let mut peek = [0u8; 4096];
        loop {
            if !initial_payload.is_empty() {
                let inspect = parse_tls_client_hello_sni(&initial_payload);
                match inspect {
                    SniInspectResult::NeedMoreBytes
                        if !client_eof && initial_payload.len() < MAX_SNI_PEEK_BYTES => {}
                    other => {
                        match verify_sni_consistency(&host_str, parsed.target.port, true, &other) {
                            Ok(sni) => {
                                sni_observed = sni;
                                break;
                            }
                            Err(code) => {
                                let mismatch = match other {
                                    SniInspectResult::Found(s) => Some(s),
                                    _ => None,
                                };
                                ctx.traffic_monitor.record_blocked(
                                    None,
                                    &host_str,
                                    parsed.target.port,
                                    mismatch,
                                    proto_label,
                                    &node_label,
                                    FlowVerdict::BlockedSniMismatch,
                                    format!("slot SNI mismatch ({code})"),
                                    None,
                                );
                                return;
                            }
                        }
                    }
                }
            }
            if client_eof {
                return;
            }
            let read_res = tokio::select! {
                biased;
                () = wait_slot_revoked(conn_gen, &mut watch_rx, &mut stop_rx) => return,
                r = tokio::time::timeout_at(sni_deadline, client.read(&mut peek)) => r,
            };
            match read_res {
                Ok(Ok(0)) => client_eof = true,
                Ok(Ok(n)) => {
                    if initial_payload.len().saturating_add(n) > MAX_SNI_PEEK_BYTES {
                        return;
                    }
                    initial_payload.extend_from_slice(&peek[..n]);
                }
                _ => return,
            }
        }
    } else {
        already_sent_established = false;
    }

    // Step 5: Dial this slot's independent outbound driver.
    if !ctx.gate.is_permitted_now() || ctx.gate.generation() != conn_gen {
        return;
    }
    let dial_start = ctx.clock.now_ns();
    let mut outbound = tokio::select! {
        biased;
        () = wait_slot_revoked(conn_gen, &mut watch_rx, &mut stop_rx) => return,
        res = ctx.driver.dial_tcp(validated_target, SLOT_DIAL_TIMEOUT) => {
            match res {
                Ok(stream) => stream,
                Err(err) => {
                    ctx.traffic_monitor.record_blocked(
                        None,
                        &host_str,
                        parsed.target.port,
                        sni_observed,
                        proto_label,
                        &node_label,
                        FlowVerdict::UpstreamError,
                        err.to_string(),
                        matched_rule_id,
                    );
                    if !already_sent_established {
                        match parsed.proto {
                            SlotClientProto::HttpConnect => {
                                write_all_bounded(&mut client, HTTP_502_BAD_GATEWAY).await;
                            }
                            SlotClientProto::Socks5 => {
                                write_socks5_reply(&mut client, SOCKS5_REP_GENERAL_FAILURE).await;
                            }
                        }
                    }
                    return;
                }
            }
        }
    };
    let rtt_ms = ctx
        .clock
        .now_ns()
        .saturating_sub(dial_start)
        .saturating_div(1_000_000)
        .max(1);

    if !ctx.gate.is_permitted_now() || ctx.gate.generation() != conn_gen {
        outbound.cancel_immediately();
        return;
    }

    if !already_sent_established
        && write_client_established_fenced(
            &ctx.gate,
            conn_gen,
            &client,
            parsed.proto,
            &mut watch_rx,
            &mut stop_rx,
        )
        .await
        .is_err()
    {
        outbound.cancel_immediately();
        return;
    }

    // Step 6: Register active flow & run cancellation-safe fenced bidirectional pump.
    let (flow_guard, mut kill_rx) = ctx.traffic_monitor.register_active_guard(
        None,
        &host_str,
        parsed.target.port,
        sni_observed,
        proto_label,
        &node_label,
        matched_rule_id,
        Some(rtt_ms),
    );
    let flow_counters = flow_guard.counters().clone();

    let (verdict, reason) = run_slot_bidirectional_pump(
        &ctx.gate,
        conn_gen,
        &mut client,
        &mut outbound,
        &initial_payload,
        client_eof,
        &mut watch_rx,
        &mut stop_rx,
        &mut kill_rx,
        &ctx.bytes_up,
        &ctx.bytes_down,
        &flow_counters,
    )
    .await;

    flow_guard.finish(verdict, reason);
}

#[allow(clippy::too_many_arguments)]
async fn run_slot_bidirectional_pump(
    gate: &Gate,
    conn_gen: u64,
    client: &mut TcpStream,
    outbound: &mut OutboundStream,
    initial_payload: &[u8],
    client_eof: bool,
    watch_rx: &mut watch::Receiver<WatchState>,
    stop_rx: &mut watch::Receiver<bool>,
    kill_rx: &mut watch::Receiver<bool>,
    slot_bytes_up: &AtomicU64,
    slot_bytes_down: &AtomicU64,
    flow_counters: &crate::intercept::FlowByteCounters,
) -> (FlowVerdict, &'static str) {
    let mut up = PumpBuffer::with_prebuf(initial_payload, client_eof);
    let mut down = PumpBuffer::new();
    let (cli_r, cli_w) = client.split();
    let mut prefer_down = false;

    enum Ev {
        ClientReadable(io::Result<()>),
        ClientWritable(io::Result<()>),
        OutUpWritten(io::Result<usize>),
        OutUpShutdown(io::Result<()>),
        OutDownRead(io::Result<usize>),
        Revoked,
    }

    loop {
        if up.state() == PumpState::Done && down.state() == PumpState::Done {
            return (FlowVerdict::Closed, "clean EOF");
        }
        if *kill_rx.borrow() {
            outbound.cancel_immediately();
            return (FlowVerdict::KilledByUser, "flow killed by user");
        }
        if *stop_rx.borrow() || !gate.is_permitted_now() || gate.generation() != conn_gen {
            outbound.cancel_immediately();
            return (FlowVerdict::RevokedByGate, "slot gate revoked");
        }

        if down.state() == PumpState::NeedHalfClose {
            match gate.fenced_shutdown_write(conn_gen, &cli_w) {
                FencedShutdownOutcome::Shutdown => {
                    down.on_half_closed();
                    continue;
                }
                FencedShutdownOutcome::AuditPaused => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
                FencedShutdownOutcome::Revoked | FencedShutdownOutcome::Expired => {
                    outbound.cancel_immediately();
                    return (FlowVerdict::RevokedByGate, "slot gate revoked");
                }
                FencedShutdownOutcome::IoError(_) => {
                    return (FlowVerdict::Closed, "client half-close error");
                }
            }
        }

        let want_cli_read = up.state() == PumpState::NeedRead;
        let want_cli_write = down.state() == PumpState::NeedWrite;
        let want_out_write = up.state() == PumpState::NeedWrite;
        let want_out_shutdown = up.state() == PumpState::NeedHalfClose;
        let want_out_read = down.state() == PumpState::NeedRead;
        let want_out_io = want_out_write || want_out_shutdown || want_out_read;
        prefer_down = !prefer_down;

        let ev = {
            let outbound_io = std::future::poll_fn(|cx| {
                if !gate.is_permitted_now() || gate.generation() != conn_gen {
                    return std::task::Poll::Ready(Ev::Revoked);
                }

                if prefer_down && want_out_read {
                    let mut rb = ReadBuf::new(down.read_slice_mut());
                    if let std::task::Poll::Ready(r) = Pin::new(&mut *outbound).poll_read(cx, &mut rb) {
                        let n = rb.filled().len();
                        return std::task::Poll::Ready(Ev::OutDownRead(r.map(|()| n)));
                    }
                }

                if want_out_write {
                    if let std::task::Poll::Ready(r) =
                        Pin::new(&mut *outbound).poll_write(cx, up.pending_write_slice())
                    {
                        return std::task::Poll::Ready(Ev::OutUpWritten(r));
                    }
                } else if want_out_shutdown {
                    if let std::task::Poll::Ready(r) = Pin::new(&mut *outbound).poll_shutdown(cx) {
                        return std::task::Poll::Ready(Ev::OutUpShutdown(r));
                    }
                }

                if !prefer_down && want_out_read {
                    let mut rb = ReadBuf::new(down.read_slice_mut());
                    if let std::task::Poll::Ready(r) = Pin::new(&mut *outbound).poll_read(cx, &mut rb) {
                        let n = rb.filled().len();
                        return std::task::Poll::Ready(Ev::OutDownRead(r.map(|()| n)));
                    }
                }

                std::task::Poll::Pending
            });

            let io_fut = async {
                tokio::select! {
                    res = cli_r.readable(), if want_cli_read => Ev::ClientReadable(res),
                    res = cli_w.writable(), if want_cli_write => Ev::ClientWritable(res),
                    ev = outbound_io, if want_out_io => ev,
                }
            };

            tokio::select! {
                biased;
                _ = kill_rx.changed() => {
                    if *kill_rx.borrow() {
                        outbound.cancel_immediately();
                        return (FlowVerdict::KilledByUser, "flow killed by user");
                    }
                    continue;
                }
                () = wait_slot_revoked(conn_gen, watch_rx, stop_rx) => {
                    outbound.cancel_immediately();
                    return (FlowVerdict::RevokedByGate, "slot gate revoked");
                }
                ev = io_fut => ev,
            }
        };

        match ev {
            Ev::Revoked => {
                outbound.cancel_immediately();
                return (FlowVerdict::RevokedByGate, "slot gate revoked");
            }
            Ev::ClientReadable(Ok(())) => match cli_r.try_read(up.read_slice_mut()) {
                Ok(0) => up.on_read_eof(),
                Ok(n) => up.on_read_bytes(n),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return (FlowVerdict::Closed, "client read error"),
            },
            Ev::ClientReadable(Err(_)) | Ev::ClientWritable(Err(_)) => {
                return (FlowVerdict::Closed, "client socket error");
            }
            Ev::ClientWritable(Ok(())) => {
                match gate.fenced_try_write(
                    conn_gen,
                    Direction::Download,
                    &cli_w,
                    down.pending_write_slice(),
                ) {
                    FencedWriteOutcome::Written(n) => {
                        down.on_written(n);
                        slot_bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                        flow_counters.add_down(n as u64);
                    }
                    FencedWriteOutcome::WouldBlock => {}
                    FencedWriteOutcome::AuditPaused => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    FencedWriteOutcome::Revoked | FencedWriteOutcome::Expired => {
                        outbound.cancel_immediately();
                        return (FlowVerdict::RevokedByGate, "slot gate revoked");
                    }
                    FencedWriteOutcome::IoError(_) => {
                        return (FlowVerdict::Closed, "client write error");
                    }
                }
            }
            Ev::OutUpWritten(Ok(0)) => {
                return (FlowVerdict::Closed, "outbound write zero");
            }
            Ev::OutUpWritten(Ok(n)) => {
                up.on_written(n);
                slot_bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                flow_counters.add_up(n as u64);
            }
            Ev::OutUpWritten(Err(_)) => {
                return (FlowVerdict::Closed, "outbound write error");
            }
            Ev::OutUpShutdown(Ok(())) => {
                up.on_half_closed();
            }
            Ev::OutUpShutdown(Err(_)) => {
                return (FlowVerdict::Closed, "outbound shutdown error");
            }
            Ev::OutDownRead(Ok(0)) => {
                down.on_read_eof();
            }
            Ev::OutDownRead(Ok(n)) => {
                down.on_read_bytes(n);
            }
            Ev::OutDownRead(Err(_)) => {
                return (FlowVerdict::Closed, "outbound read error");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 7. Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os_isolation::PortableLoopbackBackend;
    use crate::outbound::{
        EgressAttestation, OutboundError, OutboundFuture, OutboundProbeResult, RemoteDnsResult,
    };
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    /// Loopback test `OutboundDriver` forwarding every dialed stream to a fixed
    /// local mock upstream server and counting `on_gate_revoked` & `dial_tcp` calls.
    struct MockLoopbackDriver {
        name: String,
        target_addr: SocketAddr,
        dial_count: Arc<AtomicUsize>,
        revoked_count: Arc<AtomicUsize>,
    }

    impl MockLoopbackDriver {
        fn new(name: &str, target_addr: SocketAddr) -> Arc<Self> {
            Arc::new(Self {
                name: name.to_string(),
                target_addr,
                dial_count: Arc::new(AtomicUsize::new(0)),
                revoked_count: Arc::new(AtomicUsize::new(0)),
            })
        }
    }

    impl OutboundDriver for MockLoopbackDriver {
        fn kind(&self) -> &'static str {
            "mock-loopback"
        }

        fn active_node_name(&self) -> String {
            self.name.clone()
        }

        fn dial_tcp(
            &self,
            _target: ValidatedTarget,
            timeout: Duration,
        ) -> OutboundFuture<'_, Result<OutboundStream, OutboundError>> {
            self.dial_count.fetch_add(1, Ordering::AcqRel);
            let addr = self.target_addr;
            Box::pin(async move {
                let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
                    .await
                    .map_err(|_| OutboundError::Timeout("mock dial timeout".into()))?
                    .map_err(|e| OutboundError::ConnectFailed(e.to_string()))?;
                let _ = tcp.set_nodelay(true);
                Ok(OutboundStream::Tcp(tcp))
            })
        }

        fn probe_rtt(
            &self,
            _timeout: Duration,
        ) -> OutboundFuture<'_, Result<OutboundProbeResult, OutboundError>> {
            let name = self.name.clone();
            Box::pin(async move {
                Ok(OutboundProbeResult {
                    node: name,
                    protocol: "mock".to_string(),
                    rtt_ms: 1,
                    egress_ip: Some("198.51.100.10".to_string()),
                    egress_cc: Some("US".to_string()),
                })
            })
        }

        fn probe_remote_dns(
            &self,
            _host: &str,
            _timeout: Duration,
        ) -> OutboundFuture<'_, Result<RemoteDnsResult, OutboundError>> {
            Box::pin(async move {
                Ok(RemoteDnsResult {
                    ok: true,
                    ips: vec!["93.184.216.34".to_string()],
                    elapsed_ms: 1,
                    reason: None,
                })
            })
        }

        fn on_gate_revoked(&self, _reason: &str) {
            self.revoked_count.fetch_add(1, Ordering::AcqRel);
        }

        fn last_egress_attestation(&self) -> Option<EgressAttestation> {
            None
        }
    }

    /// Spawn a tagged loopback echo server that prefixes every received chunk
    /// with `tag` so tests can prove zero cross-contamination between slots.
    async fn spawn_tagged_echo_server(tag: &'static str) -> SocketAddr {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind echo server");
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let mut resp = Vec::with_capacity(tag.len() + n);
                                resp.extend_from_slice(tag.as_bytes());
                                resp.extend_from_slice(&buf[..n]);
                                if stream.write_all(&resp).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    fn portable_manager(support_dir: Option<&Path>) -> SlotManager {
        SlotManager::open(
            support_dir,
            Arc::new(PortableLoopbackBackend::new()),
            Arc::new(SystemMonotonicClock::new()),
        )
        .expect("open portable SlotManager")
    }

    #[test]
    fn max_slots_cap_port_collision_and_slug_validation() {
        let mgr = portable_manager(None);

        // Invalid slugs rejected.
        for bad_slug in ["", "UpperCase", "bad space", "../escape", &"a".repeat(33)] {
            let cfg = SlotConfig::new(bad_slug, "Valid Name");
            assert!(mgr.create_slot(cfg, None).is_err(), "slug '{bad_slug}' must fail");
        }

        // Privileged port rejected.
        let mut priv_cfg = SlotConfig::new("priv-port", "Privileged Port");
        priv_cfg.listen_port = 443;
        assert!(mgr.create_slot(priv_cfg, None).is_err());

        // Unknown/typo policy_pack_id rejected fail-closed (never falls back to Observe).
        let mut bad_pack = SlotConfig::new("bad-pack", "Bad Pack");
        bad_pack.policy_pack_id = "cross_border_ecom_typo".to_string();
        let err = mgr.create_slot(bad_pack, None).unwrap_err();
        assert!(err.contains("unknown policy_pack_id"), "unexpected err: {err}");

        // Create slot 0 with explicit port 18400; duplicate port must be rejected.
        let mut s0 = SlotConfig::new("slot-0", "Slot Zero");
        s0.listen_port = 18400;
        mgr.create_slot(s0, None).expect("create slot-0");

        let mut dup_port = SlotConfig::new("slot-dup-port", "Dup Port");
        dup_port.listen_port = 18400;
        let err = mgr.create_slot(dup_port, None).unwrap_err();
        assert!(err.contains("port collision"), "unexpected err: {err}");

        // Duplicate slot_id rejected.
        assert!(mgr
            .create_slot(SlotConfig::new("slot-0", "Duplicate ID"), None)
            .is_err());

        // Fill up to MAX_SLOTS (32) using ephemeral port 0 (multiple port 0s allowed).
        for idx in 1..MAX_SLOTS {
            let cfg = SlotConfig::new(format!("slot-{idx}"), format!("Slot #{idx}"));
            mgr.create_slot(cfg, None)
                .unwrap_or_else(|e| panic!("slot-{idx} failed: {e}"));
        }
        assert_eq!(mgr.list_slots().len(), MAX_SLOTS);

        // 33rd slot strictly rejected!
        let err = mgr
            .create_slot(SlotConfig::new("slot-overflow", "Overflow"), None)
            .unwrap_err();
        assert!(err.contains("maximum slot cap"), "unexpected err: {err}");
    }

    #[test]
    fn atomic_persistence_mode_0600_and_symlink_refusal() {
        let tmp = TempDir::new().expect("tempdir");
        let mgr = portable_manager(Some(tmp.path()));

        let mut cfg = SlotConfig::new("us-amazon-1", "US Amazon Store #1");
        cfg.tier = SlotTier::HighRiskClean;
        cfg.policy_pack_id = "cross_border_ecommerce".to_string();
        cfg.anti_location_level = AntiLocationLevel::Paranoid;
        cfg.allow_browser_profile_hint = Some("adspower".to_string());

        let cred = SlotCredential::new("slot_us-amazon-1", b"very_secret_pw_12345".to_vec())
            .expect("valid cred");
        mgr.create_slot(cfg.clone(), Some(cred))
            .expect("create persistent slot");

        let slots_file = tmp.path().join("managed").join(SLOTS_FILE);
        let meta = fs::symlink_metadata(&slots_file).expect("stat slots.json");
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        // Reload in a fresh manager and verify roundtrip + credential preservation.
        let mgr2 = portable_manager(Some(tmp.path()));
        let loaded = mgr2
            .get_slot_summary("us-amazon-1")
            .expect("reloaded slot summary");
        assert_eq!(loaded.name, "US Amazon Store #1");
        assert_eq!(loaded.tier, SlotTier::HighRiskClean);
        assert_eq!(loaded.anti_location_level, AntiLocationLevel::Paranoid);
        assert!(loaded.password_configured);

        // Symlink refusal on LOAD: replace slots.json with a symlink.
        let decoy = tmp.path().join("decoy.json");
        fs::write(&decoy, b"{\"version\":1,\"slots\":[]}").unwrap();
        fs::remove_file(&slots_file).unwrap();
        symlink(&decoy, &slots_file).unwrap();

        let load_err = SlotManager::open(
            Some(tmp.path()),
            Arc::new(PortableLoopbackBackend::new()),
            Arc::new(SystemMonotonicClock::new()),
        )
        .unwrap_err();
        assert!(load_err.contains("symlink"), "expected symlink error, got: {load_err}");

        // Symlink refusal on SAVE: creating another slot must refuse overwriting the symlink!
        let save_err = mgr
            .create_slot(SlotConfig::new("slot-after-symlink", "Blocked Save"), None)
            .unwrap_err();
        assert!(save_err.contains("symlink"), "expected symlink error, got: {save_err}");
    }

    #[test]
    fn zero_secrets_in_debug_summary_and_browser_bundle() {
        let sentinel = "SUPER_SECRET_PASSWORD_99887766";
        let cred = SlotCredential::new("slot_claude", sentinel.as_bytes().to_vec()).unwrap();

        assert!(!format!("{cred:?}").contains(sentinel));
        assert!(!format!("{cred}").contains(sentinel));
        assert!(cred.verify_user_pass(b"slot_claude", sentinel.as_bytes()));
        assert!(!cred.verify_user_pass(b"slot_claude", b"wrong_password"));

        let b64 = base64::engine::general_purpose::STANDARD
            .encode(format!("slot_claude:{sentinel}"));
        assert!(cred.verify_basic_auth_header(format!("Basic {b64}").as_bytes()));
        assert!(!cred.verify_basic_auth_header(b"Basic d3Jvbmc6cGFzcw=="));

        let mgr = portable_manager(None);
        let mut cfg = SlotConfig::new("claude-dev", "Claude Pro Dev");
        cfg.listen_port = 18555;
        cfg.tier = SlotTier::HighRiskClean;
        let summary = mgr.create_slot(cfg, Some(cred)).unwrap();

        let summary_json = serde_json::to_string(&summary).unwrap();
        assert!(!summary_json.contains(sentinel));
        assert!(!format!("{summary:?}").contains(sentinel));
        assert!(!format!("{mgr:?}").contains(sentinel));
        assert!(summary.password_configured);
        assert_eq!(summary.auth_username.as_deref(), Some("slot_claude"));

        let bundle = mgr.export_browser_integration("claude-dev").unwrap();
        let bundle_json = serde_json::to_string(&bundle).unwrap();
        assert!(!bundle_json.contains(sentinel));
        assert_eq!(bundle.http_proxy_uri, "http://127.0.0.1:18555");
        assert_eq!(bundle.socks5_proxy_uri, "socks5h://127.0.0.1:18555");
        assert!(bundle.password_configured);
        assert_eq!(
            bundle.chromium_policy_json["DefaultGeolocationSetting"],
            serde_json::json!(2)
        );
        assert_eq!(
            bundle.chromium_policy_json["WebRtcIPHandlingPolicy"],
            serde_json::json!("disable_non_proxied_udp")
        );
        let browsers: Vec<&str> = bundle
            .browser_hints
            .iter()
            .map(|h| h.browser.as_str())
            .collect();
        assert!(browsers.contains(&"adspower"));
        assert!(browsers.contains(&"hubstudio"));
        assert!(browsers.contains(&"bitbrowser"));
        assert!(browsers.contains(&"camoufox"));
    }

    #[tokio::test]
    async fn tier_health_enforcement_fails_closed_on_high_risk_clean() {
        assert!(enforce_tier_health_check(SlotTier::HighRiskClean, IpHealthState::Healthy).is_ok());
        for bad in [
            IpHealthState::GeoDrifted,
            IpHealthState::Compromised,
            IpHealthState::Quarantined,
            IpHealthState::RecoveryPending,
            IpHealthState::Unverified,
        ] {
            assert!(
                enforce_tier_health_check(SlotTier::HighRiskClean, bad).is_err(),
                "HighRiskClean must reject {bad:?}"
            );
        }

        assert!(enforce_tier_health_check(SlotTier::Standard, IpHealthState::Healthy).is_ok());
        assert!(enforce_tier_health_check(SlotTier::Standard, IpHealthState::Unverified).is_ok());
        assert!(enforce_tier_health_check(SlotTier::Standard, IpHealthState::GeoDrifted).is_err());
        assert!(enforce_tier_health_check(SlotTier::Standard, IpHealthState::Quarantined).is_err());
        assert!(enforce_tier_health_check(SlotTier::Standard, IpHealthState::Compromised).is_err());

        assert!(enforce_tier_health_check(SlotTier::Quarantine, IpHealthState::GeoDrifted).is_ok());
        assert!(enforce_tier_health_check(SlotTier::Quarantine, IpHealthState::Quarantined).is_ok());
        assert!(enforce_tier_health_check(SlotTier::Quarantine, IpHealthState::Compromised).is_ok());

        // Invalid EgressPinPolicy is rejected fail-closed during create_slot.
        let mgr = portable_manager(None);
        let mut bad_pin_cfg = SlotConfig::new("bad-pin", "Bad Pin");
        bad_pin_cfg.egress_pin = Some(EgressPinPolicy {
            allowed_cidrs: vec!["198.51.100.0/99".to_string()],
            ..EgressPinPolicy::default()
        });
        assert!(mgr.create_slot(bad_pin_cfg, None).is_err());

        // Starting a HighRiskClean slot with GeoDrifted IP fails closed without binding.
        let mut cfg = SlotConfig::new("us-store-1", "US Store #1");
        cfg.tier = SlotTier::HighRiskClean;
        mgr.create_slot(cfg, None).unwrap();

        let upstream = spawn_tagged_echo_server("NOOP:").await;
        let drv = MockLoopbackDriver::new("us-res-1", upstream);
        let err = mgr
            .start_slot("us-store-1", drv, IpHealthState::GeoDrifted)
            .await
            .unwrap_err();
        assert!(err.contains("E_TIER_HEALTH_DENIED"));
        let summary = mgr.get_slot_summary("us-store-1").unwrap();
        assert_eq!(summary.status, SlotStatus::Stopped);
        assert!(summary.bound_addr.is_none());
    }

    #[tokio::test]
    async fn two_concurrent_slots_isolated_and_revoking_slot_b_leaves_slot_a_alive() {
        let upstream_a = spawn_tagged_echo_server("UPSTREAM_A:").await;
        let upstream_b = spawn_tagged_echo_server("UPSTREAM_B:").await;
        let driver_a = MockLoopbackDriver::new("node-a", upstream_a);
        let driver_b = MockLoopbackDriver::new("node-b", upstream_b);

        let mgr = portable_manager(None);

        let mut cfg_a = SlotConfig::new("slot-a", "Store A");
        cfg_a.tier = SlotTier::HighRiskClean;
        let cred_a = SlotCredential::new("user_a", b"pass_a_secret_111".to_vec()).unwrap();
        mgr.create_slot(cfg_a, Some(cred_a)).unwrap();

        let mut cfg_b = SlotConfig::new("slot-b", "Store B");
        cfg_b.tier = SlotTier::HighRiskClean;
        let cred_b = SlotCredential::new("user_b", b"pass_b_secret_222".to_vec()).unwrap();
        mgr.create_slot(cfg_b, Some(cred_b)).unwrap();

        let sum_a = mgr
            .start_slot("slot-a", Arc::clone(&driver_a) as Arc<dyn OutboundDriver>, IpHealthState::Healthy)
            .await
            .expect("start slot-a");
        let sum_b = mgr
            .start_slot("slot-b", Arc::clone(&driver_b) as Arc<dyn OutboundDriver>, IpHealthState::Healthy)
            .await
            .expect("start slot-b");

        let addr_a: SocketAddr = sum_a.bound_addr.unwrap().parse().unwrap();
        let addr_b: SocketAddr = sum_b.bound_addr.unwrap().parse().unwrap();
        assert_ne!(addr_a.port(), addr_b.port());

        // 1. Connect Client A to Slot A using HTTP CONNECT + Slot A Basic Auth.
        let mut cli_a = TcpStream::connect(addr_a).await.unwrap();
        let auth_a_b64 = base64::engine::general_purpose::STANDARD.encode("user_a:pass_a_secret_111");
        let req_a = format!(
            "CONNECT store-a.example.com:8443 HTTP/1.1\r\nHost: store-a.example.com:8443\r\nProxy-Authorization: Basic {auth_a_b64}\r\n\r\n"
        );
        cli_a.write_all(req_a.as_bytes()).await.unwrap();
        let mut resp_a = [0u8; 64];
        let n = cli_a.read(&mut resp_a).await.unwrap();
        assert!(
            std::str::from_utf8(&resp_a[..n]).unwrap().starts_with("HTTP/1.1 200"),
            "slot-a connect failed: {:?}",
            &resp_a[..n]
        );

        // 2. Connect Client B to Slot B using SOCKS5 RFC 1929 auth + ATYP=0x03 domain!
        let mut cli_b = TcpStream::connect(addr_b).await.unwrap();
        cli_b
            .write_all(&[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_USERPASS])
            .await
            .unwrap();
        let mut mrep = [0u8; 2];
        cli_b.read_exact(&mut mrep).await.unwrap();
        assert_eq!(mrep, [SOCKS5_VERSION, SOCKS5_AUTH_USERPASS]);

        let mut auth_frame = vec![SOCKS5_USERPASS_VERSION, 6];
        auth_frame.extend_from_slice(b"user_b");
        auth_frame.push(17);
        auth_frame.extend_from_slice(b"pass_b_secret_222");
        cli_b.write_all(&auth_frame).await.unwrap();
        let mut arep = [0u8; 2];
        cli_b.read_exact(&mut arep).await.unwrap();
        assert_eq!(arep, [SOCKS5_USERPASS_VERSION, SOCKS5_AUTH_STATUS_OK]);

        let dom = b"store-b.example.com";
        let mut s5_req = vec![SOCKS5_VERSION, SOCKS5_CMD_CONNECT, 0x00, SOCKS5_ATYP_DOMAIN, dom.len() as u8];
        s5_req.extend_from_slice(dom);
        s5_req.extend_from_slice(&8443u16.to_be_bytes());
        cli_b.write_all(&s5_req).await.unwrap();
        let mut s5_rep = [0u8; 10];
        cli_b.read_exact(&mut s5_rep).await.unwrap();
        assert_eq!(s5_rep[0], SOCKS5_VERSION);
        assert_eq!(s5_rep[1], SOCKS5_REP_SUCCEEDED);

        // 3. Verify zero cross-contamination on live bidirectional traffic!
        cli_a.write_all(b"ping-a").await.unwrap();
        let mut buf_a = [0u8; 64];
        let na = cli_a.read(&mut buf_a).await.unwrap();
        assert_eq!(&buf_a[..na], b"UPSTREAM_A:ping-a");

        cli_b.write_all(b"ping-b").await.unwrap();
        let mut buf_b = [0u8; 64];
        let nb = cli_b.read(&mut buf_b).await.unwrap();
        assert_eq!(&buf_b[..nb], b"UPSTREAM_B:ping-b");

        // 3b. Cross-slot credentials MUST be rejected (Slot A's auth fails on Slot B with 407!).
        let mut cross_cli = TcpStream::connect(addr_b).await.unwrap();
        let cross_req = format!(
            "CONNECT store-b.example.com:8443 HTTP/1.1\r\nHost: store-b.example.com:8443\r\nProxy-Authorization: Basic {auth_a_b64}\r\n\r\n"
        );
        cross_cli.write_all(cross_req.as_bytes()).await.unwrap();
        let mut cross_resp = Vec::new();
        cross_cli.read_to_end(&mut cross_resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&cross_resp).starts_with("HTTP/1.1 407"),
            "cross-slot auth should fail with 407"
        );

        // 4. Revoke Slot B -> MUST kill Slot B active tunnel & invoke driver_b.on_gate_revoked,
        //    while leaving Slot A 100% live and transferring bytes!
        let revoked_b = mgr
            .revoke_slot("slot-b", "IP geo-drifted to HK")
            .expect("revoke slot-b");
        assert_eq!(revoked_b.status, SlotStatus::Revoked);
        assert!(driver_b.revoked_count.load(Ordering::Acquire) >= 1);
        assert_eq!(driver_a.revoked_count.load(Ordering::Acquire), 0);

        // Client B must observe EOF/error promptly.
        let mut dead_buf = [0u8; 32];
        let b_res = tokio::time::timeout(Duration::from_secs(2), cli_b.read(&mut dead_buf))
            .await
            .expect("slot-b read did not wake on revoke");
        assert!(
            matches!(b_res, Ok(0) | Err(_)),
            "expected slot-b tunnel termination, got {b_res:?}"
        );

        // Client A's ALREADY-OPEN tunnel MUST stay 100% alive and transfer bytes!
        cli_a.write_all(b"still-alive-after-b-revoked").await.unwrap();
        let na2 = tokio::time::timeout(Duration::from_secs(2), cli_a.read(&mut buf_a))
            .await
            .expect("slot-a timed out")
            .expect("slot-a read failed");
        assert_eq!(&buf_a[..na2], b"UPSTREAM_A:still-alive-after-b-revoked");

        let sum_a_after = mgr.get_slot_summary("slot-a").unwrap();
        assert_eq!(sum_a_after.status, SlotStatus::Running);
        assert!(sum_a_after.bytes_up > 0 && sum_a_after.bytes_down > 0);
    }

    #[tokio::test]
    async fn constant_time_auth_rejection_and_strict_layer2_guards() {
        let upstream = spawn_tagged_echo_server("UP:").await;
        let driver = MockLoopbackDriver::new("node-guard", upstream);
        let mgr = portable_manager(None);

        let secret_pw = "exact_slot_secret_pw_XYZ";
        let cfg = SlotConfig::new("guard-slot", "Guard Slot");
        let cred = SlotCredential::new("guard_user", secret_pw.as_bytes().to_vec()).unwrap();
        mgr.create_slot(cfg, Some(cred)).unwrap();

        let sum = mgr
            .start_slot("guard-slot", Arc::clone(&driver) as Arc<dyn OutboundDriver>, IpHealthState::Healthy)
            .await
            .unwrap();
        let addr: SocketAddr = sum.bound_addr.unwrap().parse().unwrap();

        // 1. Bad HTTP Basic Auth -> 407 without leaking password or username.
        let mut s1 = TcpStream::connect(addr).await.unwrap();
        let bad_b64 = base64::engine::general_purpose::STANDARD.encode("guard_user:wrong_pw");
        let req = format!(
            "CONNECT example.com:8443 HTTP/1.1\r\nHost: example.com:8443\r\nProxy-Authorization: Basic {bad_b64}\r\n\r\n"
        );
        s1.write_all(req.as_bytes()).await.unwrap();
        let mut r1 = Vec::new();
        s1.read_to_end(&mut r1).await.unwrap();
        let r1_str = String::from_utf8_lossy(&r1);
        assert!(r1_str.starts_with("HTTP/1.1 407"), "expected 407, got {r1_str}");
        assert!(!r1_str.contains(secret_pw));
        assert!(!r1_str.contains("guard_user"));

        // 2. Missing Proxy-Authorization -> 407.
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        s2.write_all(b"CONNECT example.com:8443 HTTP/1.1\r\nHost: example.com:8443\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        s2.read_to_end(&mut r2).await.unwrap();
        assert!(String::from_utf8_lossy(&r2).starts_with("HTTP/1.1 407"));

        // 3. Plaintext GET -> 405 Method Not Allowed.
        let mut s3 = TcpStream::connect(addr).await.unwrap();
        s3.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut r3 = Vec::new();
        s3.read_to_end(&mut r3).await.unwrap();
        assert!(String::from_utf8_lossy(&r3).starts_with("HTTP/1.1 405"));

        // 4. SSRF target with valid auth -> 403 Forbidden, 0 upstream dials.
        let mut s4 = TcpStream::connect(addr).await.unwrap();
        let good_b64 =
            base64::engine::general_purpose::STANDARD.encode(format!("guard_user:{secret_pw}"));
        let ssrf_req = format!(
            "CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\nProxy-Authorization: Basic {good_b64}\r\n\r\n"
        );
        s4.write_all(ssrf_req.as_bytes()).await.unwrap();
        let mut r4 = Vec::new();
        s4.read_to_end(&mut r4).await.unwrap();
        assert!(String::from_utf8_lossy(&r4).starts_with("HTTP/1.1 403"));

        // 5. SOCKS5 bad RFC 1929 password -> [0x01, 0x01] rejection.
        let mut s5 = TcpStream::connect(addr).await.unwrap();
        s5.write_all(&[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_USERPASS])
            .await
            .unwrap();
        let mut mrep = [0u8; 2];
        s5.read_exact(&mut mrep).await.unwrap();
        assert_eq!(mrep, [SOCKS5_VERSION, SOCKS5_AUTH_USERPASS]);
        let mut bad_s5 = vec![SOCKS5_USERPASS_VERSION, 10];
        bad_s5.extend_from_slice(b"guard_user");
        bad_s5.push(5);
        bad_s5.extend_from_slice(b"nope!");
        s5.write_all(&bad_s5).await.unwrap();
        let mut arep = [0u8; 2];
        s5.read_exact(&mut arep).await.unwrap();
        assert_eq!(arep, [SOCKS5_USERPASS_VERSION, 0x01]);

        // 6. Duplicate Proxy-Authorization headers -> 407 fail-closed.
        let mut s6 = TcpStream::connect(addr).await.unwrap();
        let dup_auth_req = format!(
            "CONNECT example.com:8443 HTTP/1.1\r\nHost: example.com:8443\r\nProxy-Authorization: Basic {good_b64}\r\nProxy-Authorization: Basic {good_b64}\r\n\r\n"
        );
        s6.write_all(dup_auth_req.as_bytes()).await.unwrap();
        let mut r6 = Vec::new();
        s6.read_to_end(&mut r6).await.unwrap();
        assert!(String::from_utf8_lossy(&r6).starts_with("HTTP/1.1 407"));

        // 7. SOCKS5 valid auth + SSRF target (127.0.0.1:22) -> REP=0x02 (Not Allowed).
        let mut s7 = TcpStream::connect(addr).await.unwrap();
        s7.write_all(&[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_USERPASS])
            .await
            .unwrap();
        s7.read_exact(&mut mrep).await.unwrap();
        assert_eq!(mrep, [SOCKS5_VERSION, SOCKS5_AUTH_USERPASS]);
        let mut ok_s5 = vec![SOCKS5_USERPASS_VERSION, 10];
        ok_s5.extend_from_slice(b"guard_user");
        ok_s5.push(secret_pw.len() as u8);
        ok_s5.extend_from_slice(secret_pw.as_bytes());
        s7.write_all(&ok_s5).await.unwrap();
        s7.read_exact(&mut arep).await.unwrap();
        assert_eq!(arep, [SOCKS5_USERPASS_VERSION, SOCKS5_AUTH_STATUS_OK]);
        s7.write_all(&[
            SOCKS5_VERSION,
            SOCKS5_CMD_CONNECT,
            0x00,
            SOCKS5_ATYP_IPV4,
            127,
            0,
            0,
            1,
            0,
            22,
        ])
        .await
        .unwrap();
        let mut s7_rep = [0u8; 10];
        s7.read_exact(&mut s7_rep).await.unwrap();
        assert_eq!(s7_rep[1], SOCKS5_REP_NOT_ALLOWED);

        // Zero dials reached the outbound driver across all 7 rejected cases!
        assert_eq!(driver.dial_count.load(Ordering::Acquire), 0);

        // 8. Credential rotation revokes running slot fail-closed.
        let rotated = mgr.rotate_slot_credential("guard-slot").unwrap();
        assert_eq!(rotated.status, SlotStatus::Revoked);
        assert!(driver.revoked_count.load(Ordering::Acquire) >= 1);
    }

    #[tokio::test]
    async fn start_slot_toctou_race_fails_closed_on_revoke_rotation_and_config_change() {
        let upstream = spawn_tagged_echo_server("RACE:").await;
        let mgr = portable_manager(None);
        mgr.create_slot(SlotConfig::new("race-slot", "Race Slot"), None)
            .unwrap();

        // 1. Concurrent `revoke_slot` between Phase 1 and Phase 4 MUST fail closed,
        //    leaving the slot `Revoked`, `bound_addr: None`, and notifying the new driver's gate.
        let drv1 = MockLoopbackDriver::new("node-r1", upstream);
        let err_revoke = mgr
            .start_slot_inner(
                "race-slot",
                Arc::clone(&drv1) as Arc<dyn OutboundDriver>,
                IpHealthState::Healthy,
                || {
                    mgr.revoke_slot("race-slot", "emergency revoke mid-start")
                        .unwrap();
                },
            )
            .await
            .unwrap_err();
        assert!(
            err_revoke.contains("revoked or stopped concurrently"),
            "unexpected revoke race err: {err_revoke}"
        );
        let sum_after_revoke = mgr.get_slot_summary("race-slot").unwrap();
        assert_eq!(sum_after_revoke.status, SlotStatus::Revoked);
        assert!(sum_after_revoke.bound_addr.is_none());
        assert!(drv1.revoked_count.load(Ordering::Acquire) >= 1);

        // 2. Concurrent `rotate_slot_credential` between Phase 1 and Phase 4 MUST fail closed!
        let drv2 = MockLoopbackDriver::new("node-r2", upstream);
        let err_rot = mgr
            .start_slot_inner(
                "race-slot",
                Arc::clone(&drv2) as Arc<dyn OutboundDriver>,
                IpHealthState::Healthy,
                || {
                    mgr.rotate_slot_credential("race-slot").unwrap();
                },
            )
            .await
            .unwrap_err();
        assert!(
            err_rot.contains("credential rotated concurrently"),
            "unexpected rotate race err: {err_rot}"
        );
        assert!(mgr.get_slot_summary("race-slot").unwrap().bound_addr.is_none());
        assert!(drv2.revoked_count.load(Ordering::Acquire) >= 1);

        // 3. Concurrent `update_slot_config` between Phase 1 and Phase 4 MUST fail closed!
        let drv3 = MockLoopbackDriver::new("node-r3", upstream);
        let err_cfg = mgr
            .start_slot_inner(
                "race-slot",
                Arc::clone(&drv3) as Arc<dyn OutboundDriver>,
                IpHealthState::Healthy,
                || {
                    let mut updated = SlotConfig::new("race-slot", "Updated Mid-Start");
                    updated.anti_location_level = AntiLocationLevel::Paranoid;
                    mgr.update_slot_config(updated).unwrap();
                },
            )
            .await
            .unwrap_err();
        assert!(
            err_cfg.contains("configuration changed concurrently"),
            "unexpected config race err: {err_cfg}"
        );
        assert!(mgr.get_slot_summary("race-slot").unwrap().bound_addr.is_none());
        assert!(drv3.revoked_count.load(Ordering::Acquire) >= 1);
    }
}

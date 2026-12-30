//! Listener 1B (`127.0.0.1:<ephemeral_port>`) — scoped internal proxy for
//! ordinary-GID diagnostic, check, and updater callers in Claude Monitor 0.7
//! (`cfc-gateway`).
//!
//! Implements `docs/M-1-ARCHITECTURE-DECISIONS.md` (§2.1, §2.2, §9.1–§9.4):
//! - Ephemeral loopback-only listener (`127.0.0.1:0`, memory-only, NEVER
//!   persisted to `gateway.json`).
//! - Independent [`tokio::sync::Semaphore`] with [`MAX_INTERNAL_PENDING`] (`32`)
//!   permits so internal saturation NEVER touches or starves Listener 1A's
//!   `Gate` waiting queue (`MAX_PENDING = 128`).
//! - Mandatory constant-time `Proxy-Authorization: Basic <base64(scope:token)>`
//!   validation per [`InternalScope`] (`Resolver`, `Checks`, `Updater`) using
//!   [`crate::ipc::SessionSecret`] and [`crate::ipc::ct_eq_slices`]. Client
//!   `Proxy-Authorization` headers are ALWAYS stripped and NEVER forwarded
//!   upstream.
//! - Strictly `CONNECT host:443` only:
//!   - Rejects non-`CONNECT` methods with `405 Method Not Allowed`.
//!   - Rejects missing/malformed/duplicate/invalid auth with `407 Proxy
//!     Authentication Required` without leaking token or scope validity details.
//!   - Rejects non-443 ports, ALL IPv4/IPv6/obfuscated numeric IP literals,
//!     loopback/RFC1918/local/internal names, and hosts outside the authenticated
//!     scope allowlist with `403 Forbidden`.
//!   - Rejects `Transfer-Encoding`, `Content-Length`, bare LF/CR, NUL bytes, and
//!     mismatched `Host` headers with `400 Bad Request`.
//!   - Never forwards upstream `407` or `Proxy-Authenticate` back to clients.
//! - Directly shares `Arc<crate::gate::Gate>` linearizable revocation fence and
//!   `crate::layer2::UpstreamMode` (`ExternalPlain` reconstructed `CONNECT` on
//!   loopback `7893`, or `ManagedAuth` binary RFC 1928/1929 SOCKS5 `ATYP=0x03`
//!   with per-session 256-bit auth on loopback `17893`), backed by sleep-advancing
//!   `CLOCK_MONOTONIC` (`MonotonicNs`, NEVER `std::time::Instant`) and a
//!   cancellation-safe explicit-offset pump (`NeedRead`/`NeedWrite`/`NeedHalfClose`
//!   — NEVER `AsyncWriteExt::write_all` or `tokio::io::copy_bidirectional`).

#![forbid(unsafe_code)]

use crate::gate::{
    Direction, FencePhase, FencedShutdownOutcome, FencedWriteOutcome, Gate, PumpBuffer, PumpState,
    WatchState, PUMP_BUF_SIZE,
};
use crate::ipc::{ct_eq_slices, IpcError, SessionSecret};
use crate::layer2::{
    volatile_zeroize_bytes, volatile_zeroize_string, ProxyCredentials, UpstreamMode,
    ZeroizingArray, ZeroizingBuf,
};
use crate::types::{MonotonicNs, EXTERNAL_UPSTREAM_PORT, MANAGED_UPSTREAM_PORT};
use base64::Engine as _;
use std::collections::HashSet;
use std::fmt;
use std::hint::black_box;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

// ---------------------------------------------------------------------------
// Protocol Bounds & Security Constants
// ---------------------------------------------------------------------------

/// Independent pending connection ceiling for Listener 1B (`docs/M-1-ARCHITECTURE-DECISIONS.md` §2.1).
///
/// Saturation of this semaphore NEVER touches Listener 1A's `MAX_PENDING = 128` pool.
pub const MAX_INTERNAL_PENDING: usize = 32;

/// Strictly required destination port for every Listener 1B `CONNECT` tunnel.
pub const REQUIRED_CONNECT_PORT: u16 = 443;

/// Maximum client `CONNECT` request header block size (`16 KiB`, matching §9.4).
pub const MAX_CONNECT_HEADER_BYTES: usize = 16 * 1024;

/// Maximum number of HTTP headers parsed in a client `CONNECT` request.
pub const MAX_CONNECT_HEADERS: usize = 64;

/// Maximum raw Base64 credential payload accepted in `Proxy-Authorization: Basic ...`.
pub const MAX_AUTH_B64_LEN: usize = 512;

/// Maximum upstream HTTP `CONNECT` response header block size (`8 KiB`).
pub const MAX_UPSTREAM_RESPONSE_BYTES: usize = 8 * 1024;

/// Maximum `targets.json` file size accepted when loading dynamically (`256 KiB`).
pub const MAX_TARGETS_JSON_BYTES: usize = 256 * 1024;

/// Timeout for reading client `CONNECT` request headers (`5s`).
pub const CONNECT_HEADER_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for dialing the loopback upstream and completing its tunnel handshake (`5s`).
pub const UPSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bundled `Sources/ChecksWeb/targets.json` embedded for offline default construction.
const BUNDLED_TARGETS_JSON: &str = include_str!("../../Sources/ChecksWeb/targets.json");

// ---------------------------------------------------------------------------
// Scope Host Allowlist Constants
// ---------------------------------------------------------------------------

/// Exact 4 DNS diagnostic resolver domain suffixes from `checks-rs/src/server.rs`
/// (`DNS_KEYS`: `dns-fastly`, `dns-surfshark`, `dns-v4`, `dns-v6`) and
/// `Sources/leak_monitor.py` (`SOURCES`).
///
/// Only a single valid RFC-1123 label immediately preceding one of these exact
/// suffixes is accepted (e.g. `<16hex>.u.fastly-analytics.com`,
/// `<16hex>.ipv4.surfsharkdns.com`, `<12alnum>.dns4.browserleaks.net`,
/// `<12alnum>.dns6.browserleaks.net`). Bare suffixes and multi-label prefixes
/// are rejected.
pub const RESOLVER_HOST_SUFFIXES: &[&str] = &[
    ".u.fastly-analytics.com",
    ".ipv4.surfsharkdns.com",
    ".dns4.browserleaks.net",
    ".dns6.browserleaks.net",
];

/// Fixed built-in exact hosts always permitted for [`InternalScope::Checks`]
/// (in addition to [`RESOLVER_HOST_SUFFIXES`] and sanitized `ChecksWeb/targets.json` hosts).
pub const CHECKS_BUILTIN_EXACT_HOSTS: &[&str] = &["claude.ai", "claude.com", "api.anthropic.com"];

/// Exact 5 hosts permitted for [`InternalScope::Updater`] (`Sources/desktop_update.py`
/// and `Sources/delivery.py`). No wildcards or subdomains are permitted.
pub const UPDATER_EXACT_HOSTS: &[&str] = &[
    "api.anthropic.com",
    "downloads.claude.ai",
    "github.com",
    "api.github.com",
    "release-assets.githubusercontent.com",
];

// Canonical static HTTP replies (zero token, scope, or allowlist leakage).
const HTTP_200_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const HTTP_400_BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_403_FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_405_METHOD_NOT_ALLOWED: &[u8] =
    b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_407_AUTH_REQUIRED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"cfc-internal\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_431_HEADERS_TOO_LARGE: &[u8] =
    b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_502_BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_503_UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

/// Structured error type for Listener 1B configuration, allowlist loading, and binding.
#[derive(Debug)]
pub enum InternalProxyError {
    Io(io::Error),
    TargetsTooLarge { len: usize, max: usize },
    InvalidTargetsJson(String),
    InvalidPort(u16),
    Secret(IpcError),
}

impl fmt::Display for InternalProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "internal proxy I/O error: {e}"),
            Self::TargetsTooLarge { len, max } => {
                write!(f, "targets.json size {len} exceeds maximum {max} bytes")
            }
            Self::InvalidTargetsJson(msg) => write!(f, "invalid targets.json: {msg}"),
            Self::InvalidPort(port) => {
                write!(f, "ephemeral internal proxy bound forbidden port {port}")
            }
            Self::Secret(e) => write!(f, "internal proxy secret error: {e}"),
        }
    }
}

impl std::error::Error for InternalProxyError {}

impl From<io::Error> for InternalProxyError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<IpcError> for InternalProxyError {
    fn from(err: IpcError) -> Self {
        Self::Secret(err)
    }
}

// ---------------------------------------------------------------------------
// InternalScope & Constant-Time Token Store
// ---------------------------------------------------------------------------

/// Authorized caller scope for Listener 1B (`127.0.0.1:<internal_port>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InternalScope {
    /// `cfc-checks resolver-sample`: restricted strictly to the 4 DNS sampling suffixes.
    Resolver,
    /// `cfc-checks serve` (`ChecksWeb`): `claude.ai`, `claude.com`, `api.anthropic.com`,
    /// the 4 DNS sampling suffixes, and sanitized `ChecksWeb/targets.json` domains.
    Checks,
    /// `delivery` / `desktop_update`: exact Anthropic & GitHub release domains only.
    Updater,
}

impl InternalScope {
    /// Canonical lowercase wire identifier used as the Basic-Auth username.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resolver => "resolver",
            Self::Checks => "checks",
            Self::Updater => "updater",
        }
    }

    /// Parse an exact lowercase scope identifier.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "resolver" => Some(Self::Resolver),
            "checks" => Some(Self::Checks),
            "updater" => Some(Self::Updater),
            _ => None,
        }
    }

    /// All defined internal proxy scopes in fixed iteration order.
    pub const ALL: [Self; 3] = [Self::Resolver, Self::Checks, Self::Updater];
}

impl fmt::Display for InternalScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Memory-only per-scope authentication secrets for Listener 1B.
///
/// Every token is stored as a [`SessionSecret`] (redacted in `Debug`/`Display`,
/// zeroized on `Drop`, compared in constant time).
#[derive(Clone)]
pub struct InternalScopeTokens {
    resolver: SessionSecret,
    checks: SessionSecret,
    updater: SessionSecret,
}

impl fmt::Debug for InternalScopeTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InternalScopeTokens")
            .field("resolver", &self.resolver)
            .field("checks", &self.checks)
            .field("updater", &self.updater)
            .finish()
    }
}

impl InternalScopeTokens {
    /// Construct from explicit per-scope [`SessionSecret`]s.
    pub fn new(resolver: SessionSecret, checks: SessionSecret, updater: SessionSecret) -> Self {
        Self {
            resolver,
            checks,
            updater,
        }
    }

    /// Generate fresh independent 256-bit CSPRNG tokens for all 3 scopes.
    pub fn generate() -> Result<Self, IpcError> {
        Ok(Self {
            resolver: SessionSecret::generate()?,
            checks: SessionSecret::generate()?,
            updater: SessionSecret::generate()?,
        })
    }

    /// Borrow the [`SessionSecret`] assigned to `scope`.
    pub fn token_for(&self, scope: InternalScope) -> &SessionSecret {
        match scope {
            InternalScope::Resolver => &self.resolver,
            InternalScope::Checks => &self.checks,
            InternalScope::Updater => &self.updater,
        }
    }

    /// Format a `Proxy-Authorization` header value (`Basic <base64(scope:token)>`)
    /// for in-process callers and tests. Callers MUST NOT log the returned string.
    pub fn proxy_authorization_value(&self, scope: InternalScope) -> String {
        let secret = self.token_for(scope);
        let mut raw = ZeroizingBuf::with_capacity(scope.as_str().len() + 1 + secret.len());
        raw.extend_from_slice(scope.as_str().as_bytes());
        raw.push(b':');
        raw.extend_from_slice(secret.expose_bytes());
        let mut encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_slice());
        let out = format!("Basic {encoded}");
        volatile_zeroize_string(&mut encoded);
        out
    }

    /// Constant-time validation of a raw `Proxy-Authorization` header value.
    ///
    /// Expects `Basic <standard-base64(scope:token)>`. Always evaluates all 3
    /// scopes without short-circuiting and zeroizes the decoded credential buffer
    /// on Drop before returning. Returns `None` on any format or credential mismatch.
    pub fn authenticate_header(&self, header_value: &[u8]) -> Option<InternalScope> {
        let trimmed = trim_http_ows(header_value);
        if trimmed.len() <= 6 || trimmed.len() > 6 + MAX_AUTH_B64_LEN {
            return None;
        }
        if !trimmed[..5].eq_ignore_ascii_case(b"Basic") || trimmed[5] != b' ' {
            return None;
        }
        let b64 = &trimmed[6..];
        if b64.is_empty() || b64.iter().any(|&b| b <= 0x20 || b >= 0x7f) {
            return None;
        }
        let decoded_raw = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
        let decoded = ZeroizingBuf::from_vec_min_capacity(decoded_raw, 0);
        self.authenticate_decoded_pair(decoded.as_slice())
    }

    /// Constant-time validation of decoded `scope:token` bytes across all 3 scopes.
    fn authenticate_decoded_pair(&self, decoded: &[u8]) -> Option<InternalScope> {
        let colon = decoded.iter().position(|&b| b == b':')?;
        let scope_bytes = &decoded[..colon];
        let token_bytes = &decoded[colon + 1..];
        if scope_bytes.is_empty() || token_bytes.is_empty() {
            return None;
        }
        // Always evaluate all 3 scopes unconditionally so neither scope existence
        // nor token mismatch position leaks via early return.
        let mut matched_idx: u8 = 0;
        let entries = [
            (1u8, InternalScope::Resolver, &self.resolver),
            (2u8, InternalScope::Checks, &self.checks),
            (3u8, InternalScope::Updater, &self.updater),
        ];
        for (tag, scope, secret) in entries {
            let scope_ok = ct_eq_slices(scope_bytes, scope.as_str().as_bytes());
            let token_ok = secret.ct_eq_bytes(token_bytes);
            let both_ok = black_box(scope_ok & token_ok);
            let mask = 0u8.wrapping_sub(u8::from(both_ok));
            matched_idx |= black_box(tag & mask);
        }
        match black_box(matched_idx) {
            1 => Some(InternalScope::Resolver),
            2 => Some(InternalScope::Checks),
            3 => Some(InternalScope::Updater),
            _ => None,
        }
    }
}

#[allow(dead_code)]
fn zeroize_bytes(buf: &mut [u8]) {
    volatile_zeroize_bytes(buf);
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

// ---------------------------------------------------------------------------
// Strict Host Validation & Scope Allowlists
// ---------------------------------------------------------------------------

/// Validate and normalize a public DNS hostname for Listener 1B.
///
/// Strictly enforces:
/// - Printable ASCII, length `1..=253`, no leading/trailing `.` or empty labels.
/// - Zero IPv4 literals (`1.1.1.1`, `127.0.0.1`, `10.0.0.1`, `192.168.1.1`,
///   `172.16.0.1`, `169.254.169.254`, `198.18.0.1`, `0.0.0.0`, etc.).
/// - Zero IPv6 literals (`[::1]`, `::1`, `2606:4700:4700::1111`, `::ffff:127.0.0.1`).
/// - Zero obfuscated numeric IPv4 literals (`127.1`, `2130706433`, `0x7f000001`,
///   `0177.0.0.1`) via strict multi-label RFC-1123 alphabetic/punycode TLD check.
/// - Zero loopback/local/internal/reverse-DNS special-use names (`localhost`,
///   `*.localhost`, `*.local`, `*.localdomain`, `*.internal`, `*.home.arpa`,
///   `*.lan`, `*.corp`, `*.intranet`, `*.in-addr.arpa`, `*.ip6.arpa`).
///
/// Returns the normalized ASCII lowercase hostname if valid.
pub fn validate_and_normalize_public_domain(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 || !raw.is_ascii() {
        return None;
    }
    if raw.starts_with('.') || raw.ends_with('.') {
        return None;
    }
    if raw.starts_with('[') || raw.ends_with(']') || raw.contains(':') {
        return None;
    }
    if raw.parse::<IpAddr>().is_ok() {
        return None;
    }

    let lower = raw.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".localdomain")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower.ends_with(".lan")
        || lower.ends_with(".corp")
        || lower.ends_with(".intranet")
        || lower.ends_with(".in-addr.arpa")
        || lower.ends_with(".ip6.arpa")
    {
        return None;
    }

    let mut label_count = 0usize;
    let mut last_label = "";
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
        label_count += 1;
        last_label = label;
    }

    if label_count < 2 {
        return None;
    }

    let valid_tld = (last_label.len() >= 2 && last_label.bytes().all(|b| b.is_ascii_lowercase()))
        || (last_label.len() > 4 && last_label.starts_with("xn--"));
    if !valid_tld {
        return None;
    }

    Some(lower)
}

/// Parse a `CONNECT` request-target authority requiring exact port `443` and a
/// valid non-IP public DNS domain name.
///
/// Rejects non-443 ports (including `:80`, `:8443`, `:7893`, `:17893`, `:0443`,
/// missing port), IPv4/IPv6 literals, obfuscated numeric IPs, and local names.
pub fn parse_connect_authority_443(authority: &str) -> Option<String> {
    let (host_raw, port_raw) = authority.split_once(':')?;
    if port_raw != "443" {
        return None;
    }
    validate_and_normalize_public_domain(host_raw)
}

/// Returns `true` iff `normalized_host` (already lowercase validated public
/// domain) consists of a single valid RFC-1123 DNS label followed by one of the
/// 4 exact [`RESOLVER_HOST_SUFFIXES`].
pub fn matches_resolver_suffix(normalized_host: &str) -> bool {
    for suffix in RESOLVER_HOST_SUFFIXES {
        if let Some(prefix) = normalized_host.strip_suffix(suffix) {
            if !prefix.is_empty()
                && prefix.len() <= 63
                && !prefix.contains('.')
                && !prefix.starts_with('-')
                && !prefix.ends_with('-')
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return true;
            }
        }
    }
    false
}

/// Extract a validated public domain hostname from an `https://<host>[:443][/...]`
/// target URL (used when ingesting `Sources/ChecksWeb/targets.json`).
///
/// Returns `None` for non-`https://` schemes, non-443 explicit ports, malformed
/// authorities, or IP literals (e.g. `https://1.1.1.1/cdn-cgi/trace`, which
/// Listener 1B strictly forbids per §2.1).
fn extract_https_domain_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host_raw = match authority.split_once(':') {
        Some((h, "443")) => h,
        Some(_) => return None,
        None => authority,
    };
    validate_and_normalize_public_domain(host_raw)
}

/// Scope-based destination allowlist for Listener 1B.
///
/// - [`InternalScope::Resolver`]: single-label subdomains under the exact 4
///   resolver suffixes ([`RESOLVER_HOST_SUFFIXES`]).
/// - [`InternalScope::Checks`]: `claude.ai`, `claude.com`, `api.anthropic.com`,
///   the 4 resolver suffixes, plus sanitized domain hosts loaded from
///   `Sources/ChecksWeb/targets.json` or injected via [`Self::with_checks_hosts`].
/// - [`InternalScope::Updater`]: exact 5 hosts in [`UPDATER_EXACT_HOSTS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalAllowlist {
    checks_hosts: HashSet<String>,
}

impl Default for InternalAllowlist {
    fn default() -> Self {
        Self::bundled_default()
    }
}

impl InternalAllowlist {
    /// Construct the default allowlist populated from the bundled
    /// `Sources/ChecksWeb/targets.json` (47 public domain targets; IP literal
    /// `1.1.1.1` is excluded per §2.1 IP-literal prohibition).
    pub fn bundled_default() -> Self {
        Self::from_targets_json(BUNDLED_TARGETS_JSON)
            .expect("bundled Sources/ChecksWeb/targets.json must be valid JSON")
    }

    /// Construct with an explicitly injected set of additional `Checks` domains.
    ///
    /// Every injected entry is filtered through [`validate_and_normalize_public_domain`]
    /// so IP literals, loopback, RFC1918, and local hostnames can NEVER enter
    /// the allowlist even if supplied by a caller.
    pub fn with_checks_hosts<I, S>(hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut checks_hosts = HashSet::new();
        for host in hosts {
            if let Some(norm) = validate_and_normalize_public_domain(host.as_ref().trim()) {
                checks_hosts.insert(norm);
            }
        }
        Self { checks_hosts }
    }

    /// Dynamically parse a `ChecksWeb/targets.json` payload into an [`InternalAllowlist`].
    ///
    /// Expects a JSON array of objects containing string `"url"` entries. Public
    /// `https://` domain hosts are normalized and inserted; IP-literal entries
    /// (such as `https://1.1.1.1/cdn-cgi/trace`) are skipped so Listener 1B
    /// preserves its unconditional IP-literal prohibition.
    pub fn from_targets_json(json_str: &str) -> Result<Self, InternalProxyError> {
        if json_str.len() > MAX_TARGETS_JSON_BYTES {
            return Err(InternalProxyError::TargetsTooLarge {
                len: json_str.len(),
                max: MAX_TARGETS_JSON_BYTES,
            });
        }
        let entries: Vec<serde_json::Value> = serde_json::from_str(json_str)
            .map_err(|e| InternalProxyError::InvalidTargetsJson(e.to_string()))?;
        let mut checks_hosts = HashSet::with_capacity(entries.len());
        for (idx, item) in entries.iter().enumerate() {
            let url = item
                .get("url")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    InternalProxyError::InvalidTargetsJson(format!(
                        "entry {idx} missing string `url` field"
                    ))
                })?;
            if let Some(host) = extract_https_domain_host(url) {
                checks_hosts.insert(host);
            }
        }
        Ok(Self { checks_hosts })
    }

    /// Dynamically load a `ChecksWeb/targets.json` file from disk with a strict
    /// `256 KiB` size bound.
    pub fn from_targets_file(path: &Path) -> Result<Self, InternalProxyError> {
        let meta = std::fs::metadata(path)?;
        let file_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if file_len > MAX_TARGETS_JSON_BYTES {
            return Err(InternalProxyError::TargetsTooLarge {
                len: file_len,
                max: MAX_TARGETS_JSON_BYTES,
            });
        }
        let text = std::fs::read_to_string(path)?;
        Self::from_targets_json(&text)
    }

    /// Inspect the sanitized dynamic/injected `Checks` host set.
    pub fn checks_hosts(&self) -> &HashSet<String> {
        &self.checks_hosts
    }

    /// Return `true` iff `host` is a valid public domain (non-IP, non-local)
    /// explicitly permitted for `scope`.
    pub fn is_allowed(&self, scope: InternalScope, host: &str) -> bool {
        let Some(norm) = validate_and_normalize_public_domain(host) else {
            return false;
        };
        match scope {
            InternalScope::Resolver => matches_resolver_suffix(&norm),
            InternalScope::Checks => {
                CHECKS_BUILTIN_EXACT_HOSTS.contains(&norm.as_str())
                    || matches_resolver_suffix(&norm)
                    || self.checks_hosts.contains(&norm)
            }
            InternalScope::Updater => UPDATER_EXACT_HOSTS.contains(&norm.as_str()),
        }
    }
}

// ---------------------------------------------------------------------------
// Configuration & Observability Counters
// ---------------------------------------------------------------------------

/// Maximum concurrent active established tunnels on Listener 1B (prevents
/// FD/memory starvation of Listener 1A from leaked keep-alive internal sockets).
pub const MAX_INTERNAL_ACTIVE_TUNNELS: usize = 64;

/// Default idle timeout for established Listener 1B tunnels (`60s` monotonic).
pub const DEFAULT_INTERNAL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Configuration knobs for Listener 1B ([`InternalProxyServer`]).
#[derive(Debug, Clone)]
pub struct InternalProxyConfig {
    /// Independent pending semaphore capacity (defaults to [`MAX_INTERNAL_PENDING`] = 32).
    pub max_pending: usize,
    /// Independent active-tunnel semaphore capacity (defaults to [`MAX_INTERNAL_ACTIVE_TUNNELS`] = 64).
    pub max_active_tunnels: usize,
    /// Timeout reading client `CONNECT` headers (defaults to 5s).
    pub connect_header_timeout: Duration,
    /// Timeout dialing loopback upstream and finishing handshake (defaults to 5s).
    pub upstream_handshake_timeout: Duration,
    /// Idle timeout for established Listener 1B tunnels (defaults to 60s).
    pub idle_timeout: Duration,
    /// Optional Listener 1A `<app_port>` that Listener 1B must verify it never collides with.
    pub forbidden_app_port: Option<u16>,
}

impl Default for InternalProxyConfig {
    fn default() -> Self {
        Self {
            max_pending: MAX_INTERNAL_PENDING,
            max_active_tunnels: MAX_INTERNAL_ACTIVE_TUNNELS,
            connect_header_timeout: CONNECT_HEADER_TIMEOUT,
            upstream_handshake_timeout: UPSTREAM_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_INTERNAL_IDLE_TIMEOUT,
            forbidden_app_port: None,
        }
    }
}

/// Atomic diagnostic counters for Listener 1B (contains zero secret material).
#[derive(Debug, Default)]
pub struct InternalProxyStats {
    pub accepted: AtomicU64,
    pub rejected_pending_limit: AtomicU64,
    pub rejected_malformed: AtomicU64,
    pub rejected_method: AtomicU64,
    pub rejected_auth: AtomicU64,
    pub rejected_target: AtomicU64,
    pub rejected_gate_blocked: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub tunnels_established: AtomicU64,
    pub active_tunnels: AtomicUsize,
}

/// Point-in-time snapshot of [`InternalProxyStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InternalProxyStatsSnapshot {
    pub accepted: u64,
    pub rejected_pending_limit: u64,
    pub rejected_malformed: u64,
    pub rejected_method: u64,
    pub rejected_auth: u64,
    pub rejected_target: u64,
    pub rejected_gate_blocked: u64,
    pub upstream_errors: u64,
    pub tunnels_established: u64,
    pub active_tunnels: usize,
    pub available_pending_permits: usize,
}

impl InternalProxyStats {
    fn snapshot(&self, pending_sem: &Semaphore) -> InternalProxyStatsSnapshot {
        InternalProxyStatsSnapshot {
            accepted: self.accepted.load(Ordering::Relaxed),
            rejected_pending_limit: self.rejected_pending_limit.load(Ordering::Relaxed),
            rejected_malformed: self.rejected_malformed.load(Ordering::Relaxed),
            rejected_method: self.rejected_method.load(Ordering::Relaxed),
            rejected_auth: self.rejected_auth.load(Ordering::Relaxed),
            rejected_target: self.rejected_target.load(Ordering::Relaxed),
            rejected_gate_blocked: self.rejected_gate_blocked.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            tunnels_established: self.tunnels_established.load(Ordering::Relaxed),
            active_tunnels: self.active_tunnels.load(Ordering::Relaxed),
            available_pending_permits: pending_sem.available_permits(),
        }
    }
}

// ---------------------------------------------------------------------------
// Listener 1B Server (`InternalProxyServer`)
// ---------------------------------------------------------------------------

/// Listener 1B (`127.0.0.1:<ephemeral_port>`) scoped internal proxy server.
///
/// Shares `Arc<crate::gate::Gate>` (revocation fence + [`UpstreamMode`]) while
/// owning an independent `MAX_INTERNAL_PENDING = 32` [`Semaphore`] so internal
/// traffic saturation can NEVER starve Listener 1A.
pub struct InternalProxyServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    gate: Arc<Gate>,
    tokens: Arc<InternalScopeTokens>,
    allowlist: Arc<InternalAllowlist>,
    pending_sem: Arc<Semaphore>,
    active_sem: Arc<Semaphore>,
    stats: Arc<InternalProxyStats>,
    config: InternalProxyConfig,
    shutdown_tx: watch::Sender<bool>,
}

/// Handle to a spawned [`InternalProxyServer`] background accept task.
pub struct InternalProxyHandle {
    local_addr: SocketAddr,
    pending_sem: Arc<Semaphore>,
    stats: Arc<InternalProxyStats>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl InternalProxyHandle {
    /// Ephemeral loopback address (`127.0.0.1:<port>`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Ephemeral loopback port (memory-only, never persisted).
    pub fn local_port(&self) -> u16 {
        self.local_addr.port()
    }

    /// Borrow Listener 1B's independent pending [`Semaphore`] (`MAX_INTERNAL_PENDING = 32`).
    pub fn pending_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.pending_sem)
    }

    /// Snapshot diagnostic counters.
    pub fn stats(&self) -> InternalProxyStatsSnapshot {
        self.stats.snapshot(&self.pending_sem)
    }

    /// Signal graceful shutdown of the accept loop and await its exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

impl InternalProxyServer {
    /// Bind Listener 1B to an ephemeral loopback port (`127.0.0.1:0`) with default bounds.
    pub async fn bind(
        gate: Arc<Gate>,
        tokens: Arc<InternalScopeTokens>,
        allowlist: Arc<InternalAllowlist>,
    ) -> Result<Self, InternalProxyError> {
        Self::bind_with_config(gate, tokens, allowlist, InternalProxyConfig::default()).await
    }

    /// Bind Listener 1B to an ephemeral loopback port (`127.0.0.1:0`) with custom config.
    pub async fn bind_with_config(
        gate: Arc<Gate>,
        tokens: Arc<InternalScopeTokens>,
        allowlist: Arc<InternalAllowlist>,
        config: InternalProxyConfig,
    ) -> Result<Self, InternalProxyError> {
        let max_pending = config.max_pending.clamp(1, MAX_INTERNAL_PENDING);
        let max_active_tunnels = config
            .max_active_tunnels
            .clamp(1, MAX_INTERNAL_ACTIVE_TUNNELS);
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let local_addr = listener.local_addr()?;
        let port = local_addr.port();
        if port == 0
            || port == EXTERNAL_UPSTREAM_PORT
            || port == MANAGED_UPSTREAM_PORT
            || config.forbidden_app_port == Some(port)
        {
            return Err(InternalProxyError::InvalidPort(port));
        }
        let (shutdown_tx, _) = watch::channel(false);
        Ok(Self {
            listener,
            local_addr,
            gate,
            tokens,
            allowlist,
            pending_sem: Arc::new(Semaphore::new(max_pending)),
            active_sem: Arc::new(Semaphore::new(max_active_tunnels)),
            stats: Arc::new(InternalProxyStats::default()),
            config: InternalProxyConfig {
                max_pending,
                max_active_tunnels,
                ..config
            },
            shutdown_tx,
        })
    }

    /// Bound ephemeral loopback address (`127.0.0.1:<port>`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Bound ephemeral loopback port.
    pub fn local_port(&self) -> u16 {
        self.local_addr.port()
    }

    /// Shared [`Gate`] revocation fence reference.
    pub fn gate(&self) -> &Arc<Gate> {
        &self.gate
    }

    /// Listener 1B's independent pending [`Semaphore`].
    pub fn pending_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.pending_sem)
    }

    /// Snapshot current diagnostic counters.
    pub fn stats(&self) -> InternalProxyStatsSnapshot {
        self.stats.snapshot(&self.pending_sem)
    }

    /// Clone a shutdown trigger sender (`send(true)` stops the accept loop).
    pub fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    /// Spawn the Listener 1B accept loop on the current Tokio runtime.
    pub fn spawn(self) -> InternalProxyHandle {
        let local_addr = self.local_addr;
        let pending_sem = Arc::clone(&self.pending_sem);
        let stats = Arc::clone(&self.stats);
        let shutdown_tx = self.shutdown_tx.clone();
        let task = tokio::spawn(async move {
            self.serve().await;
        });
        InternalProxyHandle {
            local_addr,
            pending_sem,
            stats,
            shutdown_tx,
            task,
        }
    }

    /// Run the Listener 1B accept loop until shutdown or gate closure.
    pub async fn serve(self) {
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let mut gate_rx = self.gate.subscribe();
        loop {
            if *shutdown_rx.borrow_and_update()
                || matches!(*gate_rx.borrow_and_update(), WatchState::Closed)
            {
                break;
            }
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow_and_update() {
                        break;
                    }
                }
                res = gate_rx.changed() => {
                    if res.is_err() || matches!(*gate_rx.borrow_and_update(), WatchState::Closed) {
                        break;
                    }
                }
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let _ = stream.set_nodelay(true);
                            self.stats.accepted.fetch_add(1, Ordering::Relaxed);
                            // Non-blocking pending permit acquisition from Listener 1B's
                            // independent 32-slot semaphore: 33rd pending connection is
                            // immediately closed (EOF) without touching Listener 1A's Gate
                            // semaphore (`MAX_PENDING = 128`).
                            let Ok(permit) = Arc::clone(&self.pending_sem).try_acquire_owned() else {
                                self.stats.rejected_pending_limit.fetch_add(1, Ordering::Relaxed);
                                drop(stream);
                                continue;
                            };
                            let gate = Arc::clone(&self.gate);
                            let tokens = Arc::clone(&self.tokens);
                            let allowlist = Arc::clone(&self.allowlist);
                            let active_sem = Arc::clone(&self.active_sem);
                            let stats = Arc::clone(&self.stats);
                            let config = self.config.clone();
                            tokio::spawn(async move {
                                handle_internal_client(
                                    stream,
                                    permit,
                                    active_sem,
                                    gate,
                                    tokens,
                                    allowlist,
                                    stats,
                                    config,
                                )
                                .await;
                            });
                        }
                        Err(err) if is_transient_accept_error(&err) => {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                        Err(_) => {
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn is_transient_accept_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM | libc::ECONNABORTED)
    ) || matches!(
        err.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

// ---------------------------------------------------------------------------
// Per-Connection Handler: Parse -> Auth -> Allowlist -> Gate -> Upstream -> Pump
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ValidatedConnectRequest {
    #[allow(dead_code)]
    scope: InternalScope,
    host: String,
    trailing_client_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseReject {
    Malformed,
    HeadersTooLarge,
    MethodNotAllowed,
    AuthRequired,
    Forbidden,
}

#[allow(clippy::too_many_arguments)]
async fn handle_internal_client(
    mut client: TcpStream,
    pending_permit: OwnedSemaphorePermit,
    active_sem: Arc<Semaphore>,
    gate: Arc<Gate>,
    tokens: Arc<InternalScopeTokens>,
    allowlist: Arc<InternalAllowlist>,
    stats: Arc<InternalProxyStats>,
    config: InternalProxyConfig,
) {
    // Stage 1: Read and strictly validate `CONNECT host:443` + constant-time Basic auth
    // + scope allowlist while holding the independent Listener 1B pending permit.
    let parsed = match read_and_validate_connect(
        &gate,
        &mut client,
        &tokens,
        &allowlist,
        config.connect_header_timeout,
    )
    .await
    {
        Ok(req) => req,
        Err(reject) => {
            let reply = match reject {
                ParseReject::Malformed => {
                    stats.rejected_malformed.fetch_add(1, Ordering::Relaxed);
                    HTTP_400_BAD_REQUEST
                }
                ParseReject::HeadersTooLarge => {
                    stats.rejected_malformed.fetch_add(1, Ordering::Relaxed);
                    HTTP_431_HEADERS_TOO_LARGE
                }
                ParseReject::MethodNotAllowed => {
                    stats.rejected_method.fetch_add(1, Ordering::Relaxed);
                    HTTP_405_METHOD_NOT_ALLOWED
                }
                ParseReject::AuthRequired => {
                    stats.rejected_auth.fetch_add(1, Ordering::Relaxed);
                    HTTP_407_AUTH_REQUIRED
                }
                ParseReject::Forbidden => {
                    stats.rejected_target.fetch_add(1, Ordering::Relaxed);
                    HTTP_403_FORBIDDEN
                }
            };
            let _ = write_error_reply(&mut client, reply).await;
            return;
        }
    };

    // Enforce bounded independent active-tunnel concurrency BEFORE touching
    // Gate / dialing upstream so Listener 1B cannot starve Listener 1A of FDs.
    let Ok(active_permit) = active_sem.try_acquire_owned() else {
        stats.rejected_pending_limit.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_reply(&mut client, HTTP_503_UNAVAILABLE).await;
        return;
    };

    // Stage 2: Check shared Gate revocation fence BEFORE dialing any upstream socket.
    // Fails fast with 503 if blocked/closed/expired; waits only through an active
    // bounded `AuditPaused` window (<= 200ms).
    let (conn_gen, _initial_mode) = match admit_from_gate(&gate).await {
        Some(admitted) => admitted,
        None => {
            stats.rejected_gate_blocked.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_reply(&mut client, HTTP_503_UNAVAILABLE).await;
            return;
        }
    };

    // Stage 2B: Enforce shared Gate's live zero-cache RouteAdmissionCoalescer
    // (parity with Listener 1A) BEFORE dialing upstream.
    let mut watch_rx = gate.subscribe();
    let _ = watch_rx.borrow_and_update();
    if !gate.admit_route_coalesced(conn_gen, &mut watch_rx).await {
        stats.rejected_gate_blocked.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_reply(&mut client, HTTP_503_UNAVAILABLE).await;
        return;
    }

    // Re-snapshot upstream under Permitted + unexpired CLOCK_MONOTONIC lease.
    let upstream_target = loop {
        if let Some(target) = gate.snapshot_upstream_for_connect(conn_gen) {
            break target;
        }
        if !wait_if_paused(&gate, conn_gen, &mut watch_rx).await {
            stats.rejected_gate_blocked.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_reply(&mut client, HTTP_503_UNAVAILABLE).await;
            return;
        }
        if let Some(target) = gate.snapshot_upstream_for_connect(conn_gen) {
            break target;
        }
        stats.rejected_gate_blocked.fetch_add(1, Ordering::Relaxed);
        let _ = write_error_reply(&mut client, HTTP_503_UNAVAILABLE).await;
        return;
    };
    let upstream_mode = upstream_target.mode.clone();

    // Stage 3b: Self-developed pure-Rust `cm-core` DirectOutbound path for Listener 1B!
    if let UpstreamMode::DirectOutbound(ref driver) = upstream_mode {
        let Ok(validated_target) =
            cm_proto::ssrf::validate_target_with_opts(&parsed.host, 443, false)
        else {
            stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_reply(&mut client, HTTP_403_FORBIDDEN).await;
            return;
        };
        let mut outbound = match tokio::select! {
            biased;
            _ = watch_rx.changed() => Err(crate::outbound::OutboundError::Revoked),
            res = driver.dial_tcp(validated_target, config.upstream_handshake_timeout) => res,
        } {
            Ok(s) => s,
            Err(crate::outbound::OutboundError::Revoked) => {
                stats.rejected_gate_blocked.fetch_add(1, Ordering::Relaxed);
                let _ = write_error_reply(&mut client, HTTP_503_UNAVAILABLE).await;
                return;
            }
            Err(_) => {
                stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                let _ = write_error_reply(&mut client, HTTP_502_BAD_GATEWAY).await;
                return;
            }
        };
        let stage5_deadline_ns = gate.clock().now_ns().saturating_add(
            config
                .upstream_handshake_timeout
                .as_nanos()
                .min(u64::MAX as u128) as u64,
        );
        if write_fenced_slice(
            &gate,
            conn_gen,
            Direction::Download,
            &client,
            HTTP_200_ESTABLISHED,
            stage5_deadline_ns,
            &mut watch_rx,
        )
        .await
        .is_err()
        {
            outbound.cancel_immediately();
            return;
        }
        drop(pending_permit);
        stats.tunnels_established.fetch_add(1, Ordering::Relaxed);
        stats.active_tunnels.fetch_add(1, Ordering::Relaxed);
        let _active_guard = {
            struct G(Arc<InternalProxyStats>, Option<OwnedSemaphorePermit>);
            impl Drop for G {
                fn drop(&mut self) {
                    self.0.active_tunnels.fetch_sub(1, Ordering::Relaxed);
                    let _ = self.1.take();
                }
            }
            G(stats, Some(active_permit))
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if !parsed.trailing_client_bytes.is_empty() {
            if !gate.is_permitted_now()
                || gate.generation() != conn_gen
                || outbound.write_all(&parsed.trailing_client_bytes).await.is_err()
            {
                outbound.cancel_immediately();
                return;
            }
        }
        let mut c2u = vec![0u8; 16 * 1024];
        let mut u2c = vec![0u8; 16 * 1024];
        let mut client_eof = false;
        let mut up_eof = false;
        while !(client_eof && up_eof) {
            if !gate.is_permitted_now() || gate.generation() != conn_gen {
                outbound.cancel_immediately();
                break;
            }
            tokio::select! {
                biased;
                _ = watch_rx.changed() => {
                    if !gate.is_permitted_now() || gate.generation() != conn_gen {
                        outbound.cancel_immediately();
                        break;
                    }
                }
                r = client.read(&mut c2u), if !client_eof => match r {
                    Ok(0) => { client_eof = true; let _ = outbound.shutdown().await; }
                    Ok(n) => {
                        if !gate.is_permitted_now() || gate.generation() != conn_gen || outbound.write_all(&c2u[..n]).await.is_err() {
                            outbound.cancel_immediately();
                            break;
                        }
                    }
                    Err(_) => break,
                },
                r = outbound.read(&mut u2c), if !up_eof => match r {
                    Ok(0) => { up_eof = true; let _ = client.shutdown().await; }
                    Ok(n) => {
                        if !gate.is_permitted_now() || gate.generation() != conn_gen || client.write_all(&u2c[..n]).await.is_err() {
                            outbound.cancel_immediately();
                            break;
                        }
                    }
                    Err(_) => break,
                },
            }
        }
        return;
    }

    // Stage 3: Dial verified loopback upstream ONLY (`127.0.0.1:<port>`) while
    // watching the revocation fence and monotonic clock deadline.
    let mut upstream = match dial_loopback_upstream(
        &gate,
        conn_gen,
        &upstream_mode,
        &mut watch_rx,
        config.upstream_handshake_timeout,
    )
    .await
    {
        Ok(stream) => stream,
        Err(UpstreamConnectError::Revoked) => {
            stats.rejected_gate_blocked.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_reply(&mut client, HTTP_503_UNAVAILABLE).await;
            return;
        }
        Err(UpstreamConnectError::DialFailed) => {
            stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            gate.block_if_generation(
                conn_gen,
                "内部代理连接专用上游失败 · 网关已阻断",
            );
            let _ = write_error_reply(&mut client, HTTP_502_BAD_GATEWAY).await;
            return;
        }
    };
    let _ = upstream.set_nodelay(true);

    // Stage 4: Perform upstream tunnel handshake strictly through the revocation
    // fence with monotonic clock deadline, NEVER forwarding client
    // `Proxy-Authorization` or returning upstream `407`.
    let trailing_upstream_bytes = match run_upstream_handshake(
        &gate,
        conn_gen,
        &upstream_mode,
        &parsed.host,
        &mut upstream,
        &mut watch_rx,
        config.upstream_handshake_timeout,
    )
    .await
    {
        Ok(extra) => extra,
        Err(HandshakeError::Revoked) => {
            stats.rejected_gate_blocked.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_reply(&mut client, HTTP_503_UNAVAILABLE).await;
            return;
        }
        Err(HandshakeError::UpstreamFailed) => {
            stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            let _ = write_error_reply(&mut client, HTTP_502_BAD_GATEWAY).await;
            return;
        }
    };

    // Stage 5: Send `200 Connection Established` to client through the revocation
    // fence with a bounded monotonic timeout so a stalled client cannot pin a
    // pending permit indefinitely.
    let stage5_deadline_ns = gate.clock().now_ns().saturating_add(
        config
            .upstream_handshake_timeout
            .as_nanos()
            .min(u64::MAX as u128) as u64,
    );
    match write_fenced_slice(
        &gate,
        conn_gen,
        Direction::Download,
        &client,
        HTTP_200_ESTABLISHED,
        stage5_deadline_ns,
        &mut watch_rx,
    )
    .await
    {
        Ok(()) => {}
        Err(HandshakeError::Revoked) => {
            stats.rejected_gate_blocked.fetch_add(1, Ordering::Relaxed);
            return;
        }
        Err(HandshakeError::UpstreamFailed) => {
            return;
        }
    }

    // Tunnel is now established: release Listener 1B's pending permit while keeping
    // the bounded active-tunnel permit until the tunnel closes.
    drop(pending_permit);

    stats.tunnels_established.fetch_add(1, Ordering::Relaxed);
    stats.active_tunnels.fetch_add(1, Ordering::Relaxed);
    struct ActiveTunnelGuard {
        stats: Arc<InternalProxyStats>,
        permit: Option<OwnedSemaphorePermit>,
    }
    impl Drop for ActiveTunnelGuard {
        fn drop(&mut self) {
            self.stats.active_tunnels.fetch_sub(1, Ordering::Relaxed);
            let _ = self.permit.take();
        }
    }
    let _active_guard = ActiveTunnelGuard {
        stats,
        permit: Some(active_permit),
    };

    // Stage 6: Cancellation-safe explicit-offset fenced bidirectional pump
    // with unbiased I/O readiness and bounded monotonic idle timeout.
    pump_fenced_bidirectional(
        &gate,
        conn_gen,
        &mut client,
        &mut upstream,
        &mut watch_rx,
        &parsed.trailing_client_bytes,
        &trailing_upstream_bytes,
        config.idle_timeout,
    )
    .await;
}

/// Write a short static HTTP error reply before upstream admission using a
/// bounded explicit-offset non-blocking loop (never `write_all`).
async fn write_error_reply(stream: &mut TcpStream, reply: &[u8]) -> io::Result<()> {
    let mut pos = 0usize;
    let deadline = Duration::from_secs(2);
    let fut = async {
        while pos < reply.len() {
            stream.writable().await?;
            match stream.try_write(&reply[pos..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "client closed before error reply completed",
                    ));
                }
                Ok(n) => pos += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    };
    tokio::time::timeout(deadline, fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "error reply write timed out"))?
}

/// Read the client's HTTP request headers up to `\r\n\r\n`, validate strict
/// CRLF framing, method (`CONNECT`), headers (no `CL`/`TE`, consistent `Host`),
/// constant-time `Proxy-Authorization`, port `443`, non-IP public domain, and
/// scope allowlist. Pre-allocates a Drop-guarded volatile-zeroizing buffer so
/// no reallocation or cancellation leaks `Proxy-Authorization`.
async fn read_and_validate_connect(
    gate: &Arc<Gate>,
    client: &mut TcpStream,
    tokens: &InternalScopeTokens,
    allowlist: &InternalAllowlist,
    header_timeout: Duration,
) -> Result<ValidatedConnectRequest, ParseReject> {
    let mut buf = ZeroizingBuf::with_capacity(MAX_CONNECT_HEADER_BYTES);
    let mut chunk = ZeroizingArray::<1024>::zeroed();
    let deadline_ns = gate
        .clock()
        .now_ns()
        .saturating_add(header_timeout.as_nanos().min(u64::MAX as u128) as u64);

    let header_end = loop {
        if let Some(end_idx) = find_crlf_header_end(buf.as_slice()) {
            break end_idx;
        }
        if buf.len() >= MAX_CONNECT_HEADER_BYTES {
            return Err(ParseReject::HeadersTooLarge);
        }
        let now_ns = gate.clock().now_ns();
        if now_ns >= deadline_ns {
            return Err(ParseReject::Malformed);
        }
        let rem_ns = deadline_ns - now_ns;
        tokio::select! {
            biased;
            res = client.readable() => {
                res.map_err(|_| ParseReject::Malformed)?;
                let max_take = (MAX_CONNECT_HEADER_BYTES - buf.len()).min(chunk.as_slice().len());
                match client.try_read(&mut chunk.as_mut_slice()[..max_take]) {
                    Ok(0) => return Err(ParseReject::Malformed),
                    Ok(n) => buf.extend_from_slice(&chunk.as_slice()[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => return Err(ParseReject::Malformed),
                }
            }
            _ = tokio::time::sleep(Duration::from_nanos(rem_ns)) => {
                let after_ns = gate.clock().now_ns();
                if after_ns >= deadline_ns {
                    return Err(ParseReject::Malformed);
                }
                if after_ns == now_ns {
                    // Frozen VirtualClock: wait on readable() instead of busy-spinning.
                    client.readable().await.map_err(|_| ParseReject::Malformed)?;
                    let max_take = (MAX_CONNECT_HEADER_BYTES - buf.len()).min(chunk.as_slice().len());
                    match client.try_read(&mut chunk.as_mut_slice()[..max_take]) {
                        Ok(0) => return Err(ParseReject::Malformed),
                        Ok(n) => buf.extend_from_slice(&chunk.as_slice()[..n]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(_) => return Err(ParseReject::Malformed),
                    }
                }
            }
        }
    };

    // `buf` and `chunk` volatile-zeroize their full capacity on Drop.
    parse_and_authorize_connect_bytes(
        &buf.as_slice()[..header_end],
        &buf.as_slice()[header_end..],
        tokens,
        allowlist,
    )
}

/// Pure, synchronous parser + constant-time authenticator + allowlist checker
/// for a complete HTTP `CONNECT` header block (ending in `\r\n\r\n`).
fn parse_and_authorize_connect_bytes(
    header_bytes: &[u8],
    trailing_bytes: &[u8],
    tokens: &InternalScopeTokens,
    allowlist: &InternalAllowlist,
) -> Result<ValidatedConnectRequest, ParseReject> {
    if header_bytes.len() > MAX_CONNECT_HEADER_BYTES {
        return Err(ParseReject::HeadersTooLarge);
    }
    if !has_strict_crlf_and_no_nul(header_bytes) {
        return Err(ParseReject::Malformed);
    }

    let mut headers = [httparse::EMPTY_HEADER; MAX_CONNECT_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(header_bytes) {
        Ok(httparse::Status::Complete(parsed_len)) if parsed_len == header_bytes.len() => {}
        Err(httparse::Error::TooManyHeaders) => return Err(ParseReject::HeadersTooLarge),
        _ => return Err(ParseReject::Malformed),
    }

    if !matches!(req.version, Some(0 | 1)) {
        return Err(ParseReject::Malformed);
    }

    // Strictly `CONNECT` only (case-sensitive per RFC 9110 §9.1); non-CONNECT -> 405.
    let method = req.method.ok_or(ParseReject::Malformed)?;
    if method != "CONNECT" {
        return Err(ParseReject::MethodNotAllowed);
    }

    let mut proxy_auth_header: Option<&[u8]> = None;
    let mut proxy_auth_count = 0usize;
    let mut host_header: Option<&[u8]> = None;
    let mut host_header_count = 0usize;

    for hdr in req.headers.iter() {
        if hdr.name.eq_ignore_ascii_case("transfer-encoding")
            || hdr.name.eq_ignore_ascii_case("content-length")
        {
            return Err(ParseReject::Malformed);
        }
        if hdr.name.eq_ignore_ascii_case("proxy-authorization") {
            proxy_auth_count += 1;
            proxy_auth_header = Some(hdr.value);
        } else if hdr.name.eq_ignore_ascii_case("host") {
            host_header_count += 1;
            host_header = Some(hdr.value);
        }
    }

    if host_header_count > 1 {
        return Err(ParseReject::Malformed);
    }

    // Constant-time authentication BEFORE target allowlist checks so unauthenticated
    // callers cannot probe allowlist membership via 403 vs 407 oracle.
    if proxy_auth_count != 1 {
        return Err(ParseReject::AuthRequired);
    }
    let auth_val = proxy_auth_header.ok_or(ParseReject::AuthRequired)?;
    let scope = tokens
        .authenticate_header(auth_val)
        .ok_or(ParseReject::AuthRequired)?;

    // Strictly validate `CONNECT host:443` (reject non-443, IP literals, loopback/RFC1918).
    let raw_target = req.path.ok_or(ParseReject::Malformed)?;
    let host = parse_connect_authority_443(raw_target).ok_or(ParseReject::Forbidden)?;

    // If a `Host` header is supplied, it MUST agree with `CONNECT` authority.
    if let Some(raw_host_hdr) = host_header {
        let host_hdr_str = std::str::from_utf8(raw_host_hdr).map_err(|_| ParseReject::Malformed)?;
        let trimmed = host_hdr_str.trim();
        let expected_with_port = format!("{host}:443");
        if !trimmed.eq_ignore_ascii_case(&expected_with_port)
            && !trimmed.eq_ignore_ascii_case(&host)
        {
            return Err(ParseReject::Malformed);
        }
    }

    if !allowlist.is_allowed(scope, &host) {
        return Err(ParseReject::Forbidden);
    }

    Ok(ValidatedConnectRequest {
        scope,
        host,
        trailing_client_bytes: trailing_bytes.to_vec(),
    })
}

fn find_crlf_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn has_strict_crlf_and_no_nul(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes[0] == b'\r' || bytes[0] == b'\n' {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if b == 0 {
            return false;
        }
        if b == b'\r' && bytes.get(idx + 1) != Some(&b'\n') {
            return false;
        }
        if b == b'\n' && (idx == 0 || bytes[idx - 1] != b'\r') {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Shared Gate Admission & Bounded Audit-Pause Wait
// ---------------------------------------------------------------------------

async fn admit_from_gate(gate: &Arc<Gate>) -> Option<(u64, UpstreamMode)> {
    let mut watch_rx = gate.subscribe();
    let _ = watch_rx.borrow_and_update();
    loop {
        let snap = gate.snapshot_fence();
        let now_ns = gate.clock().now_ns();
        match snap.phase {
            FencePhase::Permitted => {
                if !snap.upstream.mode.is_configured() {
                    return None;
                }
                if now_ns < snap.valid_until_ns {
                    return Some((snap.generation, snap.upstream.mode.clone()));
                }
                // Lease already expired (e.g. wake from macOS sleep): atomically expire if still due.
                if gate.expire_lease_if_due(
                    snap.generation,
                    "内部代理准入检测到租约已过期 · 网关已阻断",
                ) {
                    return None;
                }
                continue;
            }
            FencePhase::Blocked | FencePhase::Closed => return None,
            FencePhase::AuditPaused => {
                let Some(pause_deadline_ns) = snap.pause_deadline_ns else {
                    return None;
                };
                let effective_deadline_ns = pause_deadline_ns.min(snap.valid_until_ns);
                if now_ns >= effective_deadline_ns {
                    if gate.expire_audit_pause_if_due(
                        snap.generation,
                        snap.pause_id,
                        "系统 ps 身份复核超时 · 保持阻断",
                    ) {
                        return None;
                    }
                    continue;
                }
                let remaining = Duration::from_nanos(effective_deadline_ns - now_ns);
                tokio::select! {
                    biased;
                    res = watch_rx.changed() => {
                        if res.is_err() {
                            return None;
                        }
                        match *watch_rx.borrow_and_update() {
                            WatchState::Permitted { generation } if generation == snap.generation => continue,
                            WatchState::AuditPaused { generation, .. } if generation == snap.generation => continue,
                            _ => return None,
                        }
                    }
                    _ = tokio::time::sleep(remaining) => {
                        let after_ns = gate.clock().now_ns();
                        if after_ns >= effective_deadline_ns {
                            if gate.expire_audit_pause_if_due(
                                snap.generation,
                                snap.pause_id,
                                "系统 ps 身份复核超时 · 保持阻断",
                            ) {
                                return None;
                            }
                            continue;
                        }
                        if after_ns == now_ns {
                            // Frozen VirtualClock: park passively on watch_rx instead of busy-spinning.
                            if watch_rx.changed().await.is_err() {
                                return None;
                            }
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Upstream Loopback Dial & External HTTP CONNECT / Managed SOCKS5 Handshake
// ---------------------------------------------------------------------------

enum UpstreamConnectError {
    Revoked,
    DialFailed,
}

enum HandshakeError {
    Revoked,
    UpstreamFailed,
}

async fn dial_loopback_upstream(
    gate: &Arc<Gate>,
    conn_gen: u64,
    upstream_mode: &UpstreamMode,
    watch_rx: &mut watch::Receiver<WatchState>,
    timeout_dur: Duration,
) -> Result<TcpStream, UpstreamConnectError> {
    // Strictly require Permitted + unexpired CLOCK_MONOTONIC lease before dialing
    // (never dial during AuditPaused or after lease expiry).
    if gate.snapshot_upstream_for_connect(conn_gen).is_none() || !upstream_mode.is_configured() {
        return Err(UpstreamConnectError::Revoked);
    }
    let addr = upstream_mode.socket_addr();
    let deadline_ns = gate
        .clock()
        .now_ns()
        .saturating_add(timeout_dur.as_nanos().min(u64::MAX as u128) as u64);
    let connect_fut = TcpStream::connect(addr);
    tokio::pin!(connect_fut);

    loop {
        if !is_generation_live(gate, conn_gen) {
            return Err(UpstreamConnectError::Revoked);
        }
        let now_ns = gate.clock().now_ns();
        if now_ns >= deadline_ns {
            return Err(UpstreamConnectError::DialFailed);
        }
        let rem_ns = deadline_ns - now_ns;

        tokio::select! {
            biased;
            res = watch_rx.changed() => {
                if res.is_err() || !watch_allows_generation(*watch_rx.borrow_and_update(), conn_gen) {
                    return Err(UpstreamConnectError::Revoked);
                }
            }
            res = &mut connect_fut => {
                return match res {
                    Ok(stream) => {
                        if wait_if_paused(gate, conn_gen, watch_rx).await
                            && gate.snapshot_upstream_for_connect(conn_gen).is_some()
                        {
                            Ok(stream)
                        } else {
                            Err(UpstreamConnectError::Revoked)
                        }
                    }
                    Err(_) => Err(UpstreamConnectError::DialFailed),
                };
            }
            _ = tokio::time::sleep(Duration::from_nanos(rem_ns)) => {
                let after_ns = gate.clock().now_ns();
                if after_ns >= deadline_ns {
                    return Err(UpstreamConnectError::DialFailed);
                }
                if after_ns == now_ns {
                    tokio::select! {
                        biased;
                        res = watch_rx.changed() => {
                            if res.is_err() || !watch_allows_generation(*watch_rx.borrow_and_update(), conn_gen) {
                                return Err(UpstreamConnectError::Revoked);
                            }
                        }
                        res = &mut connect_fut => {
                            return match res {
                                Ok(stream) => {
                                    if wait_if_paused(gate, conn_gen, watch_rx).await
                                        && gate.snapshot_upstream_for_connect(conn_gen).is_some()
                                    {
                                        Ok(stream)
                                    } else {
                                        Err(UpstreamConnectError::Revoked)
                                    }
                                }
                                Err(_) => Err(UpstreamConnectError::DialFailed),
                            };
                        }
                    }
                }
            }
        }
    }
}

async fn run_upstream_handshake(
    gate: &Arc<Gate>,
    conn_gen: u64,
    upstream_mode: &UpstreamMode,
    host: &str,
    upstream: &mut TcpStream,
    watch_rx: &mut watch::Receiver<WatchState>,
    timeout_dur: Duration,
) -> Result<Vec<u8>, HandshakeError> {
    let deadline_ns = gate
        .clock()
        .now_ns()
        .saturating_add(timeout_dur.as_nanos().min(u64::MAX as u128) as u64);
    match upstream_mode {
        UpstreamMode::ManagedUnconfigured | UpstreamMode::DirectOutbound(_) => {
            Err(HandshakeError::Revoked)
        }
        UpstreamMode::ExternalPlain { .. } => {
            external_http_connect_handshake(gate, conn_gen, host, upstream, deadline_ns, watch_rx)
                .await
        }
        UpstreamMode::ManagedAuth { creds, .. } => {
            managed_socks5_handshake(gate, conn_gen, host, creds, upstream, deadline_ns, watch_rx)
                .await
                .map(|()| Vec::new())
        }
    }
}

/// External upstream (`127.0.0.1:7893`): reconstruct a clean minimal HTTP
/// `CONNECT <host>:443` stripping ALL client headers (especially `Proxy-Authorization`),
/// require a `2xx` upstream status, and NEVER forward `407` or upstream headers.
async fn external_http_connect_handshake(
    gate: &Arc<Gate>,
    conn_gen: u64,
    host: &str,
    upstream: &mut TcpStream,
    deadline_ns: MonotonicNs,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<Vec<u8>, HandshakeError> {
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    write_fenced_slice(
        gate,
        conn_gen,
        Direction::Upload,
        upstream,
        req.as_bytes(),
        deadline_ns,
        watch_rx,
    )
    .await?;

    let mut resp_buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    let header_end = loop {
        if let Some(end_idx) = find_crlf_header_end(&resp_buf) {
            break end_idx;
        }
        if resp_buf.len() >= MAX_UPSTREAM_RESPONSE_BYTES {
            return Err(HandshakeError::UpstreamFailed);
        }
        let max_take = (MAX_UPSTREAM_RESPONSE_BYTES - resp_buf.len()).min(chunk.len());
        let n = read_cancellable(
            gate,
            conn_gen,
            upstream,
            &mut chunk[..max_take],
            deadline_ns,
            watch_rx,
        )
        .await?;
        if n == 0 {
            return Err(HandshakeError::UpstreamFailed);
        }
        resp_buf.extend_from_slice(&chunk[..n]);
    };

    if !has_strict_crlf_and_no_nul(&resp_buf[..header_end]) {
        return Err(HandshakeError::UpstreamFailed);
    }
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(&resp_buf[..header_end]) {
        Ok(httparse::Status::Complete(parsed_len)) if parsed_len == header_end => {}
        _ => return Err(HandshakeError::UpstreamFailed),
    }
    // Strictly require 2xx; any 407 or other status fails closed as 502 (never forwarded).
    match resp.code {
        Some(200..=299) => Ok(resp_buf[header_end..].to_vec()),
        _ => Err(HandshakeError::UpstreamFailed),
    }
}

/// Built-in managed Mihomo upstream (`127.0.0.1:17893`): binary RFC 1928/1929
/// SOCKS5 handshake strictly using `ATYP=0x03` (domain name, zero local DNS)
/// and mandatory `0x02` username/password authentication.
///
/// Fails closed immediately if the upstream selects `0x00` (no-auth) or anything
/// other than `0x02`, or if RFC 1929 authentication or CONNECT fails.
async fn managed_socks5_handshake(
    gate: &Arc<Gate>,
    conn_gen: u64,
    host: &str,
    credentials: &ProxyCredentials,
    upstream: &mut TcpStream,
    deadline_ns: MonotonicNs,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<(), HandshakeError> {
    let user_bytes = credentials.username().as_bytes();
    let pass_bytes = credentials.password().expose_bytes();
    let host_bytes = host.as_bytes();
    if user_bytes.is_empty()
        || user_bytes.len() > 255
        || pass_bytes.is_empty()
        || pass_bytes.len() > 255
        || host_bytes.is_empty()
        || host_bytes.len() > 253
    {
        return Err(HandshakeError::UpstreamFailed);
    }

    // 1. Greeting: VER=0x05, NMETHODS=0x01, METHOD=0x02 (Username/Password ONLY).
    write_fenced_slice(
        gate,
        conn_gen,
        Direction::Upload,
        upstream,
        &[0x05, 0x01, 0x02],
        deadline_ns,
        watch_rx,
    )
    .await?;

    // 2. Method selection reply: MUST be [0x05, 0x02]. Reject 0x00 (no-auth) fail-closed!
    let mut method_reply = [0u8; 2];
    read_exact_cancellable(
        gate,
        conn_gen,
        upstream,
        &mut method_reply,
        deadline_ns,
        watch_rx,
    )
    .await?;
    if method_reply != [0x05, 0x02] {
        return Err(HandshakeError::UpstreamFailed);
    }

    // 3. RFC 1929 subnegotiation inside a Drop-guarded volatile-zeroizing buffer
    //    so task cancellation/timeout/error ALWAYS wipes the 256-bit password.
    {
        let mut auth_buf = ZeroizingBuf::with_capacity(3 + user_bytes.len() + pass_bytes.len());
        auth_buf.push(0x01);
        auth_buf.push(user_bytes.len() as u8);
        auth_buf.extend_from_slice(user_bytes);
        auth_buf.push(pass_bytes.len() as u8);
        auth_buf.extend_from_slice(pass_bytes);
        write_fenced_slice(
            gate,
            conn_gen,
            Direction::Upload,
            upstream,
            auth_buf.as_slice(),
            deadline_ns,
            watch_rx,
        )
        .await?;
    }

    // 4. RFC 1929 reply: MUST be [0x01, 0x00].
    let mut auth_reply = [0u8; 2];
    read_exact_cancellable(
        gate,
        conn_gen,
        upstream,
        &mut auth_reply,
        deadline_ns,
        watch_rx,
    )
    .await?;
    if auth_reply != [0x01, 0x00] {
        return Err(HandshakeError::UpstreamFailed);
    }

    // 5. RFC 1928 CONNECT request with ATYP=0x03 (DOMAINNAME, zero local DNS) and port 443.
    let mut req_buf = Vec::with_capacity(7 + host_bytes.len());
    req_buf.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req_buf.extend_from_slice(host_bytes);
    req_buf.extend_from_slice(&REQUIRED_CONNECT_PORT.to_be_bytes());
    write_fenced_slice(
        gate,
        conn_gen,
        Direction::Upload,
        upstream,
        &req_buf,
        deadline_ns,
        watch_rx,
    )
    .await?;

    // 6. RFC 1928 reply header: [VER=0x05, REP=0x00, RSV=0x00, ATYP].
    let mut rep_hdr = [0u8; 4];
    read_exact_cancellable(
        gate,
        conn_gen,
        upstream,
        &mut rep_hdr,
        deadline_ns,
        watch_rx,
    )
    .await?;
    if rep_hdr[0] != 0x05 || rep_hdr[1] != 0x00 || rep_hdr[2] != 0x00 {
        return Err(HandshakeError::UpstreamFailed);
    }

    // Drain BND.ADDR + BND.PORT according to ATYP.
    match rep_hdr[3] {
        0x01 => {
            let mut v4_and_port = [0u8; 6];
            read_exact_cancellable(
                gate,
                conn_gen,
                upstream,
                &mut v4_and_port,
                deadline_ns,
                watch_rx,
            )
            .await?;
        }
        0x03 => {
            let mut len_byte = [0u8; 1];
            read_exact_cancellable(
                gate,
                conn_gen,
                upstream,
                &mut len_byte,
                deadline_ns,
                watch_rx,
            )
            .await?;
            let mut dom_and_port = vec![0u8; usize::from(len_byte[0]) + 2];
            read_exact_cancellable(
                gate,
                conn_gen,
                upstream,
                &mut dom_and_port,
                deadline_ns,
                watch_rx,
            )
            .await?;
        }
        0x04 => {
            let mut v6_and_port = [0u8; 18];
            read_exact_cancellable(
                gate,
                conn_gen,
                upstream,
                &mut v6_and_port,
                deadline_ns,
                watch_rx,
            )
            .await?;
        }
        _ => return Err(HandshakeError::UpstreamFailed),
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Cancellation-Safe Explicit-Offset Fenced Helpers & Bidirectional Pump
// ---------------------------------------------------------------------------

#[inline]
fn is_generation_live(gate: &Arc<Gate>, conn_gen: u64) -> bool {
    let (fast_gen, fast_phase) = gate.fast_state();
    fast_gen == conn_gen && matches!(fast_phase, FencePhase::Permitted | FencePhase::AuditPaused)
}

#[inline]
const fn watch_allows_generation(state: WatchState, conn_gen: u64) -> bool {
    match state {
        WatchState::Permitted { generation } | WatchState::AuditPaused { generation, .. } => {
            generation == conn_gen
        }
        WatchState::Blocked { .. } | WatchState::Closed => false,
    }
}

/// Wait until the gate leaves `AuditPaused` and returns to `Permitted` at `conn_gen`,
/// or fail immediately on revocation, closure, or pause deadline expiry.
async fn wait_if_paused(
    gate: &Arc<Gate>,
    conn_gen: u64,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> bool {
    loop {
        let state = *watch_rx.borrow_and_update();
        match state {
            WatchState::Permitted { generation } if generation == conn_gen => {
                // Guard against the tiny linearizable window where `packed_gate`
                // already flipped before `watch_tx.send_replace` (or rolled back
                // without broadcasting on `watch_tx`).
                let (fast_gen, fast_phase) = gate.fast_state();
                if fast_gen != conn_gen
                    || matches!(fast_phase, FencePhase::Blocked | FencePhase::Closed)
                {
                    return false;
                }
                if fast_phase == FencePhase::AuditPaused {
                    tokio::task::yield_now().await;
                    continue;
                }
                return true;
            }
            WatchState::AuditPaused {
                generation,
                pause_id,
                deadline_ns,
            } if generation == conn_gen => {
                let now_ns = gate.clock().now_ns();
                if now_ns >= deadline_ns {
                    if gate.expire_audit_pause_if_due(
                        conn_gen,
                        pause_id,
                        "系统 ps 身份复核超时 · 保持阻断",
                    ) {
                        return false;
                    }
                    continue;
                }
                let remaining = Duration::from_nanos(deadline_ns - now_ns);
                tokio::select! {
                    biased;
                    res = watch_rx.changed() => {
                        if res.is_err() {
                            return false;
                        }
                    }
                    _ = tokio::time::sleep(remaining) => {
                        let after_ns = gate.clock().now_ns();
                        if after_ns >= deadline_ns {
                            if gate.expire_audit_pause_if_due(
                                conn_gen,
                                pause_id,
                                "系统 ps 身份复核超时 · 保持阻断",
                            ) {
                                return false;
                            }
                            continue;
                        }
                        if after_ns == now_ns {
                            // Frozen VirtualClock: park passively on watch_rx.
                            if watch_rx.changed().await.is_err() {
                                return false;
                            }
                        }
                    }
                }
            }
            _ => return false,
        }
    }
}

/// Explicit-offset, cancellation-safe fenced write of `data` to `dst`.
///
/// Every write passes through [`Gate::fenced_try_write`]; pauses cleanly on
/// `AuditPaused` preserving exact offset `pos`; aborts immediately on revocation
/// or monotonic deadline expiry.
async fn write_fenced_slice(
    gate: &Arc<Gate>,
    conn_gen: u64,
    direction: Direction,
    dst: &TcpStream,
    data: &[u8],
    deadline_ns: MonotonicNs,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<(), HandshakeError> {
    let mut pos = 0usize;
    while pos < data.len() {
        if !wait_if_paused(gate, conn_gen, watch_rx).await {
            return Err(HandshakeError::Revoked);
        }
        let now_ns = gate.clock().now_ns();
        if now_ns >= deadline_ns {
            return Err(HandshakeError::UpstreamFailed);
        }
        let rem_ns = deadline_ns - now_ns;
        tokio::select! {
            biased;
            res = watch_rx.changed() => {
                if res.is_err() || !watch_allows_generation(*watch_rx.borrow_and_update(), conn_gen) {
                    return Err(HandshakeError::Revoked);
                }
            }
            res = dst.writable() => {
                if res.is_err() {
                    return Err(HandshakeError::UpstreamFailed);
                }
                match gate.fenced_try_write(conn_gen, direction, dst, &data[pos..]) {
                    FencedWriteOutcome::Written(0) => return Err(HandshakeError::UpstreamFailed),
                    FencedWriteOutcome::Written(n) => pos += n,
                    FencedWriteOutcome::WouldBlock | FencedWriteOutcome::AuditPaused => continue,
                    FencedWriteOutcome::Revoked | FencedWriteOutcome::Expired => {
                        return Err(HandshakeError::Revoked);
                    }
                    FencedWriteOutcome::IoError(_) => return Err(HandshakeError::UpstreamFailed),
                }
            }
            _ = tokio::time::sleep(Duration::from_nanos(rem_ns)) => {
                let after_ns = gate.clock().now_ns();
                if after_ns >= deadline_ns {
                    return Err(HandshakeError::UpstreamFailed);
                }
                if after_ns == now_ns {
                    tokio::select! {
                        biased;
                        res = watch_rx.changed() => {
                            if res.is_err() || !watch_allows_generation(*watch_rx.borrow_and_update(), conn_gen) {
                                return Err(HandshakeError::Revoked);
                            }
                        }
                        res = dst.writable() => {
                            if res.is_err() {
                                return Err(HandshakeError::UpstreamFailed);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

async fn read_cancellable(
    gate: &Arc<Gate>,
    conn_gen: u64,
    src: &TcpStream,
    buf: &mut [u8],
    deadline_ns: MonotonicNs,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<usize, HandshakeError> {
    loop {
        if !wait_if_paused(gate, conn_gen, watch_rx).await {
            return Err(HandshakeError::Revoked);
        }
        let now_ns = gate.clock().now_ns();
        if now_ns >= deadline_ns {
            return Err(HandshakeError::UpstreamFailed);
        }
        let rem_ns = deadline_ns - now_ns;
        tokio::select! {
            biased;
            res = watch_rx.changed() => {
                if res.is_err() || !watch_allows_generation(*watch_rx.borrow_and_update(), conn_gen) {
                    return Err(HandshakeError::Revoked);
                }
            }
            res = src.readable() => {
                if res.is_err() {
                    return Err(HandshakeError::UpstreamFailed);
                }
                match src.try_read(buf) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => return Err(HandshakeError::UpstreamFailed),
                }
            }
            _ = tokio::time::sleep(Duration::from_nanos(rem_ns)) => {
                let after_ns = gate.clock().now_ns();
                if after_ns >= deadline_ns {
                    return Err(HandshakeError::UpstreamFailed);
                }
                if after_ns == now_ns {
                    tokio::select! {
                        biased;
                        res = watch_rx.changed() => {
                            if res.is_err() || !watch_allows_generation(*watch_rx.borrow_and_update(), conn_gen) {
                                return Err(HandshakeError::Revoked);
                            }
                        }
                        res = src.readable() => {
                            if res.is_err() {
                                return Err(HandshakeError::UpstreamFailed);
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn read_exact_cancellable(
    gate: &Arc<Gate>,
    conn_gen: u64,
    src: &TcpStream,
    buf: &mut [u8],
    deadline_ns: MonotonicNs,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<(), HandshakeError> {
    let mut pos = 0usize;
    while pos < buf.len() {
        let n = read_cancellable(gate, conn_gen, src, &mut buf[pos..], deadline_ns, watch_rx)
            .await?;
        if n == 0 {
            return Err(HandshakeError::UpstreamFailed);
        }
        pos += n;
    }
    Ok(())
}

enum InternalPumpIoEvent {
    UpstreamWritable(io::Result<()>),
    ClientWritable(io::Result<()>),
    ClientReadable(io::Result<()>),
    UpstreamReadable(io::Result<()>),
}

/// Single-task, cancellation-safe, explicit-offset bidirectional pump (§9.3).
///
/// - Allocates 64 KiB [`PumpBuffer`]s ONLY after admission & upstream handshake succeed.
/// - NEVER uses `AsyncWriteExt::write_all` or `tokio::io::copy_bidirectional`.
/// - Every write and half-close (`SHUT_WR`) runs inside [`Gate::fenced_try_write`]
///   / [`Gate::fenced_shutdown_write`].
/// - Outer `biased;` prioritizes revocation/pause ONLY; inner 4-arm I/O select is
///   UNBIASED to prevent upload traffic from starving download traffic.
/// - Enforces bounded monotonic `idle_timeout` so leaked internal connections
///   cannot pin active-tunnel permits indefinitely.
#[allow(clippy::too_many_arguments)]
async fn pump_fenced_bidirectional(
    gate: &Arc<Gate>,
    conn_gen: u64,
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    watch_rx: &mut watch::Receiver<WatchState>,
    initial_c2u: &[u8],
    initial_u2c: &[u8],
    idle_timeout: Duration,
) {
    if initial_c2u.len() > PUMP_BUF_SIZE || initial_u2c.len() > PUMP_BUF_SIZE {
        return;
    }

    let (c_read, c_write) = client.split();
    let (u_read, u_write) = upstream.split();

    let mut c2u = PumpBuffer::with_prebuf(initial_c2u, false);
    let mut u2c = PumpBuffer::with_prebuf(initial_u2c, false);
    let idle_ns = idle_timeout.as_nanos().min(u64::MAX as u128) as u64;
    let mut idle_deadline_ns = gate.clock().now_ns().saturating_add(idle_ns);

    loop {
        if c2u.state() == PumpState::Done && u2c.state() == PumpState::Done {
            break;
        }

        // Handle AuditPaused / Blocked / Closed / generation mismatch before any I/O.
        if !wait_if_paused(gate, conn_gen, watch_rx).await {
            break;
        }

        // Process any pending half-close transitions synchronously under the fence.
        if c2u.state() == PumpState::NeedHalfClose {
            match gate.fenced_shutdown_write(conn_gen, &u_write) {
                FencedShutdownOutcome::Shutdown => {
                    c2u.on_half_closed();
                    idle_deadline_ns = gate.clock().now_ns().saturating_add(idle_ns);
                    continue;
                }
                FencedShutdownOutcome::AuditPaused => {
                    tokio::task::yield_now().await;
                    continue;
                }
                FencedShutdownOutcome::Revoked
                | FencedShutdownOutcome::Expired
                | FencedShutdownOutcome::IoError(_) => break,
            }
        }
        if u2c.state() == PumpState::NeedHalfClose {
            match gate.fenced_shutdown_write(conn_gen, &c_write) {
                FencedShutdownOutcome::Shutdown => {
                    u2c.on_half_closed();
                    idle_deadline_ns = gate.clock().now_ns().saturating_add(idle_ns);
                    continue;
                }
                FencedShutdownOutcome::AuditPaused => {
                    tokio::task::yield_now().await;
                    continue;
                }
                FencedShutdownOutcome::Revoked
                | FencedShutdownOutcome::Expired
                | FencedShutdownOutcome::IoError(_) => break,
            }
        }

        if c2u.state() == PumpState::Done && u2c.state() == PumpState::Done {
            break;
        }

        let now_ns = gate.clock().now_ns();
        if idle_ns > 0 && now_ns >= idle_deadline_ns {
            break;
        }
        let rem_idle_ns = idle_deadline_ns.saturating_sub(now_ns);

        let c2u_state = c2u.state();
        let u2c_state = u2c.state();
        let ev = {
            let io_fut = async {
                tokio::select! {
                    res = u_write.writable(), if c2u_state == PumpState::NeedWrite => {
                        InternalPumpIoEvent::UpstreamWritable(res)
                    }
                    res = c_write.writable(), if u2c_state == PumpState::NeedWrite => {
                        InternalPumpIoEvent::ClientWritable(res)
                    }
                    res = c_read.readable(), if c2u_state == PumpState::NeedRead => {
                        InternalPumpIoEvent::ClientReadable(res)
                    }
                    res = u_read.readable(), if u2c_state == PumpState::NeedRead => {
                        InternalPumpIoEvent::UpstreamReadable(res)
                    }
                }
            };
            tokio::pin!(io_fut);

            tokio::select! {
                biased;
                res = watch_rx.changed() => {
                    if res.is_err() || !watch_allows_generation(*watch_rx.borrow_and_update(), conn_gen) {
                        break;
                    }
                    continue;
                }
                ev = &mut io_fut => ev,
                _ = tokio::time::sleep(Duration::from_nanos(rem_idle_ns)), if idle_ns > 0 => {
                    let after_ns = gate.clock().now_ns();
                    if after_ns >= idle_deadline_ns {
                        break;
                    }
                    if after_ns == now_ns {
                        // Frozen VirtualClock: wait on watch or I/O without spinning.
                        tokio::select! {
                            biased;
                            res = watch_rx.changed() => {
                                if res.is_err() || !watch_allows_generation(*watch_rx.borrow_and_update(), conn_gen) {
                                    break;
                                }
                                continue;
                            }
                            ev = &mut io_fut => ev,
                        }
                    } else {
                        continue;
                    }
                }
            }
        };

        match ev {
            InternalPumpIoEvent::UpstreamWritable(Ok(())) => {
                match gate.fenced_try_write(
                    conn_gen,
                    Direction::Upload,
                    &u_write,
                    c2u.pending_write_slice(),
                ) {
                    FencedWriteOutcome::Written(0) => break,
                    FencedWriteOutcome::Written(n) => {
                        c2u.on_written(n);
                        idle_deadline_ns = gate.clock().now_ns().saturating_add(idle_ns);
                    }
                    FencedWriteOutcome::WouldBlock | FencedWriteOutcome::AuditPaused => {}
                    FencedWriteOutcome::Revoked
                    | FencedWriteOutcome::Expired
                    | FencedWriteOutcome::IoError(_) => break,
                }
            }
            InternalPumpIoEvent::ClientWritable(Ok(())) => {
                match gate.fenced_try_write(
                    conn_gen,
                    Direction::Download,
                    &c_write,
                    u2c.pending_write_slice(),
                ) {
                    FencedWriteOutcome::Written(0) => break,
                    FencedWriteOutcome::Written(n) => {
                        u2c.on_written(n);
                        idle_deadline_ns = gate.clock().now_ns().saturating_add(idle_ns);
                    }
                    FencedWriteOutcome::WouldBlock | FencedWriteOutcome::AuditPaused => {}
                    FencedWriteOutcome::Revoked
                    | FencedWriteOutcome::Expired
                    | FencedWriteOutcome::IoError(_) => break,
                }
            }
            InternalPumpIoEvent::ClientReadable(Ok(())) => {
                match c_read.try_read(c2u.read_slice_mut()) {
                    Ok(0) => {
                        c2u.on_read_eof();
                        idle_deadline_ns = gate.clock().now_ns().saturating_add(idle_ns);
                    }
                    Ok(n) => {
                        c2u.on_read_bytes(n);
                        idle_deadline_ns = gate.clock().now_ns().saturating_add(idle_ns);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => break,
                }
            }
            InternalPumpIoEvent::UpstreamReadable(Ok(())) => {
                match u_read.try_read(u2c.read_slice_mut()) {
                    Ok(0) => {
                        u2c.on_read_eof();
                        idle_deadline_ns = gate.clock().now_ns().saturating_add(idle_ns);
                    }
                    Ok(n) => {
                        u2c.on_read_bytes(n);
                        idle_deadline_ns = gate.clock().now_ns().saturating_add(idle_ns);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => break,
                }
            }
            InternalPumpIoEvent::UpstreamWritable(Err(_))
            | InternalPumpIoEvent::ClientWritable(Err(_))
            | InternalPumpIoEvent::ClientReadable(Err(_))
            | InternalPumpIoEvent::UpstreamReadable(Err(_)) => break,
        }
    }
}

// ---------------------------------------------------------------------------
// Unit & Async Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::VirtualClock;
    use crate::gate::GateConfig;
    use crate::types::{NS_PER_MS, NS_PER_SEC};
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_tokens() -> Arc<InternalScopeTokens> {
        Arc::new(InternalScopeTokens::new(
            SessionSecret::from_str_checked("resolver-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaa0001")
                .unwrap(),
            SessionSecret::from_str_checked("checks-token-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb0002")
                .unwrap(),
            SessionSecret::from_str_checked("updater-token-ccccccccccccccccccccccccccccc0003")
                .unwrap(),
        ))
    }

    async fn read_http_response(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .expect("timed out reading HTTP response")
                .expect("read error");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if find_crlf_header_end(&buf).is_some() {
                break;
            }
        }
        String::from_utf8(buf).expect("HTTP response should be UTF-8")
    }

    async fn spawn_mock_external_upstream(
        response_head: &'static [u8],
    ) -> (u16, tokio::sync::oneshot::Receiver<String>, JoinHandle<()>) {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let (hdr_tx, hdr_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 512];
            while find_crlf_header_end(&req_buf).is_none() {
                let Ok(n) = sock.read(&mut tmp).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                req_buf.extend_from_slice(&tmp[..n]);
            }
            let _ = hdr_tx.send(String::from_utf8_lossy(&req_buf).into_owned());
            if sock.write_all(response_head).await.is_err() {
                return;
            }
            let mut echo = [0u8; 4096];
            loop {
                match sock.read(&mut echo).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&echo[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = sock.shutdown().await;
        });
        (port, hdr_rx, task)
    }

    // -----------------------------------------------------------------------
    // 1. Scope Allowlist Tests (Resolver, Checks, Updater, targets.json)
    // -----------------------------------------------------------------------

    #[test]
    fn resolver_scope_matches_exact_four_dns_sampling_suffixes_only() {
        let allowlist = InternalAllowlist::bundled_default();

        // Exact 4 resolver probe patterns from `checks-rs/src/server.rs` & `leak_monitor.py`.
        for valid in [
            "0123456789abcdef.u.fastly-analytics.com",
            "fedcba9876543210.ipv4.surfsharkdns.com",
            "ab12cd34ef56.dns4.browserleaks.net",
            "zy98xw76vu54.dns6.browserleaks.net",
            "ABCDEF0123456789.U.FASTLY-ANALYTICS.COM",
        ] {
            assert!(
                allowlist.is_allowed(InternalScope::Resolver, valid),
                "expected Resolver to allow {valid}"
            );
        }

        // Reject bare suffixes, multi-label subdomains, missing dot boundary, dns-oarc, and non-resolver domains.
        for invalid in [
            "u.fastly-analytics.com",
            "ipv4.surfsharkdns.com",
            "dns4.browserleaks.net",
            "dns6.browserleaks.net",
            ".u.fastly-analytics.com",
            "a.b.u.fastly-analytics.com",
            "a.b.ipv4.surfsharkdns.com",
            "a.b.dns4.browserleaks.net",
            "a.b.dns6.browserleaks.net",
            "evil-u.fastly-analytics.com",
            "sample.fastly-analytics.com",
            "sample.surfsharkdns.com",
            "sample.browserleaks.net",
            "test.dns-oarc.net",
            "claude.ai",
            "claude.com",
            "api.anthropic.com",
            "github.com",
            "www.google.com",
            "1.1.1.1",
            "127.0.0.1",
        ] {
            assert!(
                !allowlist.is_allowed(InternalScope::Resolver, invalid),
                "expected Resolver to REJECT {invalid}"
            );
        }
    }

    #[test]
    fn checks_scope_loads_targets_json_and_excludes_ip_literals() {
        let allowlist = InternalAllowlist::bundled_default();

        // `Sources/ChecksWeb/targets.json` has 48 entries: 47 domain hosts + 1 IP literal (`1.1.1.1`).
        assert_eq!(allowlist.checks_hosts().len(), 47);
        for host in allowlist.checks_hosts() {
            assert!(
                allowlist.is_allowed(InternalScope::Checks, host),
                "every loaded targets.json domain must be allowed: {host}"
            );
        }

        // Rejects malformed JSON, oversize targets.json, and ignores http:// or non-443 ports.
        assert!(InternalAllowlist::from_targets_json("not-json").is_err());
        assert!(InternalAllowlist::from_targets_json(r#"[{"id":"x"}]"#).is_err());
        let huge = " ".repeat(MAX_TARGETS_JSON_BYTES + 1);
        assert!(matches!(
            InternalAllowlist::from_targets_json(&huge),
            Err(InternalProxyError::TargetsTooLarge { .. })
        ));
        let filtered = InternalAllowlist::from_targets_json(
            r#"[
                {"url":"https://allowed.example.com/path"},
                {"url":"http://plaintext.example.com/"},
                {"url":"https://non443.example.com:8443/"},
                {"url":"https://1.1.1.1/cdn-cgi/trace"},
                {"url":"https://127.0.0.1/admin"}
            ]"#,
        )
        .unwrap();
        assert_eq!(filtered.checks_hosts().len(), 1);
        assert!(filtered.is_allowed(InternalScope::Checks, "allowed.example.com"));
        assert!(!filtered.is_allowed(InternalScope::Checks, "plaintext.example.com"));
        assert!(!filtered.is_allowed(InternalScope::Checks, "non443.example.com"));
        assert!(!filtered.is_allowed(InternalScope::Checks, "1.1.1.1"));
        assert!(!filtered.is_allowed(InternalScope::Checks, "127.0.0.1"));

        // Built-in Claude hosts + resolver suffixes + representative targets.json domains.
        for valid in [
            "claude.ai",
            "claude.com",
            "api.anthropic.com",
            "0123456789abcdef.u.fastly-analytics.com",
            "fedcba9876543210.ipv4.surfsharkdns.com",
            "ab12cd34ef56.dns4.browserleaks.net",
            "ab12cd34ef56.dns6.browserleaks.net",
            "www.deepseek.com",
            "www.google.com",
            "github.com",
            "chatgpt.com",
            "generativelanguage.googleapis.com",
            "registry.npmjs.org",
            "mistral.ai",
            "http2.mlstatic.com",
        ] {
            assert!(
                allowlist.is_allowed(InternalScope::Checks, valid),
                "expected Checks to allow {valid}"
            );
        }

        // IP literal `1.1.1.1` from site-20 and updater-only/arbitrary domains MUST be rejected.
        for invalid in [
            "1.1.1.1",
            "downloads.claude.ai",
            "api.github.com",
            "release-assets.githubusercontent.com",
            "evil.example.com",
            "sub.claude.ai",
            "localhost",
            "127.0.0.1",
            "192.168.1.1",
        ] {
            assert!(
                !allowlist.is_allowed(InternalScope::Checks, invalid),
                "expected Checks to REJECT {invalid}"
            );
        }

        // Dynamic file loading from `Sources/ChecksWeb/targets.json` (when built under Cargo).
        if let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") {
            let targets_path = Path::new(manifest_dir).join("../Sources/ChecksWeb/targets.json");
            let loaded = InternalAllowlist::from_targets_file(&targets_path)
                .expect("dynamic load of Sources/ChecksWeb/targets.json must succeed");
            assert_eq!(loaded.checks_hosts(), allowlist.checks_hosts());
        }

        // Injected HashSet sanitizes away IP literals, loopback, and local domains.
        let mut injected = HashSet::new();
        injected.insert("custom-probe.example.org".to_string());
        injected.insert("1.1.1.1".to_string());
        injected.insert("127.0.0.1".to_string());
        injected.insert("10.0.0.5".to_string());
        injected.insert("localhost".to_string());
        injected.insert("printer.local".to_string());
        let custom = InternalAllowlist::with_checks_hosts(injected);
        assert!(custom.is_allowed(InternalScope::Checks, "custom-probe.example.org"));
        assert!(custom.is_allowed(InternalScope::Checks, "claude.ai"));
        assert!(!custom.is_allowed(InternalScope::Checks, "1.1.1.1"));
        assert!(!custom.is_allowed(InternalScope::Checks, "127.0.0.1"));
        assert!(!custom.is_allowed(InternalScope::Checks, "10.0.0.5"));
        assert!(!custom.is_allowed(InternalScope::Checks, "localhost"));
        assert!(!custom.is_allowed(InternalScope::Checks, "printer.local"));
    }

    #[test]
    fn updater_scope_allows_only_five_exact_hosts() {
        let allowlist = InternalAllowlist::bundled_default();

        for valid in [
            "api.anthropic.com",
            "downloads.claude.ai",
            "github.com",
            "api.github.com",
            "release-assets.githubusercontent.com",
            "API.GITHUB.COM",
        ] {
            assert!(
                allowlist.is_allowed(InternalScope::Updater, valid),
                "expected Updater to allow {valid}"
            );
        }

        for invalid in [
            "claude.ai",
            "claude.com",
            "sub.api.anthropic.com",
            "evil.downloads.claude.ai",
            "sub.github.com",
            "raw.githubusercontent.com",
            "objects.githubusercontent.com",
            "0123456789abcdef.u.fastly-analytics.com",
            "www.google.com",
            "1.1.1.1",
            "127.0.0.1",
        ] {
            assert!(
                !allowlist.is_allowed(InternalScope::Updater, invalid),
                "expected Updater to REJECT {invalid}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // 2. Non-443, IP-Literal, Loopback/RFC1918 & Constant-Time Auth Tests
    // -----------------------------------------------------------------------

    #[test]
    fn connect_authority_rejects_non_443_ip_literals_loopback_and_rfc1918() {
        assert_eq!(
            parse_connect_authority_443("API.Anthropic.COM:443").as_deref(),
            Some("api.anthropic.com")
        );

        for bad in [
            // Non-443 ports & malformed ports
            "api.anthropic.com:80",
            "api.anthropic.com:8443",
            "api.anthropic.com:7893",
            "api.anthropic.com:17893",
            "api.anthropic.com:0",
            "api.anthropic.com:0443",
            "api.anthropic.com:+443",
            "api.anthropic.com",
            "api.anthropic.com:",
            "api.anthropic.com:443:443",
            // IPv4 literals (public, loopback, RFC1918, CGNAT, link-local, Fake-IP)
            "1.1.1.1:443",
            "8.8.8.8:443",
            "127.0.0.1:443",
            "0.0.0.0:443",
            "10.0.0.1:443",
            "172.16.0.1:443",
            "192.168.1.1:443",
            "169.254.169.254:443",
            "100.64.0.1:443",
            "198.18.0.1:443",
            // IPv6 literals
            "[::1]:443",
            "::1:443",
            "[2606:4700:4700::1111]:443",
            "[::ffff:127.0.0.1]:443",
            // Obfuscated numeric / hex / octal IPv4 forms
            "127.1:443",
            "10.1:443",
            "2130706433:443",
            "0x7f000001:443",
            "0x7f.0.0.1:443",
            "0177.0.0.1:443",
            // Local / internal / reverse DNS / malformed domains
            "localhost:443",
            "sub.localhost:443",
            "macbook.local:443",
            "service.internal:443",
            "router.home.arpa:443",
            "nas.lan:443",
            "1.0.0.127.in-addr.arpa:443",
            "1.0.0.0.ip6.arpa:443",
            "claude.ai.:443",
            ".claude.ai:443",
            "bad..claude.ai:443",
            "-bad.claude.ai:443",
            "bad_host.claude.ai:443",
            "user@claude.ai:443",
            "claude.ai/path:443",
        ] {
            assert_eq!(
                parse_connect_authority_443(bad),
                None,
                "expected authority to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn constant_time_auth_accepts_valid_and_rejects_tampered_tokens_without_leaking() {
        let tokens = test_tokens();

        // Debug representation must never leak any secret material.
        let dbg = format!("{tokens:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("resolver-token"));
        assert!(!dbg.contains("checks-token"));
        assert!(!dbg.contains("updater-token"));

        // Valid Basic headers for each scope.
        for scope in InternalScope::ALL {
            let hdr = tokens.proxy_authorization_value(scope);
            assert_eq!(tokens.authenticate_header(hdr.as_bytes()), Some(scope));
            let lower_scheme = hdr.replacen("Basic ", "basic ", 1);
            assert_eq!(
                tokens.authenticate_header(lower_scheme.as_bytes()),
                Some(scope)
            );
        }

        let encode = |s: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
            )
        };

        for bad in [
            "".to_string(),
            "Basic".to_string(),
            "Basic ".to_string(),
            "Bearer resolver-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaa0001".to_string(),
            "Basic !!!not-base64!!!".to_string(),
            encode("resolver"),
            encode(":resolver-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaa0001"),
            encode("resolver:"),
            encode("Resolver:resolver-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaa0001"),
            encode("admin:resolver-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaa0001"),
            encode("checks:resolver-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaa0001"),
            encode("updater:checks-token-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb0002"),
            encode("resolver:Xesolver-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaa0001"),
            encode("resolver:resolver-token-aaaaaaaaaaXaaaaaaaaaaaaaaaaa0001"),
            encode("resolver:resolver-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaa0002"),
            encode("resolver:resolver-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaa000"),
            encode("resolver:resolver-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaa0001x"),
        ] {
            assert_eq!(
                tokens.authenticate_header(bad.as_bytes()),
                None,
                "expected auth rejection for header: {bad}"
            );
        }

        let generated = InternalScopeTokens::generate().unwrap();
        assert_ne!(
            generated.token_for(InternalScope::Resolver),
            generated.token_for(InternalScope::Checks)
        );
        assert_ne!(
            generated.token_for(InternalScope::Checks),
            generated.token_for(InternalScope::Updater)
        );
    }

    // -----------------------------------------------------------------------
    // 3. End-to-End HTTP Rejection, Header Stripping, External & Managed SOCKS5
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn listener_1b_enforces_405_407_403_400_and_strips_proxy_auth_upstream() {
        let (up_port, hdr_rx, up_task) =
            spawn_mock_external_upstream(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
        let clock = Arc::new(VirtualClock::from_secs(1_000));
        let gate = Gate::new(
            GateConfig::new(UpstreamMode::ExternalPlain { port: up_port }).with_clock(clock),
        );
        assert!(gate.permit(2_000 * NS_PER_SEC, "test permit"));

        let tokens = test_tokens();
        let allowlist = Arc::new(InternalAllowlist::bundled_default());
        let server = InternalProxyServer::bind(Arc::clone(&gate), Arc::clone(&tokens), allowlist)
            .await
            .unwrap();
        let handle = server.spawn();
        let addr = handle.local_addr();

        // 1. Plaintext GET -> 405 Method Not Allowed (with Allow: CONNECT).
        {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(b"GET http://claude.ai/ HTTP/1.1\r\nHost: claude.ai\r\n\r\n")
                .await
                .unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
                "{resp}"
            );
            assert!(resp.contains("Allow: CONNECT\r\n"));
        }

        // 2. Lowercase "connect" -> 405.
        {
            let mut c = TcpStream::connect(addr).await.unwrap();
            let auth = tokens.proxy_authorization_value(InternalScope::Checks);
            let req = format!(
                "connect claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nProxy-Authorization: {auth}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
                "{resp}"
            );
        }

        // 3. Missing auth -> 407 without leaking any token/scope info.
        {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(b"CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
                .await
                .unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"),
                "{resp}"
            );
            assert!(!resp.contains("checks-token"));
            assert!(!resp.contains("resolver-token"));
        }

        // 4. Bad auth -> 407 without leaking token or scope.
        {
            let mut c = TcpStream::connect(addr).await.unwrap();
            let bad = base64::engine::general_purpose::STANDARD.encode(b"checks:wrong-secret");
            let req = format!(
                "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nProxy-Authorization: Basic {bad}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"),
                "{resp}"
            );
            assert!(!resp.contains("wrong-secret"));
            assert!(!resp.contains("checks"));
        }

        // 4b. Duplicate Proxy-Authorization headers -> 407 even when both are valid.
        {
            let mut c = TcpStream::connect(addr).await.unwrap();
            let auth = tokens.proxy_authorization_value(InternalScope::Checks);
            let req = format!(
                "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nProxy-Authorization: {auth}\r\nProxy-Authorization: {auth}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"),
                "{resp}"
            );
        }

        // 4c. Cross-scope privilege escalation -> 403 Forbidden.
        let resolver_auth = tokens.proxy_authorization_value(InternalScope::Resolver);
        let updater_auth = tokens.proxy_authorization_value(InternalScope::Updater);
        for (auth, target) in [
            (&resolver_auth, "claude.ai:443"),
            (&resolver_auth, "github.com:443"),
            (&updater_auth, "claude.ai:443"),
            (&updater_auth, "0123456789abcdef.u.fastly-analytics.com:443"),
        ] {
            let mut c = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {auth}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                "expected 403 for cross-scope target {target}, got {resp}"
            );
        }

        // 4d. Oversized header block (> 16 KiB) and too many headers (> 64) -> 431.
        {
            let mut c = TcpStream::connect(addr).await.unwrap();
            let pad = "a".repeat(MAX_CONNECT_HEADER_BYTES);
            let req = format!(
                "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nX-Pad: {pad}\r\n\r\n"
            );
            let _ = c.write_all(req.as_bytes()).await;
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
                "{resp}"
            );
        }
        {
            let mut c = TcpStream::connect(addr).await.unwrap();
            let mut req = format!(
                "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nProxy-Authorization: {}\r\n",
                tokens.proxy_authorization_value(InternalScope::Checks)
            );
            for i in 0..MAX_CONNECT_HEADERS {
                req.push_str(&format!("X-H-{i}: v\r\n"));
            }
            req.push_str("\r\n");
            let _ = c.write_all(req.as_bytes()).await;
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
                "{resp}"
            );
        }

        // 5. Valid auth + non-443 / IP literal / loopback / cross-scope -> 403 Forbidden.
        let checks_auth = tokens.proxy_authorization_value(InternalScope::Checks);
        for forbidden_target in [
            "claude.ai:80",
            "claude.ai:8443",
            "1.1.1.1:443",
            "127.0.0.1:443",
            "192.168.1.1:443",
            "10.0.0.1:443",
            "[::1]:443",
            "localhost:443",
            "downloads.claude.ai:443",
            "evil.example.com:443",
        ] {
            let mut c = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "CONNECT {forbidden_target} HTTP/1.1\r\nHost: {forbidden_target}\r\nProxy-Authorization: {checks_auth}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                "expected 403 for {forbidden_target}, got {resp}"
            );
        }

        // 6. Smuggling headers (Content-Length, Transfer-Encoding, mismatched Host, bare LF) -> 400.
        for bad_req in [
            format!(
                "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nContent-Length: 0\r\nProxy-Authorization: {checks_auth}\r\n\r\n"
            ),
            format!(
                "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nTransfer-Encoding: chunked\r\nProxy-Authorization: {checks_auth}\r\n\r\n"
            ),
            format!(
                "CONNECT claude.ai:443 HTTP/1.1\r\nHost: evil.example.com:443\r\nProxy-Authorization: {checks_auth}\r\n\r\n"
            ),
            format!(
                "CONNECT claude.ai:443 HTTP/1.1\nHost: claude.ai:443\r\nProxy-Authorization: {checks_auth}\r\n\r\n"
            ),
        ] {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(bad_req.as_bytes()).await.unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(resp.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{resp}");
        }

        // 7. Valid Checks CONNECT succeeds, strips Proxy-Authorization before upstream, and tunnels bytes.
        {
            let mut c = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nProxy-Authorization: {checks_auth}\r\nX-Extra-Client-Header: must-not-leak\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 200 Connection Established\r\n"),
                "{resp}"
            );

            // Confirm upstream received clean reconstructed CONNECT with ZERO Proxy-Authorization.
            let upstream_seen = hdr_rx.await.unwrap();
            assert_eq!(
                upstream_seen,
                "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"
            );
            assert!(!upstream_seen
                .to_ascii_lowercase()
                .contains("proxy-authorization"));
            assert!(!upstream_seen.contains("checks-token"));
            assert!(!upstream_seen.contains("must-not-leak"));

            // Echo payload through tunnel.
            let payload = b"hello-through-listener-1b-external-tunnel";
            c.write_all(payload).await.unwrap();
            let mut got = vec![0u8; payload.len()];
            c.read_exact(&mut got).await.unwrap();
            assert_eq!(got, payload);
        }

        up_task.await.unwrap();
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn listener_1b_never_forwards_upstream_407() {
        let (up_port, _hdr_rx, up_task) = spawn_mock_external_upstream(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"secret-upstream\"\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let clock = Arc::new(VirtualClock::from_secs(1_000));
        let gate = Gate::new(
            GateConfig::new(UpstreamMode::ExternalPlain { port: up_port }).with_clock(clock),
        );
        assert!(gate.permit(2_000 * NS_PER_SEC, "test permit"));
        let tokens = test_tokens();
        let handle = InternalProxyServer::bind(
            gate,
            Arc::clone(&tokens),
            Arc::new(InternalAllowlist::bundled_default()),
        )
        .await
        .unwrap()
        .spawn();

        let mut c = TcpStream::connect(handle.local_addr()).await.unwrap();
        let auth = tokens.proxy_authorization_value(InternalScope::Updater);
        let req = format!(
            "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let resp = read_http_response(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
        assert!(!resp.contains("407"));
        assert!(!resp.contains("Proxy-Authenticate"));
        assert!(!resp.contains("secret-upstream"));

        up_task.await.unwrap();
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn listener_1b_managed_socks5_uses_atyp_domain_256bit_auth_and_rejects_no_auth() {
        let up_user = "cm-session-user-0123456789abcdef";
        let up_pass = SessionSecret::from_str_checked(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let creds = Arc::new(ProxyCredentials::new(up_user, up_pass.clone()).unwrap());

        // Part A: Compliant RFC 1928/1929 SOCKS5 mock verifying ATYP=0x03 and exact credentials.
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let socks_port = listener.local_addr().unwrap().port();
        let expected_user = up_user.as_bytes().to_vec();
        let expected_pass = up_pass.expose_bytes().to_vec();

        let socks_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            s.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap();

            let mut ver_ulen = [0u8; 2];
            s.read_exact(&mut ver_ulen).await.unwrap();
            assert_eq!(ver_ulen[0], 0x01);
            let mut u = vec![0u8; usize::from(ver_ulen[1])];
            s.read_exact(&mut u).await.unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).await.unwrap();
            let mut p = vec![0u8; usize::from(plen[0])];
            s.read_exact(&mut p).await.unwrap();
            assert_eq!(u, expected_user);
            assert_eq!(p, expected_pass);
            s.write_all(&[0x01, 0x00]).await.unwrap();

            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr[..4], &[0x05, 0x01, 0x00, 0x03]); // CMD=CONNECT, ATYP=DOMAINNAME
            let mut host = vec![0u8; usize::from(hdr[4])];
            s.read_exact(&mut host).await.unwrap();
            let mut port_be = [0u8; 2];
            s.read_exact(&mut port_be).await.unwrap();
            assert_eq!(host, b"downloads.claude.ai");
            assert_eq!(u16::from_be_bytes(port_be), 443);

            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();

            let mut msg = [0u8; 16];
            s.read_exact(&mut msg).await.unwrap();
            s.write_all(&msg).await.unwrap();
        });

        let clock = Arc::new(VirtualClock::from_secs(1_000));
        let gate = Gate::new(
            GateConfig::new(UpstreamMode::ManagedAuth {
                port: socks_port,
                creds: Arc::clone(&creds),
            })
            .with_clock(clock),
        );
        assert!(gate.permit(2_000 * NS_PER_SEC, "test permit"));
        let tokens = test_tokens();
        let handle = InternalProxyServer::bind(
            Arc::clone(&gate),
            Arc::clone(&tokens),
            Arc::new(InternalAllowlist::bundled_default()),
        )
        .await
        .unwrap()
        .spawn();

        {
            let mut c = TcpStream::connect(handle.local_addr()).await.unwrap();
            let auth = tokens.proxy_authorization_value(InternalScope::Updater);
            let req = format!(
                "CONNECT downloads.claude.ai:443 HTTP/1.1\r\nHost: downloads.claude.ai:443\r\nProxy-Authorization: {auth}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 200 Connection Established\r\n"),
                "{resp}"
            );
            c.write_all(b"managed-socks-ok").await.unwrap();
            let mut echoed = [0u8; 16];
            c.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"managed-socks-ok");
        }
        socks_task.await.unwrap();

        // Part B: Broken upstream accepting 0x00 no-auth MUST fail closed (502).
        let bad_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let bad_port = bad_listener.local_addr().unwrap().port();
        let bad_socks = tokio::spawn(async move {
            let (mut s, _) = bad_listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            s.read_exact(&mut greeting).await.unwrap();
            let _ = s.write_all(&[0x05, 0x00]).await;
        });
        gate.set_upstream(
            UpstreamMode::ManagedAuth {
                port: bad_port,
                creds,
            },
            "switch to unauthenticated mock",
        );
        assert!(gate.permit(2_000 * NS_PER_SEC, "re-permit for negative test"));

        {
            let mut c = TcpStream::connect(handle.local_addr()).await.unwrap();
            let auth = tokens.proxy_authorization_value(InternalScope::Updater);
            let req = format!(
                "CONNECT downloads.claude.ai:443 HTTP/1.1\r\nHost: downloads.claude.ai:443\r\nProxy-Authorization: {auth}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
        }
        bad_socks.await.unwrap();
        handle.shutdown().await;
    }

    // -----------------------------------------------------------------------
    // 4. Shared Gate Revocation Fence, Sleep Expiry & Audit-Pause Preservation
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn gate_blocked_sleep_expiry_and_mid_tunnel_revocation_fail_closed() {
        let upstream_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let up_port = upstream_listener.local_addr().unwrap().port();
        let upstream_accepts = Arc::new(AtomicU64::new(0));
        let upstream_accepts_clone = Arc::clone(&upstream_accepts);

        let up_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = upstream_listener.accept().await else {
                    break;
                };
                upstream_accepts_clone.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut tmp = [0u8; 256];
                    while find_crlf_header_end(&req).is_none() {
                        let Ok(n) = s.read(&mut tmp).await else { return };
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&tmp[..n]);
                    }
                    let _ = s
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let clock = Arc::new(VirtualClock::from_secs(1_000));
        let gate = Gate::new(
            GateConfig::new(UpstreamMode::ExternalPlain { port: up_port })
                .with_clock(clock.clone()),
        );
        let tokens = test_tokens();
        let handle = InternalProxyServer::bind(
            Arc::clone(&gate),
            Arc::clone(&tokens),
            Arc::new(InternalAllowlist::bundled_default()),
        )
        .await
        .unwrap()
        .spawn();

        let resolver_auth = tokens.proxy_authorization_value(InternalScope::Resolver);
        let connect_req = format!(
            "CONNECT 0123456789abcdef.u.fastly-analytics.com:443 HTTP/1.1\r\nHost: 0123456789abcdef.u.fastly-analytics.com:443\r\nProxy-Authorization: {resolver_auth}\r\n\r\n"
        );

        // 1. Default-blocked Gate -> 503 Service Unavailable, ZERO upstream connects.
        {
            let mut c = TcpStream::connect(handle.local_addr()).await.unwrap();
            c.write_all(connect_req.as_bytes()).await.unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                "{resp}"
            );
            assert_eq!(upstream_accepts.load(Ordering::SeqCst), 0);
        }

        // 2. Permit until t = 1002.5s, then simulate macOS sleep jump to t = 1002.5s (strict `<` -> expired).
        assert!(gate.permit(1_000 * NS_PER_SEC + 2_500 * NS_PER_MS, "short lease"));
        clock.advance_ms(2_500);
        {
            let mut c = TcpStream::connect(handle.local_addr()).await.unwrap();
            c.write_all(connect_req.as_bytes()).await.unwrap();
            let resp = read_http_response(&mut c).await;
            assert!(
                resp.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                "{resp}"
            );
            assert_eq!(upstream_accepts.load(Ordering::SeqCst), 0);
        }

        // 3. Permit, establish tunnel, exercise audit_pause + resume with SHA-256 byte integrity,
        //    then revoke Gate mid-tunnel and verify immediate closure + zero post-revocation writes.
        assert!(gate.permit(clock.now_ns() + 10 * NS_PER_SEC, "active lease"));
        let mut client = TcpStream::connect(handle.local_addr()).await.unwrap();
        client.write_all(connect_req.as_bytes()).await.unwrap();
        let resp = read_http_response(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 200 Connection Established\r\n"),
            "{resp}"
        );

        // Pause for audit recheck (200ms), send bytes while paused, resume, verify byte-exact echo.
        let pause_deadline = clock.now_ns() + 200 * NS_PER_MS;
        assert!(gate.enter_audit_pause(pause_deadline, "ps recheck").is_some());

        let payload: Vec<u8> = (0u8..=255).cycle().take(16_384).collect();
        let expected_hash = Sha256::digest(&payload);
        client.write_all(&payload).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        assert!(gate.resume_audit_pause(None));
        let mut echoed = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
            .await
            .expect("echo after audit_pause resume timed out")
            .expect("echo read error");
        assert_eq!(Sha256::digest(&echoed), expected_hash);

        // Hard revoke Gate: active tunnel MUST close immediately with zero post-revocation bytes forwarded.
        gate.block("manual block during active tunnel");
        let upload_at_revoke = gate.upload_bytes();
        let download_at_revoke = gate.download_bytes();
        let _ = client.write_all(b"must-not-pass-after-revocation").await;
        let mut probe = [0u8; 64];
        let closed = tokio::time::timeout(Duration::from_secs(2), client.read(&mut probe))
            .await
            .expect("client should observe close after revocation");
        assert!(matches!(closed, Ok(0) | Err(_)));
        assert_eq!(gate.upload_bytes(), upload_at_revoke);
        assert_eq!(gate.download_bytes(), download_at_revoke);

        handle.shutdown().await;
        up_task.abort();
    }

    // -----------------------------------------------------------------------
    // 5. 32-Pending Isolation (Saturation NEVER Starves Listener 1A!)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn pending_limit_32_saturates_independently_without_starving_listener_1a() {
        let upstream_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let up_port = upstream_listener.local_addr().unwrap().port();
        let up_task = tokio::spawn(async move {
            // Serve both Listener 1A transparent L4 echo AND Listener 1B CONNECT echo.
            loop {
                let Ok((mut sock, _)) = upstream_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut first = [0u8; 1024];
                    let Ok(n) = sock.read(&mut first).await else { return };
                    if n == 0 {
                        return;
                    }
                    if first[..n].starts_with(b"CONNECT ") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                    } else {
                        let _ = sock.write_all(&first[..n]).await;
                    }
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(m) => {
                                if sock.write_all(&buf[..m]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let clock = Arc::new(VirtualClock::from_secs(1_000));
        let gate = Gate::new(
            GateConfig::new(UpstreamMode::ExternalPlain { port: up_port }).with_clock(clock),
        );
        assert!(gate.permit(2_000 * NS_PER_SEC, "test permit"));
        let tokens = test_tokens();

        // Real Listener 1A sharing the EXACT SAME `Arc<Gate>`!
        let listener_1a = Gate::bind_loopback(0).await.unwrap();
        let addr_1a = listener_1a.local_addr().unwrap();
        let gate_1a = Arc::clone(&gate);
        let task_1a = tokio::spawn(async move {
            let _ = gate_1a.serve_listener(listener_1a).await;
        });

        // Listener 1B sharing the EXACT SAME `Arc<Gate>` with independent MAX_INTERNAL_PENDING = 32!
        let server_1b = InternalProxyServer::bind_with_config(
            Arc::clone(&gate),
            Arc::clone(&tokens),
            Arc::new(InternalAllowlist::bundled_default()),
            InternalProxyConfig {
                max_pending: MAX_INTERNAL_PENDING,
                connect_header_timeout: Duration::from_secs(10),
                forbidden_app_port: Some(addr_1a.port()),
                ..InternalProxyConfig::default()
            },
        )
        .await
        .unwrap();
        assert_ne!(server_1b.local_port(), addr_1a.port());
        let handle_1b = server_1b.spawn();

        // Saturate all 32 pending permits on Listener 1B with stalled partial-header connections.
        let mut stalled = Vec::with_capacity(MAX_INTERNAL_PENDING);
        for _ in 0..MAX_INTERNAL_PENDING {
            let mut c = TcpStream::connect(handle_1b.local_addr()).await.unwrap();
            c.write_all(b"CONNECT claude.ai:443 HTTP/1.1\r\n")
                .await
                .unwrap();
            stalled.push(c);
        }

        tokio::time::timeout(Duration::from_secs(2), async {
            while handle_1b.pending_semaphore().available_permits() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("all 32 Listener 1B pending permits should be consumed");

        // 33rd connection to Listener 1B MUST be rejected immediately (EOF).
        {
            let mut overflow = TcpStream::connect(handle_1b.local_addr()).await.unwrap();
            let mut buf = [0u8; 32];
            let res = tokio::time::timeout(Duration::from_secs(1), overflow.read(&mut buf))
                .await
                .expect("33rd Listener 1B connection must close immediately");
            assert!(matches!(res, Ok(0) | Err(_)));
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while handle_1b.stats().rejected_pending_limit == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("rejected_pending_limit should increment");

        // Listener 1A's Gate pending queue MUST be 100% untouched (0 pending) and serve immediately!
        assert_eq!(gate.pending_connections(), 0);
        {
            let mut c1a = TcpStream::connect(addr_1a).await.unwrap();
            let msg = b"listener-1a-unstarved";
            c1a.write_all(msg).await.unwrap();
            let mut echoed = vec![0u8; msg.len()];
            tokio::time::timeout(Duration::from_secs(1), c1a.read_exact(&mut echoed))
                .await
                .expect("Listener 1A must not be starved by Listener 1B saturation")
                .unwrap();
            assert_eq!(echoed, msg);
        }

        // Drop 1 stalled Listener 1B client -> permit frees -> valid Listener 1B CONNECT succeeds!
        drop(stalled.pop());
        tokio::time::timeout(Duration::from_secs(2), async {
            while handle_1b.pending_semaphore().available_permits() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("dropping 1 stalled connection should free 1 Listener 1B permit");

        {
            let mut valid = TcpStream::connect(handle_1b.local_addr()).await.unwrap();
            let auth = tokens.proxy_authorization_value(InternalScope::Checks);
            let req = format!(
                "CONNECT claude.com:443 HTTP/1.1\r\nHost: claude.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
            );
            valid.write_all(req.as_bytes()).await.unwrap();
            let resp = read_http_response(&mut valid).await;
            assert!(
                resp.starts_with("HTTP/1.1 200 Connection Established\r\n"),
                "{resp}"
            );
        }

        drop(stalled);
        gate.close("test done");
        let _ = task_1a.await;
        handle_1b.shutdown().await;
        up_task.abort();
    }

    #[tokio::test]
    async fn dead_upstream_dial_returns_502_and_revokes_gate_generation() {
        // Reserve and immediately release an ephemeral loopback port so connect gets ECONNREFUSED.
        let dead_port = {
            let tmp = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .unwrap();
            tmp.local_addr().unwrap().port()
        };
        let clock = Arc::new(VirtualClock::from_secs(1_000));
        let gate = Gate::new(
            GateConfig::new(UpstreamMode::ExternalPlain { port: dead_port }).with_clock(clock),
        );
        assert!(gate.permit(2_000 * NS_PER_SEC, "test permit"));
        let gen_before = gate.generation();

        let tokens = test_tokens();
        let handle = InternalProxyServer::bind(
            Arc::clone(&gate),
            Arc::clone(&tokens),
            Arc::new(InternalAllowlist::bundled_default()),
        )
        .await
        .unwrap()
        .spawn();

        let mut c = TcpStream::connect(handle.local_addr()).await.unwrap();
        let auth = tokens.proxy_authorization_value(InternalScope::Updater);
        let req = format!(
            "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let resp = read_http_response(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
        assert_eq!(gate.phase(), FencePhase::Blocked);
        assert!(gate.generation() > gen_before);
        assert_eq!(handle.stats().upstream_errors, 1);

        handle.shutdown().await;
    }
}

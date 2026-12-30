//! Security protocol layer for `Gateway <-> Protection Helper` IPC and 3-layer
//! access control in Claude Monitor 0.7 (`cfc-gateway`).
//!
//! Implements:
//! 1. [`SessionSecret`]: per-session random proxy credential wrapper with
//!    unconditional `[REDACTED]` formatting in both [`fmt::Debug`] and
//!    [`fmt::Display`], zeroization on [`Drop`], and constant-time comparison
//!    ([`SessionSecret::ct_eq`]).
//! 2. [`HelperRequest`] / [`HelperResponse`] bounded wire protocol:
//!    - Strict length-prefixed framing ([`encode_frame`] / [`decode_frame`] /
//!      [`read_frame`] / [`write_frame`]) with hard limits
//!      [`MAX_IPC_FRAME`] (2 MiB for sanitized config bytes) and
//!      [`MAX_CMD_FRAME`] (8 KiB for control commands).
//!    - Fixed enum of allowed privileged actions ONLY
//!      (`ApplyManagedConfigBytes`, `StopManagedCore`, `QueryAuditSample`,
//!      `VerifyFirewallBaseline`) — zero filesystem paths accepted from the
//!      unprivileged gateway.
//!    - Independent helper-side config re-validation
//!      ([`validate_helper_config_payload`]) with closed-world whitelisting,
//!      duplicate-key rejection, nesting depth bounds, and explicit rejection of
//!      `tun`, `allow-lan`, external controllers, `script`, `proxy-providers`,
//!      `rule-providers`, unsafe DNS, and non-loopback listeners.
//! 3. 3-layer access control matrix ([`ClientRole`], [`ClientAction`],
//!    [`authorize_action`]) plus pure Darwin peer-credential predicates mirroring
//!    `Sources/resident.py`, `Sources/firewall_watch.py`, and the 0.7.0 M1
//!    security architecture.

#![forbid(unsafe_code)]

use crate::layer2::{volatile_zeroize_vec, ZeroizingArray};
use crate::types::{Event, MANAGED_UPSTREAM_PORT};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::hint::black_box;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// ---------------------------------------------------------------------------
// Wire Bounds & Security Constants
// ---------------------------------------------------------------------------

/// Strict maximum wire frame size in bytes for `ApplyManagedConfigBytes`
/// (`1 MiB`, matching `docs/M-1-ARCHITECTURE-DECISIONS.md` §0 & §3.3).
pub const MAX_IPC_FRAME: usize = 1024 * 1024;

/// Strict maximum raw config JSON byte size inside `ApplyManagedConfigBytes`
/// (`512 KiB`, matching `docs/M-1-ARCHITECTURE-DECISIONS.md` §0 & §3.3).
pub const MAX_MANAGED_CONFIG_BYTES: usize = 512 * 1024;

/// Strict maximum wire frame size in bytes for control commands (`8 KiB`).
pub const MAX_CMD_FRAME: usize = 8192;

/// Length in bytes of the big-endian `u32` frame length prefix.
pub const FRAME_HEADER_LEN: usize = 4;

/// Maximum JSON container nesting depth permitted in helper config payloads.
pub const MAX_CONFIG_JSON_DEPTH: usize = 16;

/// Maximum JSON value nodes permitted while parsing helper config payloads (prevents OOM DoS).
pub const MAX_CONFIG_JSON_NODES: usize = 65_536;

/// Maximum expanded string bytes permitted while parsing helper config payloads (4 MiB).
pub const MAX_CONFIG_EXPANDED_BYTES: usize = 4 * 1024 * 1024;

/// Maximum credential byte length (matches RFC 1929 SOCKS5 255-byte ceiling).
pub const MAX_SECRET_LEN: usize = 255;

/// Default CSPRNG entropy size in raw bytes for [`SessionSecret::generate`]
/// (256 bits, encoded as 64 lowercase hexadecimal ASCII bytes).
pub const SESSION_SECRET_ENTROPY_BYTES: usize = 32;

/// Maximum proxy leaf nodes permitted in a built-in managed Mihomo config.
pub const MAX_MANAGED_PROXIES: usize = 64;

/// Maximum proxy groups permitted in a built-in managed Mihomo config.
pub const MAX_MANAGED_GROUPS: usize = 16;

/// Maximum group-to-leaf DAG depth (counting leaf hop) permitted in a built-in managed Mihomo config.
pub const MAX_GROUP_DAG_DEPTH: usize = 4;

/// Protected macOS GID offset (`gid = 60000 + uid`, matching `resident.py` & `firewall_watch.py`).
pub const PROTECTED_GID_OFFSET: u32 = 60_000;

/// Hardcoded allowlisted health-check URLs for managed proxy groups (prevents SSRF).
pub const ALLOWED_TEST_URLS: &[&str] = &[
    "http://www.gstatic.com/generate_204",
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
];

const RESERVED_PROXY_NAMES: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "GLOBAL",
    "PASS",
    "COMPATIBLE",
];

const ALLOWED_UTLS_FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
];

const ALLOWED_TOP_LEVEL_KEYS: &[&str] = &[
    "mode",
    "allow-lan",
    "bind-address",
    "port",
    "socks-port",
    "mixed-port",
    "redir-port",
    "tproxy-port",
    "log-level",
    "ipv6",
    "find-process-mode",
    "tcp-concurrent",
    "unified-delay",
    "geo-auto-update",
    "geodata-mode",
    "profile",
    "tun",
    "dns",
    "proxies",
    "proxy-groups",
    "listeners",
    "rules",
];

const ALLOWED_VLESS_FIELDS: &[&str] = &[
    "name",
    "type",
    "server",
    "port",
    "uuid",
    "tls",
    "flow",
    "network",
    "servername",
    "udp",
    "client-fingerprint",
    "reality-opts",
    "packet-encoding",
    "skip-cert-verify",
    "alpn",
    "ws-opts",
    "grpc-opts",
];

const ALLOWED_TROJAN_FIELDS: &[&str] = &[
    "name",
    "type",
    "server",
    "port",
    "password",
    "sni",
    "network",
    "client-fingerprint",
    "alpn",
    "udp",
    "skip-cert-verify",
    "ws-opts",
    "grpc-opts",
];

const ALLOWED_SELECT_GROUP_FIELDS: &[&str] = &["name", "type", "proxies"];

const ALLOWED_FALLBACK_GROUP_FIELDS: &[&str] = &[
    "name",
    "type",
    "proxies",
    "url",
    "interval",
    "lazy",
    "timeout",
];

const SESSION_AUTH_PLACEHOLDER_PREFIX: &str = "__CFC_SESSION_";
const NODE_BUDGET_ERR_SENTINEL: &str = "__CFC_JSON_NODE_LIMIT__";
const BYTES_BUDGET_ERR_SENTINEL: &str = "__CFC_JSON_BYTES_LIMIT__";

const ALLOWED_LISTENER_FIELDS: &[&str] = &["name", "type", "listen", "port", "proxy", "udp"];

const ALLOWED_DNS_FIELDS: &[&str] = &[
    "enable",
    "ipv6",
    "use-hosts",
    "use-system-hosts",
    "enhanced-mode",
    "prefer-h3",
    "respect-rules",
    "nameserver",
    "proxy-server-nameserver",
    "default-nameserver",
    "fallback",
    "fallback-filter",
];

const REDACTED_TEXT: &str = "[REDACTED]";
const DEPTH_ERR_SENTINEL: &str = "__CFC_JSON_DEPTH_EXCEEDED__";
const DUP_KEY_ERR_PREFIX: &str = "__CFC_JSON_DUPLICATE_KEY__:";

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

/// Structured error type for IPC framing, secret handling, and helper validation.
///
/// Never embeds secret material in any variant or formatted output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    EmptySecret,
    SecretTooLong { len: usize, max: usize },
    InvalidSecretChar,
    RandomGenerationFailed(&'static str),
    InvalidFrameLimit { max_len: usize },
    EmptyFrame,
    FrameTooLarge { len: usize, max_len: usize },
    TruncatedHeader { actual: usize },
    TruncatedPayload { expected: usize, actual: usize },
    TrailingBytes { extra: usize },
    UnknownFrameKind(u8),
    FrameKindMismatch { expected: u8, actual: u8 },
    MalformedFrame(&'static str),
    MalformedJson(String),
    JsonDepthExceeded { max_depth: usize },
    DuplicateJsonKey(String),
    DigestMismatch,
    InvalidSha256Hex(&'static str),
    InvalidConfig(String),
    Io(String),
}

impl IpcError {
    /// Stable machine-readable error code for structured IPC replies and logs.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptySecret | Self::SecretTooLong { .. } | Self::InvalidSecretChar => {
                "E_INVALID_SECRET"
            }
            Self::RandomGenerationFailed(_) => "E_CSPRNG_FAILED",
            Self::InvalidFrameLimit { .. }
            | Self::EmptyFrame
            | Self::TruncatedHeader { .. }
            | Self::TruncatedPayload { .. }
            | Self::TrailingBytes { .. }
            | Self::MalformedFrame(_) => "E_MALFORMED_FRAME",
            Self::FrameTooLarge { .. } => "E_FRAME_TOO_LARGE",
            Self::UnknownFrameKind(_) | Self::FrameKindMismatch { .. } => "E_UNKNOWN_FRAME_KIND",
            Self::MalformedJson(_) => "E_MALFORMED_JSON",
            Self::JsonDepthExceeded { .. } => "E_JSON_DEPTH_EXCEEDED",
            Self::DuplicateJsonKey(_) => "E_DUPLICATE_JSON_KEY",
            Self::DigestMismatch => "E_DIGEST_MISMATCH",
            Self::InvalidSha256Hex(_) => "E_INVALID_DIGEST",
            Self::InvalidConfig(_) => "E_INVALID_CONFIG",
            Self::Io(_) => "E_IPC_IO",
        }
    }
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySecret => f.write_str("session secret must not be empty"),
            Self::SecretTooLong { len, max } => {
                write!(f, "session secret length {len} exceeds maximum {max}")
            }
            Self::InvalidSecretChar => {
                f.write_str("session secret contains forbidden control character (NUL/CR/LF)")
            }
            Self::RandomGenerationFailed(reason) => {
                write!(f, "failed to generate random session secret: {reason}")
            }
            Self::InvalidFrameLimit { max_len } => {
                write!(
                    f,
                    "invalid frame limit {max_len} (must be in 1..={MAX_IPC_FRAME})"
                )
            }
            Self::EmptyFrame => f.write_str("empty IPC frame rejected"),
            Self::FrameTooLarge { len, max_len } => {
                write!(f, "IPC frame size {len} exceeds limit {max_len}")
            }
            Self::TruncatedHeader { actual } => {
                write!(
                    f,
                    "truncated IPC frame header: got {actual} bytes, need {FRAME_HEADER_LEN}"
                )
            }
            Self::TruncatedPayload { expected, actual } => {
                write!(
                    f,
                    "truncated IPC frame payload: got {actual} bytes, expected {expected}"
                )
            }
            Self::TrailingBytes { extra } => {
                write!(f, "unexpected {extra} trailing bytes after IPC frame")
            }
            Self::UnknownFrameKind(kind) => write!(f, "unknown IPC frame kind 0x{kind:02x}"),
            Self::FrameKindMismatch { expected, actual } => {
                write!(
                    f,
                    "IPC frame kind mismatch: header 0x{expected:02x}, payload 0x{actual:02x}"
                )
            }
            Self::MalformedFrame(detail) => write!(f, "malformed IPC frame: {detail}"),
            Self::MalformedJson(detail) => write!(f, "malformed IPC JSON: {detail}"),
            Self::JsonDepthExceeded { max_depth } => {
                write!(f, "JSON nesting depth exceeds maximum {max_depth}")
            }
            Self::DuplicateJsonKey(key) => {
                write!(f, "duplicate JSON key rejected: {key}")
            }
            Self::DigestMismatch => f.write_str("payload SHA-256 digest mismatch"),
            Self::InvalidSha256Hex(field) => {
                write!(f, "{field} must be a 64-character lowercase SHA-256 hex string")
            }
            Self::InvalidConfig(detail) => write!(f, "helper config validation failed: {detail}"),
            Self::Io(detail) => write!(f, "IPC I/O error: {detail}"),
        }
    }
}

impl std::error::Error for IpcError {}

// ---------------------------------------------------------------------------
// 1. SessionSecret (Redacted Debug/Display, Zeroized on Drop, Constant-Time Eq)
// ---------------------------------------------------------------------------

/// Constant-time byte-slice equality check without short-circuiting on content
/// mismatches.
///
/// Accumulates XOR differences across the full length and passes the accumulator
/// through [`std::hint::black_box`] to inhibit compiler branch insertion.
pub fn ct_eq_slices(a: &[u8], b: &[u8]) -> bool {
    let len_mismatch = (a.len() ^ b.len()) != 0;
    let max_len = a.len().max(b.len());
    let mut diff: u8 = 0;
    for idx in 0..max_len {
        let ba = a.get(idx).copied().unwrap_or(0);
        let bb = b.get(idx).copied().unwrap_or(0);
        diff |= black_box(ba ^ bb);
    }
    let final_diff = black_box(diff);
    !len_mismatch && final_diff == 0
}

/// Wrapper around a per-session random proxy credential.
///
/// Security invariants:
/// - Both [`fmt::Debug`] and [`fmt::Display`] unconditionally output
///   `[REDACTED]` without leaking content or length.
/// - Does NOT implement `Serialize` so it cannot accidentally enter console
///   broadcasts, logs, or error DTOs.
/// - Equality ([`SessionSecret::ct_eq`], [`SessionSecret::ct_eq_bytes`], and
///   [`PartialEq`]) runs in constant time.
/// - Underlying bytes are overwritten with zeroes on [`Drop`].
#[derive(Clone)]
pub struct SessionSecret {
    bytes: Vec<u8>,
}

impl SessionSecret {
    /// Wrap raw credential bytes, rejecting empty secrets, secrets exceeding
    /// [`MAX_SECRET_LEN`], and control characters / `:` that could enable
    /// HTTP Basic-Auth header injection or `user:pass` delimiter confusion.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, IpcError> {
        let mut bytes = bytes.into();
        if bytes.is_empty() {
            return Err(IpcError::EmptySecret);
        }
        if bytes.len() > MAX_SECRET_LEN {
            let len = bytes.len();
            zeroize_vec(&mut bytes);
            return Err(IpcError::SecretTooLong {
                len,
                max: MAX_SECRET_LEN,
            });
        }
        if bytes.iter().any(|&b| b < 0x20 || b == 0x7f || b == b':') {
            zeroize_vec(&mut bytes);
            return Err(IpcError::InvalidSecretChar);
        }
        Ok(Self { bytes })
    }

    /// Convenience constructor for UTF-8 credential strings.
    pub fn from_str_checked(s: &str) -> Result<Self, IpcError> {
        Self::new(s.as_bytes().to_vec())
    }

    /// Generate a fresh 256-bit CSPRNG credential from `/dev/urandom`, encoded
    /// as 64 lowercase hexadecimal ASCII characters.
    pub fn generate() -> Result<Self, IpcError> {
        let mut raw = ZeroizingArray::<SESSION_SECRET_ENTROPY_BYTES>::zeroed();
        let mut urandom = File::open("/dev/urandom")
            .map_err(|_| IpcError::RandomGenerationFailed("cannot open /dev/urandom"))?;
        urandom
            .read_exact(raw.as_mut_slice())
            .map_err(|_| IpcError::RandomGenerationFailed("short read from /dev/urandom"))?;
        let hex = encode_hex_lower(raw.as_slice());
        drop(raw);
        Self::new(hex.into_bytes())
    }

    /// Constant-time equality comparison against another [`SessionSecret`].
    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq_slices(&self.bytes, &other.bytes)
    }

    /// Constant-time equality comparison against candidate credential bytes.
    pub fn ct_eq_bytes(&self, candidate: &[u8]) -> bool {
        ct_eq_slices(&self.bytes, candidate)
    }

    /// Explicitly expose the raw credential bytes for wire authentication
    /// (e.g. RFC 1929 SOCKS5 or HTTP `Proxy-Authorization` encoding).
    ///
    /// Callers MUST NOT log or persist the returned slice.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Byte length of the underlying credential.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Always `false` for constructed secrets, provided for Clippy symmetry.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Non-reversible domain-separated SHA-256 fingerprint safe for logs and
    /// rotation tracking.
    pub fn fingerprint_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"cfc-session-secret-v1:");
        hasher.update(&self.bytes);
        encode_hex_lower(&hasher.finalize())
    }
}

impl fmt::Debug for SessionSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_TEXT)
    }
}

impl fmt::Display for SessionSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_TEXT)
    }
}

impl PartialEq for SessionSecret {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for SessionSecret {}

fn zeroize_vec(buf: &mut Vec<u8>) {
    volatile_zeroize_vec(buf);
}

impl Drop for SessionSecret {
    fn drop(&mut self) {
        zeroize_vec(&mut self.bytes);
    }
}

// ---------------------------------------------------------------------------
// Hashing Helpers
// ---------------------------------------------------------------------------

/// Compute lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex_lower(&digest)
}

/// Returns `true` iff `s` is an exact 64-character lowercase hexadecimal string.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// 2A. Bounded Length-Prefixed Framing
// ---------------------------------------------------------------------------

fn validate_frame_limit(max_len: usize) -> Result<(), IpcError> {
    if max_len == 0 || max_len > MAX_IPC_FRAME {
        return Err(IpcError::InvalidFrameLimit { max_len });
    }
    Ok(())
}

/// Encode `payload` with a 4-byte big-endian length prefix, enforcing
/// `0 < payload.len() <= max_len <= MAX_IPC_FRAME`.
pub fn encode_frame(payload: &[u8], max_len: usize) -> Result<Vec<u8>, IpcError> {
    validate_frame_limit(max_len)?;
    if payload.is_empty() {
        return Err(IpcError::EmptyFrame);
    }
    if payload.len() > max_len {
        return Err(IpcError::FrameTooLarge {
            len: payload.len(),
            max_len,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        len: payload.len(),
        max_len,
    })?;
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode a single length-prefixed frame from `buf`, returning
/// `(payload, remaining_bytes)` while enforcing strict bounds prior to slicing.
pub fn decode_frame(buf: &[u8], max_len: usize) -> Result<(&[u8], &[u8]), IpcError> {
    validate_frame_limit(max_len)?;
    if buf.len() < FRAME_HEADER_LEN {
        return Err(IpcError::TruncatedHeader { actual: buf.len() });
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if len > max_len {
        return Err(IpcError::FrameTooLarge { len, max_len });
    }
    let avail = buf.len() - FRAME_HEADER_LEN;
    if avail < len {
        return Err(IpcError::TruncatedPayload {
            expected: len,
            actual: avail,
        });
    }
    let end = FRAME_HEADER_LEN + len;
    Ok((&buf[FRAME_HEADER_LEN..end], &buf[end..]))
}

/// Write a bounded length-prefixed frame to `writer`.
pub fn write_frame<W: Write>(
    writer: &mut W,
    payload: &[u8],
    max_len: usize,
) -> Result<(), IpcError> {
    let encoded = encode_frame(payload, max_len)?;
    writer
        .write_all(&encoded)
        .map_err(|e| IpcError::Io(e.to_string()))
}

fn read_exact_bounded<R: Read>(
    reader: &mut R,
    expected: usize,
    prefix: Option<u8>,
) -> Result<Vec<u8>, IpcError> {
    let remaining = if prefix.is_some() {
        expected.saturating_sub(1)
    } else {
        expected
    };
    let mut out = Vec::with_capacity(expected.min(8192));
    if let Some(b) = prefix {
        out.push(b);
    }
    let mut chunk = [0u8; 8192];
    let mut got = 0usize;
    while got < remaining {
        let want = (remaining - got).min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => {
                zeroize_vec(&mut out);
                return Err(IpcError::TruncatedPayload {
                    expected,
                    actual: out.len(),
                });
            }
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                got += n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                zeroize_vec(&mut out);
                return Err(IpcError::Io(e.to_string()));
            }
        }
    }
    Ok(out)
}

/// Read a bounded length-prefixed frame from `reader`, validating the 4-byte
/// length header BEFORE allocating and growing incrementally so truncated
/// headers cannot trigger upfront multi-megabyte allocation amplification.
pub fn read_frame<R: Read>(reader: &mut R, max_len: usize) -> Result<Vec<u8>, IpcError> {
    validate_frame_limit(max_len)?;
    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut read_so_far = 0;
    while read_so_far < FRAME_HEADER_LEN {
        match reader.read(&mut header[read_so_far..]) {
            Ok(0) => return Err(IpcError::TruncatedHeader { actual: read_so_far }),
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(IpcError::Io(e.to_string())),
        }
    }
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if len > max_len {
        return Err(IpcError::FrameTooLarge { len, max_len });
    }
    read_exact_bounded(reader, len, None)
}

// ---------------------------------------------------------------------------
// 2B. HelperRequest / HelperResponse Fixed Privileged Wire Protocol
// ---------------------------------------------------------------------------

/// Wire discriminator byte placed immediately after the 4-byte length prefix so
/// the receiver can enforce per-action size limits (`MAX_CMD_FRAME` vs
/// `MAX_IPC_FRAME`) BEFORE allocating or parsing the payload.
///
/// Tag assignments are explicitly deconflicted from M3 extended `cm-helper` RPCs
/// (`docs/M-1-ARCHITECTURE-DECISIONS.md` §3.3):
/// - `0x01..0x03`: Hello / HelloAck / Heartbeat (M3)
/// - `0x10`: ApplyManagedConfigBytes (M1/M3)
/// - `0x11`: StopManagedCore (M1/M3)
/// - `0x12..0x16`: GetConfigs / GetProxies / ProxySelect / DelayProbe / Shutdown (M3)
/// - `0x17`: QueryAuditSample (M1/M3)
/// - `0x18`: VerifyFirewallBaseline (M1/M3)
/// - `0x20`: Response (M1/M3)
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameKind {
    ApplyManagedConfigBytes = 0x10,
    StopManagedCore = 0x11,
    QueryAuditSample = 0x17,
    VerifyFirewallBaseline = 0x18,
    Response = 0x20,
}

impl FrameKind {
    /// Parse a wire tag byte into a known [`FrameKind`].
    pub const fn from_byte(b: u8) -> Result<Self, IpcError> {
        match b {
            0x10 => Ok(Self::ApplyManagedConfigBytes),
            0x11 => Ok(Self::StopManagedCore),
            0x17 => Ok(Self::QueryAuditSample),
            0x18 => Ok(Self::VerifyFirewallBaseline),
            0x20 => Ok(Self::Response),
            other => Err(IpcError::UnknownFrameKind(other)),
        }
    }

    /// Strict maximum frame payload size permitted for this frame kind.
    pub const fn max_frame_len(self) -> usize {
        match self {
            Self::ApplyManagedConfigBytes => MAX_IPC_FRAME,
            Self::StopManagedCore
            | Self::QueryAuditSample
            | Self::VerifyFirewallBaseline
            | Self::Response => MAX_CMD_FRAME,
        }
    }
}

/// Fixed enum of the ONLY privileged actions the unprivileged gateway may
/// request from the root Protection Helper.
///
/// Security invariant: NO filesystem paths are accepted in any variant.
/// Managed configuration is transmitted exclusively as bounded raw UTF-8 JSON
/// bytes ([`HelperRequest::ApplyManagedConfigBytes`]) and independently
/// re-validated by the helper via [`validate_helper_config_payload`].
///
/// [`fmt::Debug`] redacts raw `config_bytes` so proxy UUIDs/passwords never
/// leak into gateway or helper logs.
#[derive(Clone, PartialEq, Eq)]
pub enum HelperRequest {
    /// Stream sanitized built-in Mihomo JSON config bytes to the root helper
    /// for independent re-validation and atomic deployment.
    ApplyManagedConfigBytes {
        request_id: u64,
        config_bytes: Vec<u8>,
        expected_sha256: String,
    },
    /// Terminate the managed Mihomo core and wipe its runtime config/epoch.
    StopManagedCore { request_id: u64 },
    /// Request a fresh PF + protected process-tree (+ optional Santa) audit sample.
    QueryAuditSample { request_id: u64 },
    /// Verify the live PF parent rules and user-scoped anchor match expected
    /// baseline SHA-256 digests (`firewall_watch.py::signature`).
    VerifyFirewallBaseline {
        request_id: u64,
        expected_parent_sha256: String,
        expected_anchor_sha256: String,
    },
}

impl Drop for HelperRequest {
    fn drop(&mut self) {
        if let Self::ApplyManagedConfigBytes { config_bytes, .. } = self {
            zeroize_vec(config_bytes);
        }
    }
}

impl fmt::Debug for HelperRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApplyManagedConfigBytes {
                request_id,
                config_bytes,
                expected_sha256,
            } => f
                .debug_struct("ApplyManagedConfigBytes")
                .field("request_id", request_id)
                .field("config_bytes_len", &config_bytes.len())
                .field("config_bytes", &REDACTED_TEXT)
                .field("expected_sha256", expected_sha256)
                .finish(),
            Self::StopManagedCore { request_id } => f
                .debug_struct("StopManagedCore")
                .field("request_id", request_id)
                .finish(),
            Self::QueryAuditSample { request_id } => f
                .debug_struct("QueryAuditSample")
                .field("request_id", request_id)
                .finish(),
            Self::VerifyFirewallBaseline {
                request_id,
                expected_parent_sha256,
                expected_anchor_sha256,
            } => f
                .debug_struct("VerifyFirewallBaseline")
                .field("request_id", request_id)
                .field("expected_parent_sha256", expected_parent_sha256)
                .field("expected_anchor_sha256", expected_anchor_sha256)
                .finish(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyConfigMetaWire {
    request_id: u64,
    expected_sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ControlCommandWire {
    StopManagedCore {
        request_id: u64,
    },
    QueryAuditSample {
        request_id: u64,
    },
    VerifyFirewallBaseline {
        request_id: u64,
        expected_parent_sha256: String,
        expected_anchor_sha256: String,
    },
}

impl HelperRequest {
    /// Construct [`HelperRequest::ApplyManagedConfigBytes`] with automatically
    /// computed `expected_sha256`.
    pub fn apply_managed_config_bytes(request_id: u64, config_bytes: Vec<u8>) -> Self {
        let expected_sha256 = sha256_hex(&config_bytes);
        Self::ApplyManagedConfigBytes {
            request_id,
            config_bytes,
            expected_sha256,
        }
    }

    /// Construct [`HelperRequest::StopManagedCore`].
    pub const fn stop_managed_core(request_id: u64) -> Self {
        Self::StopManagedCore { request_id }
    }

    /// Construct [`HelperRequest::QueryAuditSample`].
    pub const fn query_audit_sample(request_id: u64) -> Self {
        Self::QueryAuditSample { request_id }
    }

    /// Construct [`HelperRequest::VerifyFirewallBaseline`].
    pub fn verify_firewall_baseline(
        request_id: u64,
        expected_parent_sha256: impl Into<String>,
        expected_anchor_sha256: impl Into<String>,
    ) -> Self {
        Self::VerifyFirewallBaseline {
            request_id,
            expected_parent_sha256: expected_parent_sha256.into(),
            expected_anchor_sha256: expected_anchor_sha256.into(),
        }
    }

    /// Canonical snake_case action name for audit logs.
    pub const fn action_name(&self) -> &'static str {
        match self {
            Self::ApplyManagedConfigBytes { .. } => "apply_managed_config_bytes",
            Self::StopManagedCore { .. } => "stop_managed_core",
            Self::QueryAuditSample { .. } => "query_audit_sample",
            Self::VerifyFirewallBaseline { .. } => "verify_firewall_baseline",
        }
    }

    /// Correlation identifier for this request.
    pub const fn request_id(&self) -> u64 {
        match self {
            Self::ApplyManagedConfigBytes { request_id, .. }
            | Self::StopManagedCore { request_id }
            | Self::QueryAuditSample { request_id }
            | Self::VerifyFirewallBaseline { request_id, .. } => *request_id,
        }
    }

    /// Wire [`FrameKind`] tag for this request variant.
    pub const fn frame_kind(&self) -> FrameKind {
        match self {
            Self::ApplyManagedConfigBytes { .. } => FrameKind::ApplyManagedConfigBytes,
            Self::StopManagedCore { .. } => FrameKind::StopManagedCore,
            Self::QueryAuditSample { .. } => FrameKind::QueryAuditSample,
            Self::VerifyFirewallBaseline { .. } => FrameKind::VerifyFirewallBaseline,
        }
    }

    /// Strict wire size ceiling for this request variant.
    pub const fn max_frame_len(&self) -> usize {
        self.frame_kind().max_frame_len()
    }

    /// Perform full helper-side validation on this request, including
    /// independent [`validate_helper_config_payload`] for config updates and
    /// SHA-256 format/integrity checks.
    pub fn validate_for_helper(&self) -> Result<Option<ValidatedConfigSummary>, IpcError> {
        match self {
            Self::ApplyManagedConfigBytes {
                config_bytes,
                expected_sha256,
                ..
            } => {
                if !is_valid_sha256_hex(expected_sha256) {
                    return Err(IpcError::InvalidSha256Hex("expected_sha256"));
                }
                let actual = sha256_hex(config_bytes);
                if !ct_eq_slices(actual.as_bytes(), expected_sha256.as_bytes()) {
                    return Err(IpcError::DigestMismatch);
                }
                let summary = validate_helper_config_payload(config_bytes)?;
                Ok(Some(summary))
            }
            Self::StopManagedCore { .. } | Self::QueryAuditSample { .. } => Ok(None),
            Self::VerifyFirewallBaseline {
                expected_parent_sha256,
                expected_anchor_sha256,
                ..
            } => {
                if !is_valid_sha256_hex(expected_parent_sha256) {
                    return Err(IpcError::InvalidSha256Hex("expected_parent_sha256"));
                }
                if !is_valid_sha256_hex(expected_anchor_sha256) {
                    return Err(IpcError::InvalidSha256Hex("expected_anchor_sha256"));
                }
                Ok(None)
            }
        }
    }
}

/// Structured, secret-free response emitted by the root Protection Helper.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperResponse {
    /// Result of `ApplyManagedConfigBytes`.
    ///
    /// Carries only the non-reversible `credential_fingerprint`, never raw
    /// credential bytes.
    ManagedConfigApplied {
        request_id: u64,
        config_sha256: String,
        managed_epoch: String,
        upstream_port: u16,
        credential_fingerprint: String,
    },
    /// Result of `StopManagedCore`.
    ManagedCoreStopped { request_id: u64, was_running: bool },
    /// Result of `QueryAuditSample`.
    AuditSample {
        request_id: u64,
        ok: bool,
        checked_monotonic_secs: f64,
        process_count: i64,
        recheck_ps: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        santa_ok: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Result of `VerifyFirewallBaseline`.
    FirewallBaselineVerified {
        request_id: u64,
        ok: bool,
        parent_sha256: String,
        anchor_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Fail-closed structured error response.
    Error {
        request_id: u64,
        code: String,
        message: String,
    },
}

impl HelperResponse {
    /// Correlation identifier copied from the originating [`HelperRequest`].
    pub const fn request_id(&self) -> u64 {
        match self {
            Self::ManagedConfigApplied { request_id, .. }
            | Self::ManagedCoreStopped { request_id, .. }
            | Self::AuditSample { request_id, .. }
            | Self::FirewallBaselineVerified { request_id, .. }
            | Self::Error { request_id, .. } => *request_id,
        }
    }

    /// Convert an [`HelperResponse::AuditSample`] into the canonical policy
    /// state-machine [`Event::AuditSample`].
    pub fn to_policy_event(&self) -> Option<Event> {
        match self {
            Self::AuditSample {
                ok,
                checked_monotonic_secs,
                process_count,
                recheck_ps,
                santa_ok,
                reason,
                ..
            } => Some(Event::AuditSample {
                ok: *ok,
                checked: *checked_monotonic_secs,
                count: *process_count,
                recheck_ps: *recheck_ps,
                reason: reason.clone(),
                channel_closed: false,
                santa_ok: *santa_ok,
            }),
            _ => None,
        }
    }
}

/// Encode a [`HelperRequest`] into a length-prefixed wire frame enforcing
/// `MAX_IPC_FRAME` for `ApplyManagedConfigBytes` and `MAX_CMD_FRAME` for all
/// control commands.
pub fn encode_request(req: &HelperRequest) -> Result<Vec<u8>, IpcError> {
    let kind = req.frame_kind();
    let max_len = kind.max_frame_len();
    let payload = match req {
        HelperRequest::ApplyManagedConfigBytes {
            request_id,
            config_bytes,
            expected_sha256,
        } => {
            if !is_valid_sha256_hex(expected_sha256) {
                return Err(IpcError::InvalidSha256Hex("expected_sha256"));
            }
            if config_bytes.len() > MAX_MANAGED_CONFIG_BYTES {
                return Err(IpcError::FrameTooLarge {
                    len: config_bytes.len(),
                    max_len: MAX_MANAGED_CONFIG_BYTES,
                });
            }
            let meta = ApplyConfigMetaWire {
                request_id: *request_id,
                expected_sha256: expected_sha256.clone(),
            };
            let meta_json =
                serde_json::to_vec(&meta).map_err(|e| IpcError::MalformedJson(e.to_string()))?;
            if meta_json.len() > MAX_CMD_FRAME {
                return Err(IpcError::FrameTooLarge {
                    len: meta_json.len(),
                    max_len: MAX_CMD_FRAME,
                });
            }
            let meta_len = u16::try_from(meta_json.len())
                .map_err(|_| IpcError::MalformedFrame("config metadata header overflow"))?;
            let total = 1usize
                .saturating_add(2)
                .saturating_add(meta_json.len())
                .saturating_add(config_bytes.len());
            if total > max_len {
                return Err(IpcError::FrameTooLarge {
                    len: total,
                    max_len,
                });
            }
            let mut body = Vec::with_capacity(total);
            body.push(kind as u8);
            body.extend_from_slice(&meta_len.to_be_bytes());
            body.extend_from_slice(&meta_json);
            body.extend_from_slice(config_bytes);
            body
        }
        HelperRequest::StopManagedCore { request_id } => {
            encode_control_payload(kind, &ControlCommandWire::StopManagedCore {
                request_id: *request_id,
            })?
        }
        HelperRequest::QueryAuditSample { request_id } => {
            encode_control_payload(kind, &ControlCommandWire::QueryAuditSample {
                request_id: *request_id,
            })?
        }
        HelperRequest::VerifyFirewallBaseline {
            request_id,
            expected_parent_sha256,
            expected_anchor_sha256,
        } => {
            if !is_valid_sha256_hex(expected_parent_sha256) {
                return Err(IpcError::InvalidSha256Hex("expected_parent_sha256"));
            }
            if !is_valid_sha256_hex(expected_anchor_sha256) {
                return Err(IpcError::InvalidSha256Hex("expected_anchor_sha256"));
            }
            encode_control_payload(
                kind,
                &ControlCommandWire::VerifyFirewallBaseline {
                    request_id: *request_id,
                    expected_parent_sha256: expected_parent_sha256.clone(),
                    expected_anchor_sha256: expected_anchor_sha256.clone(),
                },
            )?
        }
    };
    encode_frame(&payload, max_len)
}

fn encode_control_payload(kind: FrameKind, cmd: &ControlCommandWire) -> Result<Vec<u8>, IpcError> {
    let json = serde_json::to_vec(cmd).map_err(|e| IpcError::MalformedJson(e.to_string()))?;
    let total = 1usize.saturating_add(json.len());
    if total > MAX_CMD_FRAME {
        return Err(IpcError::FrameTooLarge {
            len: total,
            max_len: MAX_CMD_FRAME,
        });
    }
    let mut body = Vec::with_capacity(total);
    body.push(kind as u8);
    body.extend_from_slice(&json);
    Ok(body)
}

/// Decode a single [`HelperRequest`] frame from `buf`, rejecting trailing bytes,
/// unknown frame tags, oversize frames for the specific command kind, unknown
/// JSON fields (including injected path fields), and SHA-256 mismatches.
pub fn decode_request(buf: &[u8]) -> Result<HelperRequest, IpcError> {
    let (payload, rest) = decode_frame(buf, MAX_IPC_FRAME)?;
    if !rest.is_empty() {
        return Err(IpcError::TrailingBytes { extra: rest.len() });
    }
    decode_request_payload(payload)
}

/// Decode a [`HelperRequest`] AND run full helper-side validation
/// ([`HelperRequest::validate_for_helper`], including
/// [`validate_helper_config_payload`] for `ApplyManagedConfigBytes`).
pub fn decode_verified_request(buf: &[u8]) -> Result<HelperRequest, IpcError> {
    let req = decode_request(buf)?;
    req.validate_for_helper()?;
    Ok(req)
}

/// Write a framed [`HelperRequest`] to `writer`.
pub fn write_request<W: Write>(writer: &mut W, req: &HelperRequest) -> Result<(), IpcError> {
    let encoded = encode_request(req)?;
    writer
        .write_all(&encoded)
        .map_err(|e| IpcError::Io(e.to_string()))
}

/// Read and independently validate a framed [`HelperRequest`] from `reader`,
/// checking the [`FrameKind`] tag and per-command size ceiling (`MAX_CMD_FRAME`
/// vs `MAX_IPC_FRAME`) BEFORE growing the buffer, and running full helper-side
/// config validation (`validate_helper_config_payload`) on every
/// `ApplyManagedConfigBytes` frame (fail-closed by construction).
pub fn read_request<R: Read>(reader: &mut R) -> Result<HelperRequest, IpcError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut got = 0;
    while got < FRAME_HEADER_LEN {
        match reader.read(&mut header[got..]) {
            Ok(0) => return Err(IpcError::TruncatedHeader { actual: got }),
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(IpcError::Io(e.to_string())),
        }
    }
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if len > MAX_IPC_FRAME {
        return Err(IpcError::FrameTooLarge {
            len,
            max_len: MAX_IPC_FRAME,
        });
    }
    let mut kind_byte = [0u8; 1];
    reader.read_exact(&mut kind_byte).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            IpcError::TruncatedPayload {
                expected: len,
                actual: 0,
            }
        } else {
            IpcError::Io(e.to_string())
        }
    })?;
    let kind = FrameKind::from_byte(kind_byte[0])?;
    if kind == FrameKind::Response {
        return Err(IpcError::UnknownFrameKind(kind_byte[0]));
    }
    let max_len = kind.max_frame_len();
    if len > max_len {
        return Err(IpcError::FrameTooLarge { len, max_len });
    }
    let mut payload = read_exact_bounded(reader, len, Some(kind_byte[0]))?;
    let res = decode_request_payload(&payload);
    zeroize_vec(&mut payload);
    res
}

/// Streaming helper decoder returning both the validated [`HelperRequest`] and
/// the non-secret [`ValidatedConfigSummary`] for config deployment frames.
pub fn read_verified_request<R: Read>(
    reader: &mut R,
) -> Result<(HelperRequest, Option<ValidatedConfigSummary>), IpcError> {
    let req = read_request(reader)?;
    let summary = req.validate_for_helper()?;
    Ok((req, summary))
}

fn decode_request_payload(payload: &[u8]) -> Result<HelperRequest, IpcError> {
    if payload.is_empty() {
        return Err(IpcError::EmptyFrame);
    }
    let kind = FrameKind::from_byte(payload[0])?;
    if kind == FrameKind::Response {
        return Err(IpcError::UnknownFrameKind(payload[0]));
    }
    let max_len = kind.max_frame_len();
    if payload.len() > max_len {
        return Err(IpcError::FrameTooLarge {
            len: payload.len(),
            max_len,
        });
    }
    match kind {
        FrameKind::ApplyManagedConfigBytes => {
            if payload.len() < 3 {
                return Err(IpcError::MalformedFrame(
                    "missing metadata length for ApplyManagedConfigBytes",
                ));
            }
            let meta_len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
            if meta_len == 0 || meta_len > MAX_CMD_FRAME {
                return Err(IpcError::MalformedFrame(
                    "invalid metadata length for ApplyManagedConfigBytes",
                ));
            }
            let meta_end = 3usize.saturating_add(meta_len);
            if payload.len() < meta_end {
                return Err(IpcError::TruncatedPayload {
                    expected: meta_end,
                    actual: payload.len(),
                });
            }
            let meta_slice = &payload[3..meta_end];
            let meta: ApplyConfigMetaWire =
                serde_json::from_slice(meta_slice).map_err(|e| IpcError::MalformedJson(e.to_string()))?;
            if !is_valid_sha256_hex(&meta.expected_sha256) {
                return Err(IpcError::InvalidSha256Hex("expected_sha256"));
            }
            let config_slice = &payload[meta_end..];
            if config_slice.len() > MAX_MANAGED_CONFIG_BYTES {
                return Err(IpcError::FrameTooLarge {
                    len: config_slice.len(),
                    max_len: MAX_MANAGED_CONFIG_BYTES,
                });
            }
            let actual_sha = sha256_hex(config_slice);
            if !ct_eq_slices(actual_sha.as_bytes(), meta.expected_sha256.as_bytes()) {
                return Err(IpcError::DigestMismatch);
            }
            // Fail-closed by construction: EVERY decoder path (`decode_request`,
            // `read_request`, `decode_verified_request`, `read_verified_request`)
            // independently re-validates the config bytes before constructing
            // `HelperRequest::ApplyManagedConfigBytes`.
            validate_helper_config_payload(config_slice)?;
            Ok(HelperRequest::ApplyManagedConfigBytes {
                request_id: meta.request_id,
                config_bytes: config_slice.to_vec(),
                expected_sha256: meta.expected_sha256,
            })
        }
        FrameKind::StopManagedCore
        | FrameKind::QueryAuditSample
        | FrameKind::VerifyFirewallBaseline => {
            let cmd: ControlCommandWire = serde_json::from_slice(&payload[1..])
                .map_err(|e| IpcError::MalformedJson(e.to_string()))?;
            let (actual_kind, req) = match cmd {
                ControlCommandWire::StopManagedCore { request_id } => (
                    FrameKind::StopManagedCore,
                    HelperRequest::StopManagedCore { request_id },
                ),
                ControlCommandWire::QueryAuditSample { request_id } => (
                    FrameKind::QueryAuditSample,
                    HelperRequest::QueryAuditSample { request_id },
                ),
                ControlCommandWire::VerifyFirewallBaseline {
                    request_id,
                    expected_parent_sha256,
                    expected_anchor_sha256,
                } => {
                    if !is_valid_sha256_hex(&expected_parent_sha256) {
                        return Err(IpcError::InvalidSha256Hex("expected_parent_sha256"));
                    }
                    if !is_valid_sha256_hex(&expected_anchor_sha256) {
                        return Err(IpcError::InvalidSha256Hex("expected_anchor_sha256"));
                    }
                    (
                        FrameKind::VerifyFirewallBaseline,
                        HelperRequest::VerifyFirewallBaseline {
                            request_id,
                            expected_parent_sha256,
                            expected_anchor_sha256,
                        },
                    )
                }
            };
            if actual_kind != kind {
                return Err(IpcError::FrameKindMismatch {
                    expected: kind as u8,
                    actual: actual_kind as u8,
                });
            }
            Ok(req)
        }
        FrameKind::Response => Err(IpcError::UnknownFrameKind(payload[0])),
    }
}

/// Encode a [`HelperResponse`] into a bounded (`<= MAX_CMD_FRAME`) length-prefixed frame.
pub fn encode_response(resp: &HelperResponse) -> Result<Vec<u8>, IpcError> {
    if let HelperResponse::AuditSample {
        checked_monotonic_secs,
        ..
    } = resp
    {
        if !checked_monotonic_secs.is_finite() || *checked_monotonic_secs < 0.0 {
            return Err(IpcError::MalformedJson(
                "AuditSample.checked_monotonic_secs must be finite and non-negative".into(),
            ));
        }
    }
    let json = serde_json::to_vec(resp).map_err(|e| IpcError::MalformedJson(e.to_string()))?;
    let total = 1usize.saturating_add(json.len());
    if total > MAX_CMD_FRAME {
        return Err(IpcError::FrameTooLarge {
            len: total,
            max_len: MAX_CMD_FRAME,
        });
    }
    let mut body = Vec::with_capacity(total);
    body.push(FrameKind::Response as u8);
    body.extend_from_slice(&json);
    encode_frame(&body, MAX_CMD_FRAME)
}

/// Decode a single [`HelperResponse`] frame from `buf` (`<= MAX_CMD_FRAME`).
pub fn decode_response(buf: &[u8]) -> Result<HelperResponse, IpcError> {
    let (payload, rest) = decode_frame(buf, MAX_CMD_FRAME)?;
    if !rest.is_empty() {
        return Err(IpcError::TrailingBytes { extra: rest.len() });
    }
    decode_response_payload(payload)
}

/// Write a framed [`HelperResponse`] to `writer`.
pub fn write_response<W: Write>(writer: &mut W, resp: &HelperResponse) -> Result<(), IpcError> {
    let encoded = encode_response(resp)?;
    writer
        .write_all(&encoded)
        .map_err(|e| IpcError::Io(e.to_string()))
}

/// Read a bounded [`HelperResponse`] frame from `reader`.
pub fn read_response<R: Read>(reader: &mut R) -> Result<HelperResponse, IpcError> {
    let payload = read_frame(reader, MAX_CMD_FRAME)?;
    decode_response_payload(&payload)
}

fn decode_response_payload(payload: &[u8]) -> Result<HelperResponse, IpcError> {
    if payload.is_empty() {
        return Err(IpcError::EmptyFrame);
    }
    if payload[0] != FrameKind::Response as u8 {
        return Err(IpcError::FrameKindMismatch {
            expected: FrameKind::Response as u8,
            actual: payload[0],
        });
    }
    serde_json::from_slice(&payload[1..]).map_err(|e| IpcError::MalformedJson(e.to_string()))
}

// ---------------------------------------------------------------------------
// 2C. Independent Helper-Side Config Payload Re-Validation
// ---------------------------------------------------------------------------

/// Non-secret summary returned when [`validate_helper_config_payload`] succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedConfigSummary {
    /// SHA-256 hex digest of the validated raw UTF-8 JSON bytes.
    pub sha256_hex: String,
    /// Validated dedicated entry proxy group bound to the loopback listener.
    pub entry_group: String,
    /// Validated loopback listener port (`17893`).
    pub listener_port: u16,
    /// Number of validated leaf proxy nodes.
    pub proxy_count: usize,
    /// Number of validated proxy groups.
    pub group_count: usize,
}

struct JsonBudget {
    nodes: usize,
    bytes: usize,
}

impl JsonBudget {
    const fn new() -> Self {
        Self { nodes: 0, bytes: 0 }
    }

    fn charge_node<E: de::Error>(&mut self) -> Result<(), E> {
        self.nodes += 1;
        if self.nodes > MAX_CONFIG_JSON_NODES {
            return Err(de::Error::custom(NODE_BUDGET_ERR_SENTINEL));
        }
        Ok(())
    }

    fn charge_bytes<E: de::Error>(&mut self, len: usize) -> Result<(), E> {
        self.bytes = self.bytes.saturating_add(len);
        if self.bytes > MAX_CONFIG_EXPANDED_BYTES {
            return Err(de::Error::custom(BYTES_BUDGET_ERR_SENTINEL));
        }
        Ok(())
    }
}

/// Strict `serde` JSON parser that rejects duplicate object keys at any nesting
/// depth (preventing parser-differential smuggling) and enforces `max_depth`,
/// `MAX_CONFIG_JSON_NODES`, and `MAX_CONFIG_EXPANDED_BYTES`.
struct StrictValueSeed<'a> {
    depth: usize,
    max_depth: usize,
    budget: &'a mut JsonBudget,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed<'_> {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor {
            depth: self.depth,
            max_depth: self.max_depth,
            budget: self.budget,
        })
    }
}

struct StrictValueVisitor<'a> {
    depth: usize,
    max_depth: usize,
    budget: &'a mut JsonBudget,
}

impl<'de> Visitor<'de> for StrictValueVisitor<'_> {
    type Value = serde_json::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a valid JSON value without duplicate keys")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(serde_json::Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(serde_json::Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(serde_json::Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        serde_json::Number::from_f64(v)
            .map(serde_json::Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite JSON number"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        self.budget.charge_bytes(v.len())?;
        Ok(serde_json::Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        self.budget.charge_bytes(v.len())?;
        Ok(serde_json::Value::String(v))
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(serde_json::Value::Null)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(serde_json::Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        self.budget.charge_node()?;
        if self.depth >= self.max_depth {
            return Err(de::Error::custom(DEPTH_ERR_SENTINEL));
        }
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValueSeed {
            depth: self.depth + 1,
            max_depth: self.max_depth,
            budget: self.budget,
        })? {
            items.push(elem);
        }
        Ok(serde_json::Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        self.budget.charge_node()?;
        if self.depth >= self.max_depth {
            return Err(de::Error::custom(DEPTH_ERR_SENTINEL));
        }
        let mut obj = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            self.budget.charge_bytes(key.len())?;
            if obj.contains_key(&key) {
                return Err(de::Error::custom(format!("{DUP_KEY_ERR_PREFIX}{key}")));
            }
            let val = map.next_value_seed(StrictValueSeed {
                depth: self.depth + 1,
                max_depth: self.max_depth,
                budget: self.budget,
            })?;
            obj.insert(key, val);
        }
        Ok(serde_json::Value::Object(obj))
    }
}

fn parse_strict_json(text: &str, max_depth: usize) -> Result<serde_json::Value, IpcError> {
    let mut de = serde_json::Deserializer::from_str(text);
    let mut budget = JsonBudget::new();
    let value = StrictValueSeed {
        depth: 0,
        max_depth,
        budget: &mut budget,
    }
    .deserialize(&mut de)
    .map_err(classify_strict_json_error)?;
    de.end().map_err(classify_strict_json_error)?;
    Ok(value)
}

fn classify_strict_json_error(err: serde_json::Error) -> IpcError {
    let msg = err.to_string();
    if msg.contains(DEPTH_ERR_SENTINEL) {
        return IpcError::JsonDepthExceeded {
            max_depth: MAX_CONFIG_JSON_DEPTH,
        };
    }
    if msg.contains(NODE_BUDGET_ERR_SENTINEL) {
        return IpcError::InvalidConfig(format!(
            "JSON node count exceeds maximum {MAX_CONFIG_JSON_NODES}"
        ));
    }
    if msg.contains(BYTES_BUDGET_ERR_SENTINEL) {
        return IpcError::InvalidConfig(format!(
            "JSON expanded string size exceeds maximum {MAX_CONFIG_EXPANDED_BYTES}"
        ));
    }
    if let Some((_, rest)) = msg.split_once(DUP_KEY_ERR_PREFIX) {
        let key = rest.split(" at line ").next().unwrap_or(rest).to_owned();
        return IpcError::DuplicateJsonKey(key);
    }
    IpcError::MalformedJson(msg)
}

/// Independently re-validate raw managed Mihomo JSON config bytes received by
/// the privileged Protection Helper.
///
/// Never trusts unprivileged gateway sanitization. Enforces closed-world schema
/// rules guaranteeing the received config bytes CANNOT enable:
/// - `tun` (`tun.enable`, `tun.auto-route`, `tun.auto-detect-interface`),
/// - `allow-lan`,
/// - external TCP/TLS/Unix/pipe controllers, external UI, or controller secrets,
/// - `script`, `proxy-providers`, `rule-providers`, `geox-url`, `tunnels`,
///   `ebpf`, `hosts`, or arbitrary path-bearing directives,
/// - non-loopback `bind-address`, non-zero legacy ports, or non-loopback /
///   non-`17893` / UDP-enabled listeners,
/// - insecure proxy nodes (`skip-cert-verify: true`, VLESS `tls != true`,
///   unsupported protocols, loopback/private/link-local/Fake-IP servers,
///   IP servers missing SNI, `dialer-proxy`),
/// - cyclic or escaped proxy groups (`DIRECT`/`REJECT`/`GLOBAL`, non-allowlisted
///   SSRF health-check URLs),
/// - unsafe DNS directives (`dns.listen`, `use-system-hosts`, `fake-ip`,
///   system/DHCP/plaintext-53/domain bootstrap resolvers),
/// - duplicate JSON keys or excessive nesting depth.
pub fn validate_helper_config_payload(bytes: &[u8]) -> Result<ValidatedConfigSummary, IpcError> {
    if bytes.is_empty() {
        return Err(IpcError::InvalidConfig("config payload is empty".into()));
    }
    if bytes.len() > MAX_MANAGED_CONFIG_BYTES {
        return Err(IpcError::FrameTooLarge {
            len: bytes.len(),
            max_len: MAX_MANAGED_CONFIG_BYTES,
        });
    }
    if bytes.contains(&0) {
        return Err(IpcError::InvalidConfig(
            "config payload contains NUL byte".into(),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| IpcError::InvalidConfig("config payload must be valid UTF-8".into()))?;
    let root = parse_strict_json(text, MAX_CONFIG_JSON_DEPTH)?;
    let obj = root
        .as_object()
        .ok_or_else(|| IpcError::InvalidConfig("top-level config must be a JSON object".into()))?;

    // Explicit high-signal rejections for forbidden dangerous top-level features
    // before closed-world key sweep.
    for &(forbidden, reason) in &[
        ("script", "`script` directive is forbidden in helper config"),
        (
            "proxy-providers",
            "`proxy-providers` is forbidden in helper config",
        ),
        (
            "rule-providers",
            "`rule-providers` is forbidden in helper config",
        ),
        (
            "external-controller",
            "`external-controller` (TCP controller) is forbidden in gateway config",
        ),
        (
            "external-controller-tls",
            "`external-controller-tls` is forbidden in gateway config",
        ),
        (
            "external-controller-unix",
            "`external-controller-unix` path injection is forbidden in gateway config",
        ),
        (
            "external-controller-pipe",
            "`external-controller-pipe` is forbidden in gateway config",
        ),
        (
            "external-controller-cors",
            "`external-controller-cors` is forbidden in gateway config",
        ),
        (
            "external-ui",
            "`external-ui` path directive is forbidden in gateway config",
        ),
        (
            "external-ui-name",
            "`external-ui-name` is forbidden in gateway config",
        ),
        (
            "external-ui-url",
            "`external-ui-url` is forbidden in gateway config",
        ),
        ("secret", "controller `secret` is forbidden in gateway config"),
        ("geox-url", "`geox-url` is forbidden in helper config"),
        (
            "authentication",
            "`authentication` must be generated by helper, not supplied by gateway",
        ),
        (
            "skip-auth-prefixes",
            "`skip-auth-prefixes` cannot be overridden by gateway",
        ),
    ] {
        if obj.contains_key(forbidden) {
            return Err(IpcError::InvalidConfig(reason.into()));
        }
    }

    // Closed-world top-level key whitelist (blocks path-injection and unknown directives).
    for key in obj.keys() {
        if !ALLOWED_TOP_LEVEL_KEYS.contains(&key.as_str()) {
            return Err(IpcError::InvalidConfig(format!(
                "forbidden or unknown top-level config key `{key}`"
            )));
        }
    }

    // 1. mode MUST be explicitly "global".
    if obj.get("mode").and_then(serde_json::Value::as_str) != Some("global") {
        return Err(IpcError::InvalidConfig(
            "`mode` must be explicitly set to \"global\"".into(),
        ));
    }

    // 2. allow-lan MUST be explicitly false (never rely on Mihomo defaults).
    if obj.get("allow-lan").and_then(serde_json::Value::as_bool) != Some(false) {
        return Err(IpcError::InvalidConfig(
            "`allow-lan` must be explicitly set to boolean false".into(),
        ));
    }

    // 3. bind-address MUST be explicitly loopback "127.0.0.1".
    if obj.get("bind-address").and_then(serde_json::Value::as_str) != Some("127.0.0.1") {
        return Err(IpcError::InvalidConfig(
            "`bind-address` must be explicitly set to \"127.0.0.1\"".into(),
        ));
    }

    // 4. All legacy global proxy ports MUST be explicitly 0.
    for port_key in &[
        "port",
        "socks-port",
        "mixed-port",
        "redir-port",
        "tproxy-port",
    ] {
        if obj.get(*port_key).and_then(serde_json::Value::as_u64) != Some(0) {
            return Err(IpcError::InvalidConfig(format!(
                "`{port_key}` must be explicitly set to 0"
            )));
        }
    }

    // 5. tun MUST be explicitly present and disabled.
    let tun_val = obj
        .get("tun")
        .ok_or_else(|| IpcError::InvalidConfig("missing required `tun` object".into()))?;
    validate_tun_disabled(tun_val)?;

    // 6. Geo/process/profile/logging security baseline MUST be explicitly pinned.
    if obj.get("geo-auto-update").and_then(serde_json::Value::as_bool) != Some(false) {
        return Err(IpcError::InvalidConfig(
            "`geo-auto-update` must be explicitly boolean false".into(),
        ));
    }
    if obj.get("geodata-mode").and_then(serde_json::Value::as_bool) != Some(false) {
        return Err(IpcError::InvalidConfig(
            "`geodata-mode` must be explicitly boolean false".into(),
        ));
    }
    if obj.get("find-process-mode").and_then(serde_json::Value::as_str) != Some("off") {
        return Err(IpcError::InvalidConfig(
            "`find-process-mode` must be explicitly \"off\"".into(),
        ));
    }
    if obj.get("tcp-concurrent").and_then(serde_json::Value::as_bool) != Some(false) {
        return Err(IpcError::InvalidConfig(
            "`tcp-concurrent` must be explicitly boolean false".into(),
        ));
    }
    if let Some(v) = obj.get("ipv6") {
        if !v.is_boolean() {
            return Err(IpcError::InvalidConfig("`ipv6` must be boolean".into()));
        }
    }
    if let Some(v) = obj.get("unified-delay") {
        if !v.is_boolean() {
            return Err(IpcError::InvalidConfig(
                "`unified-delay` must be boolean".into(),
            ));
        }
    }
    if let Some(v) = obj.get("log-level") {
        match v.as_str() {
            Some("silent" | "error" | "warning" | "info") => {}
            _ => {
                return Err(IpcError::InvalidConfig(
                    "`log-level` must be one of silent|error|warning|info".into(),
                ));
            }
        }
    }
    let profile_val = obj
        .get("profile")
        .ok_or_else(|| IpcError::InvalidConfig("missing required `profile` object".into()))?;
    validate_profile(profile_val)?;

    // 7. Proxy nodes validation (run before DNS so we know if all proxy servers are IP literals).
    let proxies_val = obj
        .get("proxies")
        .ok_or_else(|| IpcError::InvalidConfig("missing required `proxies` list".into()))?;
    let (proxy_names, all_servers_are_ip) = validate_proxies(proxies_val)?;

    // 8. DNS validation (REQUIRED — omitting `dns` would silently fall back to host OS DNS!).
    let dns_val = obj
        .get("dns")
        .ok_or_else(|| IpcError::InvalidConfig("missing required `dns` object".into()))?;
    validate_dns(dns_val, all_servers_are_ip)?;

    // 9. Proxy groups validation.
    let groups_val = obj
        .get("proxy-groups")
        .ok_or_else(|| IpcError::InvalidConfig("missing required `proxy-groups` list".into()))?;
    let (groups, group_types) = validate_proxy_groups(groups_val, &proxy_names)?;

    // 10. Listeners validation (strictly single 127.0.0.1:17893 loopback listener pointing to a `select` group).
    let listeners_val = obj
        .get("listeners")
        .ok_or_else(|| IpcError::InvalidConfig("missing required `listeners` list".into()))?;
    let (entry_group, listener_port) = validate_listeners(listeners_val, &groups, &group_types)?;

    // 11. DAG acyclicity, bounded depth (<= MAX_GROUP_DAG_DEPTH counting leaf hop), and reachability.
    validate_group_dag(&entry_group, &groups, &proxy_names)?;

    // 12. Rules validation (empty [] or ["MATCH,<entry_group>"] ONLY).
    if let Some(rules_val) = obj.get("rules") {
        validate_rules(rules_val, &entry_group)?;
    }

    Ok(ValidatedConfigSummary {
        sha256_hex: sha256_hex(bytes),
        entry_group,
        listener_port,
        proxy_count: proxy_names.len(),
        group_count: groups.len(),
    })
}

fn validate_tun_disabled(val: &serde_json::Value) -> Result<(), IpcError> {
    let tun = val
        .as_object()
        .ok_or_else(|| IpcError::InvalidConfig("`tun` must be a JSON object".into()))?;
    for (k, v) in tun {
        match k.as_str() {
            "enable" | "auto-route" | "auto-detect-interface" => {
                if v.as_bool() != Some(false) {
                    return Err(IpcError::InvalidConfig(format!(
                        "`tun.{k}` must be boolean false"
                    )));
                }
            }
            other => {
                return Err(IpcError::InvalidConfig(format!(
                    "forbidden `tun` field `{other}`"
                )));
            }
        }
    }
    for req_key in &["enable", "auto-route", "auto-detect-interface"] {
        if tun.get(*req_key).and_then(serde_json::Value::as_bool) != Some(false) {
            return Err(IpcError::InvalidConfig(format!(
                "`tun.{req_key}` must be explicitly false"
            )));
        }
    }
    Ok(())
}

fn validate_profile(val: &serde_json::Value) -> Result<(), IpcError> {
    let profile = val
        .as_object()
        .ok_or_else(|| IpcError::InvalidConfig("`profile` must be a JSON object".into()))?;
    for (k, v) in profile {
        match k.as_str() {
            "store-selected" | "store-fake-ip" => {
                if v.as_bool() != Some(false) {
                    return Err(IpcError::InvalidConfig(format!(
                        "`profile.{k}` must be boolean false"
                    )));
                }
            }
            other => {
                return Err(IpcError::InvalidConfig(format!(
                    "forbidden `profile` field `{other}`"
                )));
            }
        }
    }
    for req_key in &["store-selected", "store-fake-ip"] {
        if profile.get(*req_key).and_then(serde_json::Value::as_bool) != Some(false) {
            return Err(IpcError::InvalidConfig(format!(
                "`profile.{req_key}` must be explicitly false"
            )));
        }
    }
    Ok(())
}

fn validate_dns(val: &serde_json::Value, all_servers_are_ip: bool) -> Result<(), IpcError> {
    let dns = val
        .as_object()
        .ok_or_else(|| IpcError::InvalidConfig("`dns` must be a JSON object".into()))?;
    if dns.contains_key("listen") {
        return Err(IpcError::InvalidConfig(
            "`dns.listen` is forbidden in helper config".into(),
        ));
    }
    for key in dns.keys() {
        if !ALLOWED_DNS_FIELDS.contains(&key.as_str()) {
            return Err(IpcError::InvalidConfig(format!(
                "forbidden or unknown `dns` field `{key}`"
            )));
        }
    }
    if dns.get("enable").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err(IpcError::InvalidConfig(
            "`dns.enable` must be explicitly boolean true".into(),
        ));
    }
    if let Some(v) = dns.get("ipv6") {
        if !v.is_boolean() {
            return Err(IpcError::InvalidConfig("`dns.ipv6` must be boolean".into()));
        }
    }
    for false_key in &["use-hosts", "use-system-hosts", "prefer-h3", "respect-rules"] {
        if dns.get(*false_key).and_then(serde_json::Value::as_bool) != Some(false) {
            return Err(IpcError::InvalidConfig(format!(
                "`dns.{false_key}` must be explicitly boolean false"
            )));
        }
    }
    if dns.get("enhanced-mode").and_then(serde_json::Value::as_str) != Some("redir-host") {
        return Err(IpcError::InvalidConfig(
            "`dns.enhanced-mode` must be explicitly \"redir-host\"".into(),
        ));
    }
    match dns.get("fallback").and_then(serde_json::Value::as_array) {
        Some(arr) if arr.is_empty() => {}
        _ => {
            return Err(IpcError::InvalidConfig(
                "`dns.fallback` must be explicitly an empty array".into(),
            ));
        }
    }
    let ff = dns
        .get("fallback-filter")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            IpcError::InvalidConfig("`dns.fallback-filter` must be explicitly present".into())
        })?;
    if ff.len() != 1 || ff.get("geoip").and_then(serde_json::Value::as_bool) != Some(false) {
        return Err(IpcError::InvalidConfig(
            "`dns.fallback-filter` must be exactly {\"geoip\": false}".into(),
        ));
    }
    let nameserver = dns.get("nameserver").ok_or_else(|| {
        IpcError::InvalidConfig("missing required `dns.nameserver` list".into())
    })?;
    validate_dns_server_list(nameserver, "dns.nameserver", true, false, false)?;

    let psn = dns.get("proxy-server-nameserver").ok_or_else(|| {
        IpcError::InvalidConfig("missing required `dns.proxy-server-nameserver` list".into())
    })?;
    validate_dns_server_list(
        psn,
        "dns.proxy-server-nameserver",
        false,
        all_servers_are_ip,
        false,
    )?;

    let def_ns = dns.get("default-nameserver").ok_or_else(|| {
        IpcError::InvalidConfig("missing required `dns.default-nameserver` list".into())
    })?;
    validate_dns_server_list(def_ns, "dns.default-nameserver", false, false, true)?;
    Ok(())
}

fn validate_dns_server_list(
    val: &serde_json::Value,
    field: &str,
    require_global_tag: bool,
    allow_tier1_tcp_trap: bool,
    allow_default_loopback_trap: bool,
) -> Result<(), IpcError> {
    let arr = val
        .as_array()
        .ok_or_else(|| IpcError::InvalidConfig(format!("`{field}` must be an array")))?;
    if arr.is_empty() {
        return Err(IpcError::InvalidConfig(format!(
            "`{field}` must not be empty (silent system DNS fallback is forbidden)"
        )));
    }
    if arr.len() > 4 {
        return Err(IpcError::InvalidConfig(format!(
            "`{field}` exceeds maximum 4 entries"
        )));
    }
    for entry in arr {
        let raw = entry.as_str().ok_or_else(|| {
            IpcError::InvalidConfig(format!("`{field}` entries must be strings"))
        })?;
        if raw.is_empty()
            || raw.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(IpcError::InvalidConfig(format!(
                "`{field}` contains empty or control-char entry"
            )));
        }
        // Explicitly allow fail-closed loopback traps strictly where authorized.
        if allow_default_loopback_trap && raw == "127.0.0.1:1" {
            continue;
        }
        if allow_tier1_tcp_trap && raw == "tcp://127.0.0.1:1" {
            continue;
        }
        // Reject system/DHCP/plaintext resolvers explicitly.
        let lower = raw.to_ascii_lowercase();
        if lower == "system" || lower.starts_with("dhcp://") || lower.starts_with("udp://") {
            return Err(IpcError::InvalidConfig(format!(
                "`{field}` forbids system/DHCP/plaintext resolver `{raw}`"
            )));
        }
        let base = if require_global_tag {
            let Some(stripped) = raw.strip_suffix("#GLOBAL") else {
                return Err(IpcError::InvalidConfig(format!(
                    "`{field}` entry `{raw}` MUST carry explicit `#GLOBAL` proxy tag"
                )));
            };
            if stripped.contains('#') {
                return Err(IpcError::InvalidConfig(format!(
                    "`{field}` contains extra fragment in `{raw}`"
                )));
            }
            stripped
        } else {
            if raw.contains('#') {
                return Err(IpcError::InvalidConfig(format!(
                    "`{field}` forbids fragment tags in bootstrap resolver `{raw}`"
                )));
            }
            raw
        };
        if let Some(rest) = base.strip_prefix("https://") {
            let Some((authority, path)) = rest.split_once('/') else {
                return Err(IpcError::InvalidConfig(format!(
                    "`{field}` DoH URL must include path: `{raw}`"
                )));
            };
            if path != "dns-query" {
                return Err(IpcError::InvalidConfig(format!(
                    "`{field}` DoH path must be `/dns-query`: `{raw}`"
                )));
            }
            validate_ip_authority(authority, false, field, raw)?;
        } else if let Some(authority) = base.strip_prefix("tls://") {
            if authority.contains('/') {
                return Err(IpcError::InvalidConfig(format!(
                    "`{field}` DoT URL must not contain a path: `{raw}`"
                )));
            }
            validate_ip_authority(authority, true, field, raw)?;
        } else {
            return Err(IpcError::InvalidConfig(format!(
                "`{field}` must use IP-literal DoH (https://) or DoT (tls://): `{raw}`"
            )));
        }
    }
    Ok(())
}

fn validate_ip_authority(
    authority: &str,
    require_port: bool,
    field: &str,
    raw: &str,
) -> Result<(), IpcError> {
    let (ip, port_opt): (IpAddr, Option<&str>) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip_part, tail)) = rest.split_once(']') else {
            return Err(IpcError::InvalidConfig(format!(
                "`{field}` malformed IPv6 authority `{raw}`"
            )));
        };
        let v6: Ipv6Addr = ip_part.parse().map_err(|_| {
            IpcError::InvalidConfig(format!(
                "`{field}` bracketed authority must be an IPv6 literal `{raw}`"
            ))
        })?;
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err(IpcError::InvalidConfig(format!(
                "`{field}` malformed IPv6 port `{raw}`"
            )));
        };
        (IpAddr::V6(v6), port)
    } else if let Some((h, p)) = authority.split_once(':') {
        let v4: Ipv4Addr = h.parse().map_err(|_| {
            IpcError::InvalidConfig(format!(
                "`{field}` resolver must use a literal IPv4 address `{raw}`"
            ))
        })?;
        (IpAddr::V4(v4), Some(p))
    } else {
        let v4: Ipv4Addr = authority.parse().map_err(|_| {
            IpcError::InvalidConfig(format!(
                "`{field}` resolver must use a literal IP address, not domain `{raw}`"
            ))
        })?;
        (IpAddr::V4(v4), None)
    };
    if require_port && port_opt.is_none() {
        return Err(IpcError::InvalidConfig(format!(
            "`{field}` requires explicit numeric port `{raw}`"
        )));
    }
    if let Some(p) = port_opt {
        if p.is_empty() || p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(IpcError::InvalidConfig(format!(
                "`{field}` invalid resolver port `{raw}`"
            )));
        }
        let port: u16 = p.parse().map_err(|_| {
            IpcError::InvalidConfig(format!("`{field}` invalid resolver port `{raw}`"))
        })?;
        if port == 0 {
            return Err(IpcError::InvalidConfig(format!(
                "`{field}` resolver port must be non-zero `{raw}`"
            )));
        }
    }
    if !is_public_global_ip(ip) {
        return Err(IpcError::InvalidConfig(format!(
            "`{field}` resolver IP must be a global public IP `{raw}`"
        )));
    }
    Ok(())
}

fn validate_proxies(val: &serde_json::Value) -> Result<(HashSet<String>, bool), IpcError> {
    let arr = val
        .as_array()
        .ok_or_else(|| IpcError::InvalidConfig("`proxies` must be an array".into()))?;
    if arr.is_empty() || arr.len() > MAX_MANAGED_PROXIES {
        return Err(IpcError::InvalidConfig(format!(
            "`proxies` must contain 1..={MAX_MANAGED_PROXIES} entries"
        )));
    }
    let mut names = HashSet::with_capacity(arr.len());
    let mut all_servers_are_ip = true;
    for (idx, item) in arr.iter().enumerate() {
        let node = item.as_object().ok_or_else(|| {
            IpcError::InvalidConfig(format!("`proxies[{idx}]` must be a JSON object"))
        })?;
        for forbidden in &["dialer-proxy", "interface-name", "routing-mark", "smux", "ss-opts"] {
            if node.contains_key(*forbidden) {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}]` forbids `{forbidden}`"
                )));
            }
        }
        let kind = node
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                IpcError::InvalidConfig(format!("`proxies[{idx}]` missing string `type`"))
            })?;
        let allowed_fields = match kind {
            "vless" => ALLOWED_VLESS_FIELDS,
            "trojan" => ALLOWED_TROJAN_FIELDS,
            other => {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}]` unsupported proxy type `{other}` (only vless|trojan allowed)"
                )));
            }
        };
        for key in node.keys() {
            if !allowed_fields.contains(&key.as_str()) {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}]` forbidden or unknown field `{key}`"
                )));
            }
        }
        let name = node
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                IpcError::InvalidConfig(format!("`proxies[{idx}]` missing string `name`"))
            })?;
        validate_safe_name(name, "proxy name")?;
        if !names.insert(name.to_owned()) {
            return Err(IpcError::InvalidConfig(format!(
                "duplicate proxy name `{name}`"
            )));
        }
        let server = node
            .get("server")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                IpcError::InvalidConfig(format!("`proxies[{idx}]` missing string `server`"))
            })?;
        let server_is_ip = validate_proxy_server(server)?;
        if !server_is_ip {
            all_servers_are_ip = false;
        }
        let port = node
            .get("port")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| {
                IpcError::InvalidConfig(format!("`proxies[{idx}]` missing integer `port`"))
            })?;
        if !(1..=65535).contains(&port) {
            return Err(IpcError::InvalidConfig(format!(
                "`proxies[{idx}]` port out of range 1..=65535"
            )));
        }
        if node.get("skip-cert-verify").and_then(serde_json::Value::as_bool) != Some(false) {
            return Err(IpcError::InvalidConfig(format!(
                "`proxies[{idx}]` requires explicit `skip-cert-verify: false`"
            )));
        }
        if node.get("udp").and_then(serde_json::Value::as_bool) != Some(false) {
            return Err(IpcError::InvalidConfig(format!(
                "`proxies[{idx}]` requires explicit `udp: false`"
            )));
        }
        let network = match node.get("network") {
            None => "tcp",
            Some(v) => match v.as_str() {
                Some(n @ ("tcp" | "ws" | "grpc")) => n,
                _ => {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}]` unsupported `network` (only tcp|ws|grpc allowed)"
                    )));
                }
            },
        };
        if let Some(v) = node.get("client-fingerprint") {
            match v.as_str() {
                Some(fp) if ALLOWED_UTLS_FINGERPRINTS.contains(&fp) => {}
                _ => {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}]` invalid `client-fingerprint`"
                    )));
                }
            }
        }
        if let Some(v) = node.get("alpn") {
            let alpns = v.as_array().ok_or_else(|| {
                IpcError::InvalidConfig(format!("`proxies[{idx}].alpn` must be an array"))
            })?;
            if alpns.is_empty() || alpns.len() > 2 {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}].alpn` must have 1..=2 entries"
                )));
            }
            for entry in alpns {
                if !matches!(entry.as_str(), Some("h2" | "http/1.1")) {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}].alpn` allows only h2 or http/1.1"
                    )));
                }
            }
        }
        if let Some(ws) = node.get("ws-opts") {
            if network != "ws" {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}].ws-opts` requires `network: \"ws\"`"
                )));
            }
            validate_ws_opts(ws, idx)?;
        }
        if let Some(grpc) = node.get("grpc-opts") {
            if network != "grpc" {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}].grpc-opts` requires `network: \"grpc\"`"
                )));
            }
            validate_grpc_opts(grpc, idx)?;
        }

        if kind == "vless" {
            let uuid = node
                .get("uuid")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    IpcError::InvalidConfig(format!("`proxies[{idx}]` VLESS missing `uuid`"))
                })?;
            if !is_valid_uuid_rfc4122(uuid) {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}]` invalid VLESS `uuid` (expected 36-char RFC 4122)"
                )));
            }
            if node.get("tls").and_then(serde_json::Value::as_bool) != Some(true) {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}]` VLESS requires `tls: true`"
                )));
            }
            if let Some(flow) = node.get("flow") {
                match flow.as_str() {
                    Some("") => {}
                    Some("xtls-rprx-vision") if network == "tcp" => {}
                    _ => {
                        return Err(IpcError::InvalidConfig(format!(
                            "`proxies[{idx}]` unsupported VLESS `flow` for network `{network}`"
                        )));
                    }
                }
            }
            if let Some(pe) = node.get("packet-encoding") {
                if !matches!(pe.as_str(), Some("" | "xudp" | "packetaddr")) {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}]` unsupported VLESS `packet-encoding`"
                    )));
                }
            }
            let sni = node.get("servername").and_then(serde_json::Value::as_str);
            if let Some(host) = sni {
                if !is_valid_rfc1123_hostname(host) {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}]` invalid VLESS `servername`"
                    )));
                }
            } else if server_is_ip || node.contains_key("reality-opts") {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}]` VLESS requires `servername` for IP or Reality nodes"
                )));
            }
            if let Some(reality) = node.get("reality-opts") {
                if network == "ws" {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}].reality-opts` is only permitted on tcp|grpc"
                    )));
                }
                if !node.contains_key("client-fingerprint") {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}]` VLESS `reality-opts` requires `client-fingerprint`"
                    )));
                }
                validate_reality_opts(reality, idx)?;
            }
        } else {
            // trojan
            let pw = node
                .get("password")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    IpcError::InvalidConfig(format!("`proxies[{idx}]` Trojan missing `password`"))
                })?;
            if pw.is_empty()
                || pw.len() > 256
                || pw.bytes().any(|b| b < 0x20 || b == 0x7f)
                || pw.contains(SESSION_AUTH_PLACEHOLDER_PREFIX)
            {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}]` invalid Trojan `password`"
                )));
            }
            let sni = node.get("sni").and_then(serde_json::Value::as_str);
            if let Some(host) = sni {
                if !is_valid_rfc1123_hostname(host) {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}]` invalid Trojan `sni`"
                    )));
                }
            } else if server_is_ip {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}]` Trojan requires `sni` when `server` is an IP literal"
                )));
            }
        }
    }
    Ok((names, all_servers_are_ip))
}

fn is_valid_uuid_rfc4122(uuid: &str) -> bool {
    let bytes = uuid.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn validate_reality_opts(val: &serde_json::Value, idx: usize) -> Result<(), IpcError> {
    let obj = val.as_object().ok_or_else(|| {
        IpcError::InvalidConfig(format!("`proxies[{idx}].reality-opts` must be an object"))
    })?;
    for (k, v) in obj {
        match k.as_str() {
            "public-key" => {
                let s = v.as_str().ok_or_else(|| {
                    IpcError::InvalidConfig(format!(
                        "`proxies[{idx}].reality-opts.public-key` must be a string"
                    ))
                })?;
                if s.len() != 43
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}].reality-opts.public-key` must be 43-char base64url"
                    )));
                }
            }
            "short-id" => {
                let s = v.as_str().ok_or_else(|| {
                    IpcError::InvalidConfig(format!(
                        "`proxies[{idx}].reality-opts.short-id` must be a string"
                    ))
                })?;
                if s.len() > 16 || s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}].reality-opts.short-id` must be even-length 0..=16 hex chars"
                    )));
                }
            }
            other => {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}].reality-opts` forbids `{other}`"
                )));
            }
        }
    }
    if !obj.contains_key("public-key") {
        return Err(IpcError::InvalidConfig(format!(
            "`proxies[{idx}].reality-opts` missing `public-key`"
        )));
    }
    Ok(())
}

fn validate_ws_opts(val: &serde_json::Value, idx: usize) -> Result<(), IpcError> {
    let obj = val.as_object().ok_or_else(|| {
        IpcError::InvalidConfig(format!("`proxies[{idx}].ws-opts` must be an object"))
    })?;
    if !obj.contains_key("path") {
        return Err(IpcError::InvalidConfig(format!(
            "`proxies[{idx}].ws-opts` missing required `path`"
        )));
    }
    for (k, v) in obj {
        match k.as_str() {
            "path" => {
                let p = v.as_str().ok_or_else(|| {
                    IpcError::InvalidConfig(format!(
                        "`proxies[{idx}].ws-opts.path` must be a string"
                    ))
                })?;
                if !p.starts_with('/')
                    || p.len() > 512
                    || p.bytes()
                        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'?' | b'#' | b'='))
                    || p.contains(SESSION_AUTH_PLACEHOLDER_PREFIX)
                {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}].ws-opts.path` must start with '/', be printable ASCII, and omit '?','#','='"
                    )));
                }
            }
            "headers" => {
                let headers = v.as_object().ok_or_else(|| {
                    IpcError::InvalidConfig(format!(
                        "`proxies[{idx}].ws-opts.headers` must be an object"
                    ))
                })?;
                for (hk, hv) in headers {
                    if hk != "Host" {
                        return Err(IpcError::InvalidConfig(format!(
                            "`proxies[{idx}].ws-opts.headers` forbids `{hk}` (only Host allowed)"
                        )));
                    }
                    let host = hv.as_str().ok_or_else(|| {
                        IpcError::InvalidConfig(format!(
                            "`proxies[{idx}].ws-opts.headers.Host` must be a string"
                        ))
                    })?;
                    if !is_valid_rfc1123_hostname(host) {
                        return Err(IpcError::InvalidConfig(format!(
                            "`proxies[{idx}].ws-opts.headers.Host` is not a valid hostname"
                        )));
                    }
                }
            }
            "max-early-data" => {
                let n = v.as_u64().ok_or_else(|| {
                    IpcError::InvalidConfig(format!(
                        "`proxies[{idx}].ws-opts.max-early-data` must be an integer"
                    ))
                })?;
                if n > 4096 {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}].ws-opts.max-early-data` exceeds 4096"
                    )));
                }
            }
            "early-data-header-name" => {
                if v.as_str() != Some("Sec-WebSocket-Protocol") {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxies[{idx}].ws-opts.early-data-header-name` must be Sec-WebSocket-Protocol"
                    )));
                }
            }
            other => {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxies[{idx}].ws-opts` forbids `{other}`"
                )));
            }
        }
    }
    Ok(())
}

fn validate_grpc_opts(val: &serde_json::Value, idx: usize) -> Result<(), IpcError> {
    let obj = val.as_object().ok_or_else(|| {
        IpcError::InvalidConfig(format!("`proxies[{idx}].grpc-opts` must be an object"))
    })?;
    if !obj.contains_key("grpc-service-name") {
        return Err(IpcError::InvalidConfig(format!(
            "`proxies[{idx}].grpc-opts` missing required `grpc-service-name`"
        )));
    }
    for (k, v) in obj {
        if k != "grpc-service-name" {
            return Err(IpcError::InvalidConfig(format!(
                "`proxies[{idx}].grpc-opts` forbids `{k}`"
            )));
        }
        let s = v.as_str().ok_or_else(|| {
            IpcError::InvalidConfig(format!(
                "`proxies[{idx}].grpc-opts.grpc-service-name` must be a string"
            ))
        })?;
        if s.is_empty()
            || s.len() > 128
            || s.bytes().any(|b| !b.is_ascii_graphic())
            || s.contains(SESSION_AUTH_PLACEHOLDER_PREFIX)
        {
            return Err(IpcError::InvalidConfig(format!(
                "`proxies[{idx}].grpc-opts.grpc-service-name` must be 1..=128 graphic ASCII chars"
            )));
        }
    }
    Ok(())
}

fn validate_proxy_groups(
    val: &serde_json::Value,
    proxy_names: &HashSet<String>,
) -> Result<(HashMap<String, Vec<String>>, HashMap<String, String>), IpcError> {
    let arr = val
        .as_array()
        .ok_or_else(|| IpcError::InvalidConfig("`proxy-groups` must be an array".into()))?;
    if arr.is_empty() || arr.len() > MAX_MANAGED_GROUPS {
        return Err(IpcError::InvalidConfig(format!(
            "`proxy-groups` must contain 1..={MAX_MANAGED_GROUPS} entries"
        )));
    }
    let mut groups: HashMap<String, Vec<String>> = HashMap::with_capacity(arr.len());
    let mut group_types: HashMap<String, String> = HashMap::with_capacity(arr.len());

    for (idx, item) in arr.iter().enumerate() {
        let group = item.as_object().ok_or_else(|| {
            IpcError::InvalidConfig(format!("`proxy-groups[{idx}]` must be a JSON object"))
        })?;
        let name = group
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                IpcError::InvalidConfig(format!("`proxy-groups[{idx}]` missing string `name`"))
            })?;
        validate_safe_name(name, "group name")?;
        if proxy_names.contains(name) || groups.contains_key(name) {
            return Err(IpcError::InvalidConfig(format!(
                "duplicate or colliding group name `{name}`"
            )));
        }
        let kind = group
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                IpcError::InvalidConfig(format!("`proxy-groups[{idx}]` missing string `type`"))
            })?;
        let allowed_group_fields = match kind {
            "select" => ALLOWED_SELECT_GROUP_FIELDS,
            "fallback" => ALLOWED_FALLBACK_GROUP_FIELDS,
            other => {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxy-groups[{idx}]` unsupported group type `{other}` (only select|fallback permitted)"
                )));
            }
        };
        for key in group.keys() {
            if !allowed_group_fields.contains(&key.as_str()) {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxy-groups[{idx}]` forbidden or unknown field `{key}` for `{kind}` group"
                )));
            }
        }
        if kind == "fallback" {
            let url = group
                .get("url")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    IpcError::InvalidConfig(format!(
                        "`proxy-groups[{idx}].url` is required on fallback groups"
                    ))
                })?;
            if !ALLOWED_TEST_URLS.contains(&url) {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxy-groups[{idx}].url` `{url}` is not in ALLOWED_TEST_URLS"
                )));
            }
            if let Some(v) = group.get("interval") {
                let n = v.as_u64().ok_or_else(|| {
                    IpcError::InvalidConfig(format!(
                        "`proxy-groups[{idx}].interval` must be integer"
                    ))
                })?;
                if !(60..=3600).contains(&n) {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxy-groups[{idx}].interval` must be in 60..=3600"
                    )));
                }
            }
            if let Some(v) = group.get("timeout") {
                let n = v.as_u64().ok_or_else(|| {
                    IpcError::InvalidConfig(format!(
                        "`proxy-groups[{idx}].timeout` must be integer"
                    ))
                })?;
                if !(1000..=5000).contains(&n) {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxy-groups[{idx}].timeout` must be in 1000..=5000"
                    )));
                }
            }
            if let Some(v) = group.get("lazy") {
                if !v.is_boolean() {
                    return Err(IpcError::InvalidConfig(format!(
                        "`proxy-groups[{idx}].lazy` must be boolean"
                    )));
                }
            }
        }
        let members_val = group
            .get("proxies")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| {
                IpcError::InvalidConfig(format!("`proxy-groups[{idx}]` missing `proxies` array"))
            })?;
        if kind == "fallback" {
            if !(2..=8).contains(&members_val.len()) {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxy-groups[{idx}]` fallback group must have 2..=8 leaf members"
                )));
            }
        } else if members_val.is_empty() || members_val.len() > MAX_MANAGED_PROXIES {
            return Err(IpcError::InvalidConfig(format!(
                "`proxy-groups[{idx}].proxies` must have 1..={MAX_MANAGED_PROXIES} members"
            )));
        }
        let mut seen_members = HashSet::with_capacity(members_val.len());
        let mut members = Vec::with_capacity(members_val.len());
        for member in members_val {
            let m = member.as_str().ok_or_else(|| {
                IpcError::InvalidConfig(format!(
                    "`proxy-groups[{idx}].proxies` entries must be strings"
                ))
            })?;
            validate_safe_name(m, "group member")?;
            if !seen_members.insert(m.to_owned()) {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxy-groups[{idx}]` contains duplicate member `{m}`"
                )));
            }
            if kind == "fallback" && !proxy_names.contains(m) {
                return Err(IpcError::InvalidConfig(format!(
                    "`proxy-groups[{idx}]` fallback member `{m}` must be a leaf proxy node"
                )));
            }
            members.push(m.to_owned());
        }
        groups.insert(name.to_owned(), members);
        group_types.insert(name.to_owned(), kind.to_owned());
    }

    // Verify every referenced member resolves to a validated proxy or group.
    for (group_name, members) in &groups {
        for member in members {
            if !proxy_names.contains(member) && !groups.contains_key(member) {
                return Err(IpcError::InvalidConfig(format!(
                    "group `{group_name}` references unknown member `{member}`"
                )));
            }
        }
    }

    Ok((groups, group_types))
}

fn validate_listeners(
    val: &serde_json::Value,
    groups: &HashMap<String, Vec<String>>,
    group_types: &HashMap<String, String>,
) -> Result<(String, u16), IpcError> {
    let arr = val
        .as_array()
        .ok_or_else(|| IpcError::InvalidConfig("`listeners` must be an array".into()))?;
    if arr.len() != 1 {
        return Err(IpcError::InvalidConfig(
            "`listeners` must contain exactly one loopback listener".into(),
        ));
    }
    let listener = arr[0]
        .as_object()
        .ok_or_else(|| IpcError::InvalidConfig("`listeners[0]` must be a JSON object".into()))?;
    for key in listener.keys() {
        if !ALLOWED_LISTENER_FIELDS.contains(&key.as_str()) {
            return Err(IpcError::InvalidConfig(format!(
                "`listeners[0]` forbidden or unknown field `{key}`"
            )));
        }
    }
    let listen = listener
        .get("listen")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| IpcError::InvalidConfig("`listeners[0]` missing string `listen`".into()))?;
    if listen != "127.0.0.1" {
        return Err(IpcError::InvalidConfig(format!(
            "non-loopback listener `{listen}` rejected (only 127.0.0.1 allowed)"
        )));
    }
    let port_u64 = listener
        .get("port")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| IpcError::InvalidConfig("`listeners[0]` missing integer `port`".into()))?;
    if port_u64 != u64::from(MANAGED_UPSTREAM_PORT) {
        return Err(IpcError::InvalidConfig(format!(
            "`listeners[0].port` must be {MANAGED_UPSTREAM_PORT}, got {port_u64}"
        )));
    }
    let kind = listener
        .get("type")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| IpcError::InvalidConfig("`listeners[0]` missing string `type`".into()))?;
    if !matches!(kind, "mixed" | "socks") {
        return Err(IpcError::InvalidConfig(format!(
            "`listeners[0].type` `{kind}` forbidden (only mixed|socks allowed)"
        )));
    }
    if listener.get("udp").and_then(serde_json::Value::as_bool) != Some(false) {
        return Err(IpcError::InvalidConfig(
            "`listeners[0].udp` must be explicitly boolean false".into(),
        ));
    }
    if let Some(name) = listener.get("name") {
        let s = name.as_str().ok_or_else(|| {
            IpcError::InvalidConfig("`listeners[0].name` must be a string".into())
        })?;
        validate_safe_name(s, "listener name")?;
    }
    let proxy = listener
        .get("proxy")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| IpcError::InvalidConfig("`listeners[0]` missing string `proxy`".into()))?;
    if !groups.contains_key(proxy) {
        return Err(IpcError::InvalidConfig(format!(
            "`listeners[0].proxy` `{proxy}` does not match any validated proxy group"
        )));
    }
    if group_types.get(proxy).map(String::as_str) != Some("select") {
        return Err(IpcError::InvalidConfig(format!(
            "`listeners[0].proxy` `{proxy}` must be a `select` group"
        )));
    }
    Ok((proxy.to_owned(), MANAGED_UPSTREAM_PORT))
}

#[derive(Clone, Copy)]
enum DagVisit {
    Visiting,
    Visited(usize),
}

fn validate_group_dag(
    entry_group: &str,
    groups: &HashMap<String, Vec<String>>,
    proxy_names: &HashSet<String>,
) -> Result<(), IpcError> {
    fn dfs<'a>(
        node: &'a str,
        current_depth: usize,
        groups: &'a HashMap<String, Vec<String>>,
        proxy_names: &HashSet<String>,
        state: &mut HashMap<&'a str, DagVisit>,
    ) -> Result<usize, IpcError> {
        if current_depth > MAX_GROUP_DAG_DEPTH {
            return Err(IpcError::InvalidConfig(format!(
                "proxy group nesting exceeds max depth {MAX_GROUP_DAG_DEPTH}"
            )));
        }
        if proxy_names.contains(node) {
            return Ok(1);
        }
        if let Some(existing) = state.get(node) {
            return match *existing {
                DagVisit::Visiting => Err(IpcError::InvalidConfig(format!(
                    "cycle detected in proxy group graph at `{node}`"
                ))),
                DagVisit::Visited(subtree_depth) => {
                    if current_depth.saturating_add(subtree_depth.saturating_sub(1))
                        > MAX_GROUP_DAG_DEPTH
                    {
                        Err(IpcError::InvalidConfig(format!(
                            "proxy group nesting exceeds max depth {MAX_GROUP_DAG_DEPTH}"
                        )))
                    } else {
                        Ok(subtree_depth)
                    }
                }
            };
        }
        let members = groups.get(node).ok_or_else(|| {
            IpcError::InvalidConfig(format!("unreachable/unknown node `{node}` in group graph"))
        })?;
        state.insert(node, DagVisit::Visiting);
        let mut max_child = 0usize;
        for member in members {
            let child_depth = dfs(member, current_depth + 1, groups, proxy_names, state)?;
            if child_depth > max_child {
                max_child = child_depth;
            }
        }
        let subtree_depth = 1 + max_child;
        if subtree_depth > MAX_GROUP_DAG_DEPTH
            || current_depth.saturating_add(subtree_depth.saturating_sub(1)) > MAX_GROUP_DAG_DEPTH
        {
            return Err(IpcError::InvalidConfig(format!(
                "proxy group nesting exceeds max depth {MAX_GROUP_DAG_DEPTH}"
            )));
        }
        state.insert(node, DagVisit::Visited(subtree_depth));
        Ok(subtree_depth)
    }

    let mut state: HashMap<&str, DagVisit> = HashMap::with_capacity(groups.len());
    // Validate entry group AND every declared group so unreachable cyclic
    // groups cannot slip past validation into Mihomo.
    dfs(entry_group, 1, groups, proxy_names, &mut state)?;
    for group_name in groups.keys() {
        dfs(group_name, 1, groups, proxy_names, &mut state)?;
    }
    Ok(())
}

fn validate_rules(val: &serde_json::Value, entry_group: &str) -> Result<(), IpcError> {
    let arr = val
        .as_array()
        .ok_or_else(|| IpcError::InvalidConfig("`rules` must be an array".into()))?;
    if arr.is_empty() {
        return Ok(());
    }
    let expected = format!("MATCH,{entry_group}");
    if arr.len() == 1 && arr[0].as_str() == Some(expected.as_str()) {
        return Ok(());
    }
    Err(IpcError::InvalidConfig(format!(
        "`rules` must be empty [] or [\"{expected}\"] in managed global mode"
    )))
}

fn validate_safe_name(name: &str, label: &str) -> Result<(), IpcError> {
    let char_count = name.chars().count();
    if char_count == 0 || char_count > 128 {
        return Err(IpcError::InvalidConfig(format!(
            "{label} must be 1..=128 characters"
        )));
    }
    if name == "." || name == ".." || name == "<<" {
        return Err(IpcError::InvalidConfig(format!(
            "{label} cannot be `.`, `..`, or `<<`"
        )));
    }
    if name.trim() != name {
        return Err(IpcError::InvalidConfig(format!(
            "{label} cannot have leading or trailing whitespace"
        )));
    }
    if name.contains(SESSION_AUTH_PLACEHOLDER_PREFIX) {
        return Err(IpcError::InvalidConfig(format!(
            "{label} cannot contain reserved session placeholder sentinel"
        )));
    }
    if RESERVED_PROXY_NAMES
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
    {
        return Err(IpcError::InvalidConfig(format!(
            "{label} `{name}` is reserved and forbidden"
        )));
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '\\' | '%' | '?' | '#' | ','))
    {
        return Err(IpcError::InvalidConfig(format!(
            "{label} `{name}` contains forbidden path/rule/control characters"
        )));
    }
    Ok(())
}

/// Returns `Ok(true)` if `server` is a valid public global IP literal,
/// `Ok(false)` if it is a valid multi-label non-local RFC-1123 hostname.
fn validate_proxy_server(server: &str) -> Result<bool, IpcError> {
    if let Ok(ip) = server.parse::<IpAddr>() {
        if !is_public_global_ip(ip) {
            return Err(IpcError::InvalidConfig(format!(
                "proxy server `{server}` must be a global public IP (loopback/private/link-local/Fake-IP rejected)"
            )));
        }
        return Ok(true);
    }
    if is_valid_rfc1123_hostname(server) {
        return Ok(false);
    }
    Err(IpcError::InvalidConfig(format!(
        "proxy server `{server}` is neither a public global IP nor a valid non-local hostname"
    )))
}

fn is_public_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_global_ipv4(v4),
        IpAddr::V6(v6) => is_public_global_ipv6(v6),
    }
}

fn is_public_global_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    if o[0] == 0 {
        return false; // 0.0.0.0/8 ("this network" / unspecified)
    }
    if v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments) & 192.88.99.0/24 (6to4 relay)
    if (o[0] == 192 && o[1] == 0 && o[2] == 0) || (o[0] == 192 && o[1] == 88 && o[2] == 99) {
        return false;
    }
    // 198.18.0.0/15 (benchmarking & Mihomo Fake-IP range)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // 240.0.0.0/4 (reserved for future use)
    if o[0] >= 240 {
        return false;
    }
    true
}

fn is_public_global_ipv6(v6: Ipv6Addr) -> bool {
    // Restrict strictly to IANA Global Unicast 2000::/3 minus special-purpose
    // blocks (Teredo/IETF 2001::/23, documentation 2001:db8::/32 & 3fff::/20,
    // 6to4 2002::/16). Automatically blocks NAT64 64:ff9b::/96 & 64:ff9b:1::/48,
    // SIIT ::ffff:0:0/96, loopback, ULA, link-local, multicast, and unallocated space.
    let s = v6.segments();
    if (s[0] & 0xe000) != 0x2000 {
        return false;
    }
    if s[0] == 0x2001 && (s[1] & 0xfe00) == 0x0000 {
        return false;
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return false;
    }
    if s[0] == 0x2002 {
        return false;
    }
    if s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000 {
        return false;
    }
    true
}

fn is_valid_rfc1123_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
    {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    // Reject numeric TLDs (blocks decimal/octal/hex IP smuggling such as `127.1`).
    let tld = labels[labels.len() - 1];
    let valid_tld = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || (tld.len() > 4 && tld.to_ascii_lowercase().starts_with("xn--"));
    valid_tld
}

// ---------------------------------------------------------------------------
// 3. 3-Layer Access Control Matrix & Peer Identity Verification
// ---------------------------------------------------------------------------

/// Authenticated client role across Claude Monitor's 3-layer access control model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientRole {
    /// Protected desktop/browser app (`gid == 60000 + uid`) connecting to
    /// Layer 1A (`127.0.0.1:<app_port>`).
    ProtectedApp,
    /// Ordinary-GID internal probe or diagnostic worker (`cfc-checks`,
    /// `resolver-sample`, `delivery`) connecting to Layer 1B
    /// (`127.0.0.1:<internal_port>`) or read-only status/proxy endpoints.
    InternalGatewayProbe,
    /// Unprivileged read-only console observer without admin mutation privileges.
    ConsoleReadOnly,
    /// Mutually authenticated native Console UI (`ClashForClaude` with verified
    /// peer token + code signature + active session nonce).
    ConsoleAdmin,
}

/// Discrete authorization action evaluated by [`authorize_action`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAction {
    /// Forward protected app egress through Layer 1A (`127.0.0.1:<app_port>`).
    ForwardAppProxy,
    /// Forward scoped `CONNECT :443` probe/updater traffic through Layer 1B
    /// (`127.0.0.1:<internal_port>`).
    ForwardInternalProbe,
    /// Read compact gateway status, leases, and admission snapshot.
    ReadGatewayStatus,
    /// Read sanitized proxy groups and nodes (zero credentials).
    ReadProxyList,
    /// Trigger single-leaf read-only delay probe (`proxy.probe_delay`).
    RunDelayProbe,
    /// Toggle persistent manual block (`block` / `resume`).
    ToggleManualBlock,
    /// Switch active proxy node on an isolated selector (`proxy.select`).
    SelectProxyNode,
    /// Enroll or revoke trusted failover Config Digest V2 pin.
    ManageFailoverTrust,
    /// Commit/rollback built-in managed Mihomo config bytes or switch mode.
    ApplyManagedConfig,
    /// Stop built-in managed Mihomo core.
    StopManagedCore,
    /// Issue an ephemeral internal probe token (`issue-checks-token`).
    IssueProbeToken,
    /// Direct unmediated access to root `helper.sock` or `private/core.sock`
    /// (ALWAYS denied to every external client role; reserved strictly for the
    /// pinned `gateway-rs` process itself).
    DirectHelperRpc,
}

/// Evaluate the 3-layer access control permission matrix for `(role, action)`.
///
/// Fails closed by default and returns a static, non-secret denial reason when
/// access is forbidden.
pub fn authorize_action(role: ClientRole, action: ClientAction) -> Result<(), &'static str> {
    match (role, action) {
        // Layer 1A: protected apps ONLY forward through <app_port>.
        (ClientRole::ProtectedApp, ClientAction::ForwardAppProxy) => Ok(()),
        (ClientRole::ProtectedApp, _) => {
            Err("protected app role is strictly confined to Layer 1A app proxy forwarding")
        }

        // Layer 1B & read-only diagnostics: internal gateway probes.
        (
            ClientRole::InternalGatewayProbe,
            ClientAction::ForwardInternalProbe
            | ClientAction::ReadGatewayStatus
            | ClientAction::ReadProxyList
            | ClientAction::RunDelayProbe,
        ) => Ok(()),
        (ClientRole::InternalGatewayProbe, ClientAction::ForwardAppProxy) => {
            Err("internal probe role must use Layer 1B internal proxy, not Layer 1A app port")
        }
        (ClientRole::InternalGatewayProbe, _) => {
            Err("internal probe role is denied mutating console and privileged helper actions")
        }

        // Read-only console observer.
        (
            ClientRole::ConsoleReadOnly,
            ClientAction::ReadGatewayStatus | ClientAction::ReadProxyList,
        ) => Ok(()),
        (ClientRole::ConsoleReadOnly, _) => {
            Err("read-only console role is denied forwarding, probes, and mutating actions")
        }

        // Authenticated Console admin (Layer 3 mediated control plane).
        (
            ClientRole::ConsoleAdmin,
            ClientAction::ReadGatewayStatus
            | ClientAction::ReadProxyList
            | ClientAction::RunDelayProbe
            | ClientAction::ToggleManualBlock
            | ClientAction::SelectProxyNode
            | ClientAction::ManageFailoverTrust
            | ClientAction::ApplyManagedConfig
            | ClientAction::StopManagedCore
            | ClientAction::IssueProbeToken,
        ) => Ok(()),
        (ClientRole::ConsoleAdmin, ClientAction::ForwardAppProxy | ClientAction::ForwardInternalProbe) => {
            Err("console admin role cannot hijack proxy data listeners")
        }
        (ClientRole::ConsoleAdmin, ClientAction::DirectHelperRpc) => {
            Err("direct root helper or Mihomo core socket access is forbidden for console clients")
        }
    }
}

/// Kernel-reported Unix socket peer identity (`getpeereid` + `LOCAL_PEERPID` +
/// optional `LOCAL_PEERTOKEN` `pidversion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub pid_version: Option<i32>,
}

/// Compute the dedicated protected-app GID (`60000 + uid`) for `uid`.
pub const fn protected_gid_for_uid(uid: u32) -> Option<u32> {
    uid.checked_add(PROTECTED_GID_OFFSET)
}

/// Returns `true` iff `peer` runs under the protected-app GID (`60000 + target_uid`).
pub const fn is_protected_app_peer(peer: &PeerCredentials, target_uid: u32) -> bool {
    match protected_gid_for_uid(target_uid) {
        Some(pgid) => peer.gid == pgid,
        None => false,
    }
}

/// Verify a peer connecting to `console-v1.sock` / `console-v2.sock`
/// (mirrors `Sources/resident.py::identify` UID/GID/PID checks).
pub fn verify_console_peer(
    peer: &PeerCredentials,
    expected_uid: u32,
    expected_gid: u32,
) -> Result<(), &'static str> {
    if peer.pid <= 1 {
        return Err("console peer PID is invalid");
    }
    if peer.uid != expected_uid || peer.gid != expected_gid {
        return Err("console peer UID/GID mismatch");
    }
    if is_protected_app_peer(peer, expected_uid) {
        return Err("protected app GID is forbidden on console socket");
    }
    Ok(())
}

/// Verify the root Protection Helper peer from `gateway-rs`
/// (mirrors `Sources/firewall_watch.py::Receiver::connect` + PID pinning).
pub fn verify_helper_peer(
    peer: &PeerCredentials,
    expected_helper_pid: u32,
) -> Result<(), &'static str> {
    if peer.uid != 0 {
        return Err("protection helper peer must run as root (uid 0)");
    }
    if peer.pid <= 1 || peer.pid != expected_helper_pid {
        return Err("protection helper peer PID mismatch");
    }
    Ok(())
}

/// Verify the pinned `gateway-rs` peer from the root Protection Helper
/// (mirrors `firewall_watch.py::start` + Topic 53 `audit_token_t` `pidversion` pinning).
pub fn verify_gateway_peer(
    peer: &PeerCredentials,
    target_uid: u32,
    expected_gateway_pid: u32,
    expected_pid_version: i32,
) -> Result<(), &'static str> {
    if peer.uid != target_uid {
        return Err("gateway peer UID mismatch");
    }
    if is_protected_app_peer(peer, target_uid) {
        return Err("protected app GID cannot impersonate gateway on helper socket");
    }
    if peer.pid <= 1 || peer.pid != expected_gateway_pid {
        return Err("gateway peer PID mismatch");
    }
    match peer.pid_version {
        Some(ver) if ver == expected_pid_version => Ok(()),
        Some(_) => Err("gateway peer pidversion mismatch (possible PID reuse)"),
        None => Err("gateway peer missing LOCAL_PEERTOKEN pidversion"),
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_valid_vless_config() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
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
                "use-hosts": false,
                "use-system-hosts": false,
                "enhanced-mode": "redir-host",
                "prefer-h3": false,
                "respect-rules": false,
                "fallback": [],
                "fallback-filter": { "geoip": false },
                "nameserver": ["https://1.1.1.1/dns-query#GLOBAL"],
                "proxy-server-nameserver": ["https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"],
                "default-nameserver": ["127.0.0.1:1"]
            },
            "proxies": [
                {
                    "name": "Tokyo-01",
                    "type": "vless",
                    "server": "93.184.216.34",
                    "port": 443,
                    "uuid": "550e8400-e29b-41d4-a716-446655440000",
                    "tls": true,
                    "flow": "xtls-rprx-vision",
                    "network": "tcp",
                    "servername": "cdn.example.com",
                    "client-fingerprint": "chrome",
                    "udp": false,
                    "skip-cert-verify": false,
                    "reality-opts": {
                        "public-key": "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
                        "short-id": "a1b2c3d4"
                    }
                },
                {
                    "name": "Singapore-02",
                    "type": "trojan",
                    "server": "sg.example.com",
                    "port": 443,
                    "password": "example-trojan-password-not-real",
                    "sni": "sg.example.com",
                    "network": "ws",
                    "udp": false,
                    "skip-cert-verify": false,
                    "ws-opts": {
                        "path": "/ws",
                        "headers": { "Host": "sg.example.com" }
                    }
                }
            ],
            "proxy-groups": [
                {
                    "name": "ClaudeAuto",
                    "type": "fallback",
                    "proxies": ["Tokyo-01", "Singapore-02"],
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": 300,
                    "timeout": 3500,
                    "lazy": true
                },
                {
                    "name": "ClaudeEntry",
                    "type": "select",
                    "proxies": ["ClaudeAuto", "Tokyo-01", "Singapore-02"]
                }
            ],
            "listeners": [
                {
                    "name": "protected-gateway",
                    "type": "mixed",
                    "listen": "127.0.0.1",
                    "port": 17893,
                    "proxy": "ClaudeEntry",
                    "udp": false
                }
            ],
            "rules": ["MATCH,ClaudeEntry"]
        }))
        .unwrap()
    }

    fn mutate_config(f: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>)) -> Vec<u8> {
        let mut val: serde_json::Value =
            serde_json::from_slice(&sample_valid_vless_config()).unwrap();
        f(val.as_object_mut().unwrap());
        serde_json::to_vec(&val).unwrap()
    }

    // -----------------------------------------------------------------------
    // 1. SessionSecret Redaction & Constant-Time Comparison Tests
    // -----------------------------------------------------------------------

    #[test]
    fn session_secret_debug_and_display_always_redact() {
        let raw = "super-sensitive-ephemeral-proxy-token-9876543210";
        let secret = SessionSecret::from_str_checked(raw).unwrap();

        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret:#?}"), "[REDACTED]");

        #[derive(Debug)]
        #[allow(dead_code)]
        struct Wrapper {
            user: &'static str,
            secret: SessionSecret,
        }
        let wrapped = Wrapper {
            user: "cm",
            secret: secret.clone(),
        };
        let debug_str = format!("{wrapped:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains(raw));
        assert!(!debug_str.contains("super-sensitive"));
        assert!(!debug_str.contains("9876543210"));

        // Verify HelperRequest::ApplyManagedConfigBytes Debug also redacts embedded secrets.
        let cfg_req =
            HelperRequest::apply_managed_config_bytes(7, sample_valid_vless_config());
        let req_debug = format!("{cfg_req:?}");
        assert!(req_debug.contains("[REDACTED]"));
        assert!(!req_debug.contains("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!req_debug.contains("example-trojan-password-not-real"));

        let fp = secret.fingerprint_sha256();
        assert!(is_valid_sha256_hex(&fp));
        assert!(!fp.contains(raw));
    }

    #[test]
    fn session_secret_validation_and_csprng_generation() {
        assert_eq!(SessionSecret::new(Vec::new()), Err(IpcError::EmptySecret));
        assert_eq!(
            SessionSecret::new(vec![b'a'; MAX_SECRET_LEN + 1]),
            Err(IpcError::SecretTooLong {
                len: MAX_SECRET_LEN + 1,
                max: MAX_SECRET_LEN,
            })
        );
        assert_eq!(
            SessionSecret::new(b"abc\r\ndef".to_vec()),
            Err(IpcError::InvalidSecretChar)
        );
        assert_eq!(
            SessionSecret::new(b"abc\0def".to_vec()),
            Err(IpcError::InvalidSecretChar)
        );

        let g1 = SessionSecret::generate().unwrap();
        let g2 = SessionSecret::generate().unwrap();
        assert_eq!(g1.len(), 64);
        assert_eq!(g2.len(), 64);
        assert!(is_valid_sha256_hex(
            std::str::from_utf8(g1.expose_bytes()).unwrap()
        ));
        assert!(!g1.ct_eq(&g2));
        assert_eq!(format!("{g1:?}"), "[REDACTED]");
    }

    #[test]
    fn session_secret_constant_time_equality() {
        let a = SessionSecret::from_str_checked("a1b2c3d4e5f60718293a4b5c6d7e8f90").unwrap();
        let b = SessionSecret::from_str_checked("a1b2c3d4e5f60718293a4b5c6d7e8f90").unwrap();
        let diff_first =
            SessionSecret::from_str_checked("b1b2c3d4e5f60718293a4b5c6d7e8f90").unwrap();
        let diff_mid =
            SessionSecret::from_str_checked("a1b2c3d4e5f60719293a4b5c6d7e8f90").unwrap();
        let diff_last =
            SessionSecret::from_str_checked("a1b2c3d4e5f60718293a4b5c6d7e8f91").unwrap();
        let prefix = SessionSecret::from_str_checked("a1b2c3d4e5f60718").unwrap();

        assert!(a.ct_eq(&b));
        assert_eq!(a, b);
        assert!(a.ct_eq_bytes(b"a1b2c3d4e5f60718293a4b5c6d7e8f90"));

        assert!(!a.ct_eq(&diff_first));
        assert!(!a.ct_eq(&diff_mid));
        assert!(!a.ct_eq(&diff_last));
        assert!(!a.ct_eq(&prefix));
        assert!(!a.ct_eq_bytes(b""));
        assert!(!a.ct_eq_bytes(b"a1b2c3d4e5f60718293a4b5c6d7e8f90x"));
        assert!(ct_eq_slices(b"", b""));
        assert!(!ct_eq_slices(b"", b"\0"));
    }

    // -----------------------------------------------------------------------
    // 2. Bounded Framing & Malformed Input Rejection Tests
    // -----------------------------------------------------------------------

    #[test]
    fn frame_bounds_and_concatenated_decoding() {
        let max_cmd = vec![b'x'; MAX_CMD_FRAME];
        let encoded = encode_frame(&max_cmd, MAX_CMD_FRAME).unwrap();
        let (decoded, rest) = decode_frame(&encoded, MAX_CMD_FRAME).unwrap();
        assert_eq!(decoded, max_cmd.as_slice());
        assert!(rest.is_empty());

        let oversize_cmd = vec![b'x'; MAX_CMD_FRAME + 1];
        assert_eq!(
            encode_frame(&oversize_cmd, MAX_CMD_FRAME),
            Err(IpcError::FrameTooLarge {
                len: MAX_CMD_FRAME + 1,
                max_len: MAX_CMD_FRAME,
            })
        );

        let max_ipc = vec![b'y'; MAX_IPC_FRAME];
        let enc_big = encode_frame(&max_ipc, MAX_IPC_FRAME).unwrap();
        let (dec_big, rest_big) = decode_frame(&enc_big, MAX_IPC_FRAME).unwrap();
        assert_eq!(dec_big.len(), MAX_IPC_FRAME);
        assert!(rest_big.is_empty());

        let oversize_ipc = vec![b'y'; MAX_IPC_FRAME + 1];
        assert_eq!(
            encode_frame(&oversize_ipc, MAX_IPC_FRAME),
            Err(IpcError::FrameTooLarge {
                len: MAX_IPC_FRAME + 1,
                max_len: MAX_IPC_FRAME,
            })
        );

        // Stream two concatenated frames.
        let mut stream = Vec::new();
        write_frame(&mut stream, b"first", MAX_CMD_FRAME).unwrap();
        write_frame(&mut stream, b"second", MAX_CMD_FRAME).unwrap();
        let mut cursor = Cursor::new(stream);
        assert_eq!(read_frame(&mut cursor, MAX_CMD_FRAME).unwrap(), b"first");
        assert_eq!(read_frame(&mut cursor, MAX_CMD_FRAME).unwrap(), b"second");
    }

    #[test]
    fn frame_rejects_malformed_empty_truncated_and_oversize_headers() {
        assert_eq!(encode_frame(b"", MAX_CMD_FRAME), Err(IpcError::EmptyFrame));
        assert_eq!(
            encode_frame(b"a", 0),
            Err(IpcError::InvalidFrameLimit { max_len: 0 })
        );
        assert_eq!(
            encode_frame(b"a", MAX_IPC_FRAME + 1),
            Err(IpcError::InvalidFrameLimit {
                max_len: MAX_IPC_FRAME + 1
            })
        );

        // Zero-length frame on wire.
        assert_eq!(
            decode_frame(&[0, 0, 0, 0], MAX_CMD_FRAME),
            Err(IpcError::EmptyFrame)
        );
        // Truncated header.
        assert_eq!(
            decode_frame(&[0, 0, 1], MAX_CMD_FRAME),
            Err(IpcError::TruncatedHeader { actual: 3 })
        );
        // Truncated payload.
        assert_eq!(
            decode_frame(&[0, 0, 0, 10, b'a', b'b'], MAX_CMD_FRAME),
            Err(IpcError::TruncatedPayload {
                expected: 10,
                actual: 2
            })
        );
        // Malicious 0xFFFF_FFFF header rejected before allocation in both decode_frame & read_frame.
        let giant_header = [0xff, 0xff, 0xff, 0xff];
        assert_eq!(
            decode_frame(&giant_header, MAX_IPC_FRAME),
            Err(IpcError::FrameTooLarge {
                len: u32::MAX as usize,
                max_len: MAX_IPC_FRAME,
            })
        );
        let mut cursor = Cursor::new(giant_header);
        assert_eq!(
            read_frame(&mut cursor, MAX_IPC_FRAME),
            Err(IpcError::FrameTooLarge {
                len: u32::MAX as usize,
                max_len: MAX_IPC_FRAME,
            })
        );
    }

    #[test]
    fn helper_request_and_response_wire_round_trip_and_tamper_checks() {
        let valid_cfg = sample_valid_vless_config();
        let reqs = vec![
            HelperRequest::apply_managed_config_bytes(1, valid_cfg.clone()),
            HelperRequest::stop_managed_core(2),
            HelperRequest::query_audit_sample(3),
            HelperRequest::verify_firewall_baseline(4, "a".repeat(64), "b".repeat(64)),
        ];

        for req in reqs {
            let wire = encode_request(&req).unwrap();
            let decoded = decode_verified_request(&wire).unwrap();
            assert_eq!(decoded, req);

            let mut cursor = Cursor::new(wire);
            let stream_decoded = read_request(&mut cursor).unwrap();
            assert_eq!(stream_decoded, req);
        }

        // Trailing bytes rejected.
        let mut with_trailing = encode_request(&HelperRequest::stop_managed_core(9)).unwrap();
        with_trailing.push(b'X');
        assert_eq!(
            decode_request(&with_trailing),
            Err(IpcError::TrailingBytes { extra: 1 })
        );

        // Unknown frame kind rejected.
        let bad_kind = encode_frame(&[0x99, b'{', b'}'], MAX_CMD_FRAME).unwrap();
        assert_eq!(
            decode_request(&bad_kind),
            Err(IpcError::UnknownFrameKind(0x99))
        );

        // Frame kind mismatch rejected (StopManagedCore header carrying QueryAuditSample JSON).
        let mut mismatch_payload = vec![FrameKind::StopManagedCore as u8];
        mismatch_payload.extend_from_slice(br#"{"action":"query_audit_sample","request_id":5}"#);
        let mismatch_frame = encode_frame(&mismatch_payload, MAX_CMD_FRAME).unwrap();
        assert_eq!(
            decode_request(&mismatch_frame),
            Err(IpcError::FrameKindMismatch {
                expected: FrameKind::StopManagedCore as u8,
                actual: FrameKind::QueryAuditSample as u8,
            })
        );

        // Oversize control command (> 8192 bytes) rejected even via streaming reader.
        let mut oversize_ctrl = vec![FrameKind::StopManagedCore as u8];
        oversize_ctrl.resize(MAX_CMD_FRAME + 2, b' ');
        let forged_frame = encode_frame(&oversize_ctrl, MAX_IPC_FRAME).unwrap();
        assert_eq!(
            decode_request(&forged_frame),
            Err(IpcError::FrameTooLarge {
                len: MAX_CMD_FRAME + 2,
                max_len: MAX_CMD_FRAME,
            })
        );
        let mut cursor = Cursor::new(forged_frame);
        assert_eq!(
            read_request(&mut cursor),
            Err(IpcError::FrameTooLarge {
                len: MAX_CMD_FRAME + 2,
                max_len: MAX_CMD_FRAME,
            })
        );

        // Tampered config_bytes failing SHA-256 integrity check.
        let mut tampered =
            encode_request(&HelperRequest::apply_managed_config_bytes(10, valid_cfg)).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(decode_request(&tampered), Err(IpcError::DigestMismatch));

        // Path-injection field inside RPC metadata JSON rejected by deny_unknown_fields.
        let injected_meta = br#"{"request_id":11,"expected_sha256":"0000000000000000000000000000000000000000000000000000000000000000","config_path":"/etc/passwd"}"#;
        let mut injected_body = vec![FrameKind::ApplyManagedConfigBytes as u8];
        injected_body.extend_from_slice(&(injected_meta.len() as u16).to_be_bytes());
        injected_body.extend_from_slice(injected_meta);
        injected_body.extend_from_slice(b"{}");
        let injected_frame = encode_frame(&injected_body, MAX_IPC_FRAME).unwrap();
        assert!(matches!(
            decode_request(&injected_frame),
            Err(IpcError::MalformedJson(_))
        ));

        // Path-injection field inside control command JSON rejected by deny_unknown_fields.
        let mut injected_ctrl = vec![FrameKind::StopManagedCore as u8];
        injected_ctrl.extend_from_slice(
            br#"{"action":"stop_managed_core","request_id":12,"path":"/var/run/evil"}"#,
        );
        let injected_ctrl_frame = encode_frame(&injected_ctrl, MAX_CMD_FRAME).unwrap();
        assert!(matches!(
            decode_request(&injected_ctrl_frame),
            Err(IpcError::MalformedJson(_))
        ));

        // Response round-trip & policy Event conversion.
        let sample_resp = HelperResponse::AuditSample {
            request_id: 3,
            ok: true,
            checked_monotonic_secs: 1002.5,
            process_count: 2,
            recheck_ps: false,
            santa_ok: Some(true),
            reason: None,
        };
        let resp_wire = encode_response(&sample_resp).unwrap();
        let resp_dec = decode_response(&resp_wire).unwrap();
        assert_eq!(resp_dec, sample_resp);
        assert_eq!(
            resp_dec.to_policy_event(),
            Some(Event::AuditSample {
                ok: true,
                checked: 1002.5,
                count: 2,
                recheck_ps: false,
                reason: None,
                channel_closed: false,
                santa_ok: Some(true),
            })
        );
    }

    // -----------------------------------------------------------------------
    // 3. Helper-Side Config Payload Re-Validation Tests
    // -----------------------------------------------------------------------

    #[test]
    fn validate_helper_config_accepts_sanitized_vless_trojan_and_ip_only_dns() {
        let valid = sample_valid_vless_config();
        let summary = validate_helper_config_payload(&valid).unwrap();
        assert_eq!(summary.entry_group, "ClaudeEntry");
        assert_eq!(summary.listener_port, MANAGED_UPSTREAM_PORT);
        assert_eq!(summary.proxy_count, 2);
        assert_eq!(summary.group_count, 2);
        assert_eq!(summary.sha256_hex, sha256_hex(&valid));

        // Tier 1 IP-only loopback DNS trap and empty rules accepted ONLY when all proxies are IP literals.
        let ip_only = mutate_config(|root| {
            root["proxies"][1]["server"] = serde_json::json!("93.184.216.35");
            root.insert(
                "dns".into(),
                serde_json::json!({
                    "enable": true,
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
                }),
            );
            root.insert("rules".into(), serde_json::json!([]));
        });
        assert!(validate_helper_config_payload(&ip_only).is_ok());

        // Tier 1 trap MUST be rejected if any proxy uses a domain hostname.
        let bad_tier1_with_domain = mutate_config(|root| {
            root["dns"]["proxy-server-nameserver"] = serde_json::json!(["tcp://127.0.0.1:1"]);
        });
        assert!(validate_helper_config_payload(&bad_tier1_with_domain).is_err());

        // End-to-end compatibility: digest::sanitize_managed_config output passes
        // encode_request -> read_request / read_verified_request cleanly!
        let sanitized = crate::digest::sanitize_managed_config(&serde_json::json!({
            "proxies": [
                {
                    "name": "Edge-1",
                    "type": "vless",
                    "server": "93.184.216.34",
                    "port": 443,
                    "uuid": "550e8400-e29b-41d4-a716-446655440000",
                    "tls": true,
                    "servername": "edge.example.com",
                    "client-fingerprint": "chrome",
                    "udp": false,
                    "skip-cert-verify": false
                },
                {
                    "name": "Edge-2",
                    "type": "trojan",
                    "server": "93.184.216.35",
                    "port": 443,
                    "password": "fixture-password",
                    "sni": "edge2.example.com",
                    "udp": false,
                    "skip-cert-verify": false
                }
            ],
            "proxy-groups": [
                {
                    "name": "Entry",
                    "type": "select",
                    "proxies": ["Auto", "Edge-1", "Edge-2"]
                },
                {
                    "name": "Auto",
                    "type": "fallback",
                    "proxies": ["Edge-1", "Edge-2"],
                    "url": "https://www.gstatic.com/generate_204"
                }
            ]
        }))
        .unwrap();
        let sanitized_bytes = serde_json::to_vec(&sanitized).unwrap();
        let frame = encode_request(&HelperRequest::apply_managed_config_bytes(
            42,
            sanitized_bytes,
        ))
        .unwrap();
        let mut cursor = Cursor::new(frame);
        let (req, summary) = read_verified_request(&mut cursor).unwrap();
        assert_eq!(req.request_id(), 42);
        assert_eq!(summary.unwrap().entry_group, "Entry");
    }

    #[test]
    fn validate_helper_config_rejects_tun_allow_lan_controllers_scripts_providers_and_paths() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "tun.enable=true",
                mutate_config(|r| {
                    r.insert(
                        "tun".into(),
                        serde_json::json!({"enable": true, "auto-route": false}),
                    );
                }),
            ),
            (
                "tun.auto-route=true",
                mutate_config(|r| {
                    r.insert(
                        "tun".into(),
                        serde_json::json!({"enable": false, "auto-route": true}),
                    );
                }),
            ),
            (
                "allow-lan=true",
                mutate_config(|r| {
                    r.insert("allow-lan".into(), serde_json::json!(true));
                }),
            ),
            (
                "external-controller TCP",
                mutate_config(|r| {
                    r.insert(
                        "external-controller".into(),
                        serde_json::json!("127.0.0.1:9090"),
                    );
                }),
            ),
            (
                "external-controller-unix path injection",
                mutate_config(|r| {
                    r.insert(
                        "external-controller-unix".into(),
                        serde_json::json!("/tmp/hijack.sock"),
                    );
                }),
            ),
            (
                "external-ui path injection",
                mutate_config(|r| {
                    r.insert("external-ui".into(), serde_json::json!("/tmp/ui"));
                }),
            ),
            (
                "script directive",
                mutate_config(|r| {
                    r.insert(
                        "script".into(),
                        serde_json::json!({"code": "def main(ctx, meta): return 'DIRECT'"}),
                    );
                }),
            ),
            (
                "proxy-providers",
                mutate_config(|r| {
                    r.insert(
                        "proxy-providers".into(),
                        serde_json::json!({"sub": {"type": "http", "url": "https://evil.example/sub"}}),
                    );
                }),
            ),
            (
                "rule-providers",
                mutate_config(|r| {
                    r.insert(
                        "rule-providers".into(),
                        serde_json::json!({"rp": {"type": "file", "path": "/etc/passwd"}}),
                    );
                }),
            ),
            (
                "arbitrary config_path field",
                mutate_config(|r| {
                    r.insert(
                        "config_path".into(),
                        serde_json::json!("/Users/attacker/evil.yaml"),
                    );
                }),
            ),
            (
                "non-global mode",
                mutate_config(|r| {
                    r.insert("mode".into(), serde_json::json!("rule"));
                }),
            ),
            (
                "non-loopback bind-address",
                mutate_config(|r| {
                    r.insert("bind-address".into(), serde_json::json!("0.0.0.0"));
                }),
            ),
            (
                "non-zero legacy mixed-port",
                mutate_config(|r| {
                    r.insert("mixed-port".into(), serde_json::json!(7890));
                }),
            ),
            (
                "non-loopback listener 0.0.0.0",
                mutate_config(|r| {
                    r.insert(
                        "listeners".into(),
                        serde_json::json!([{
                            "name": "protected-gateway",
                            "type": "mixed",
                            "listen": "0.0.0.0",
                            "port": 17893,
                            "proxy": "ClaudeEntry",
                            "udp": false
                        }]),
                    );
                }),
            ),
            (
                "non-loopback listener LAN IP",
                mutate_config(|r| {
                    r.insert(
                        "listeners".into(),
                        serde_json::json!([{
                            "name": "protected-gateway",
                            "type": "mixed",
                            "listen": "192.168.1.50",
                            "port": 17893,
                            "proxy": "ClaudeEntry",
                            "udp": false
                        }]),
                    );
                }),
            ),
            (
                "listener wrong port 7893",
                mutate_config(|r| {
                    r.insert(
                        "listeners".into(),
                        serde_json::json!([{
                            "name": "protected-gateway",
                            "type": "mixed",
                            "listen": "127.0.0.1",
                            "port": 7893,
                            "proxy": "ClaudeEntry",
                            "udp": false
                        }]),
                    );
                }),
            ),
            (
                "listener udp enabled",
                mutate_config(|r| {
                    r.insert(
                        "listeners".into(),
                        serde_json::json!([{
                            "name": "protected-gateway",
                            "type": "mixed",
                            "listen": "127.0.0.1",
                            "port": 17893,
                            "proxy": "ClaudeEntry",
                            "udp": true
                        }]),
                    );
                }),
            ),
            (
                "listener users injected by gateway",
                mutate_config(|r| {
                    r.insert(
                        "listeners".into(),
                        serde_json::json!([{
                            "name": "protected-gateway",
                            "type": "mixed",
                            "listen": "127.0.0.1",
                            "port": 17893,
                            "proxy": "ClaudeEntry",
                            "udp": false,
                            "users": [{"username": "a", "password": "b"}]
                        }]),
                    );
                }),
            ),
            (
                "dns.listen enabled",
                mutate_config(|r| {
                    r.get_mut("dns")
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .insert("listen".into(), serde_json::json!("0.0.0.0:53"));
                }),
            ),
            (
                "dns system resolver",
                mutate_config(|r| {
                    r.get_mut("dns")
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .insert(
                            "proxy-server-nameserver".into(),
                            serde_json::json!(["system"]),
                        );
                }),
            ),
            (
                "dns domain DoH bootstrap",
                mutate_config(|r| {
                    r.get_mut("dns")
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .insert(
                            "proxy-server-nameserver".into(),
                            serde_json::json!(["https://dns.google/dns-query"]),
                        );
                }),
            ),
            (
                "rules GEOIP escape",
                mutate_config(|r| {
                    r.insert(
                        "rules".into(),
                        serde_json::json!(["GEOIP,CN,DIRECT", "MATCH,ClaudeEntry"]),
                    );
                }),
            ),
            (
                "skip-cert-verify=true",
                mutate_config(|r| {
                    r["proxies"][0]["skip-cert-verify"] = serde_json::json!(true);
                }),
            ),
            (
                "vless tls=false",
                mutate_config(|r| {
                    r["proxies"][0]["tls"] = serde_json::json!(false);
                }),
            ),
            (
                "proxy loopback SSRF server",
                mutate_config(|r| {
                    r["proxies"][0]["server"] = serde_json::json!("127.0.0.1");
                }),
            ),
            (
                "proxy IPv4-mapped IPv6 loopback SSRF",
                mutate_config(|r| {
                    r["proxies"][0]["server"] = serde_json::json!("::ffff:127.0.0.1");
                }),
            ),
            (
                "proxy Fake-IP range server",
                mutate_config(|r| {
                    r["proxies"][0]["server"] = serde_json::json!("198.18.0.1");
                }),
            ),
            (
                "proxy octal/decimal IP smuggling",
                mutate_config(|r| {
                    r["proxies"][0]["server"] = serde_json::json!("127.1");
                }),
            ),
            (
                "group DIRECT escape",
                mutate_config(|r| {
                    r["proxy-groups"][1]["proxies"] = serde_json::json!(["DIRECT", "Tokyo-01"]);
                }),
            ),
            (
                "group SSRF test url",
                mutate_config(|r| {
                    r["proxy-groups"][0]["url"] =
                        serde_json::json!("http://169.254.169.254/latest/meta-data/");
                }),
            ),
            (
                "group cycle",
                mutate_config(|r| {
                    r.insert(
                        "proxy-groups".into(),
                        serde_json::json!([
                            {"name": "ClaudeEntry", "type": "select", "proxies": ["G2"]},
                            {"name": "G2", "type": "select", "proxies": ["ClaudeEntry"]}
                        ]),
                    );
                }),
            ),
            (
                "unreachable side group cycle",
                mutate_config(|r| {
                    r["proxy-groups"]
                        .as_array_mut()
                        .unwrap()
                        .push(serde_json::json!({"name": "OrphanA", "type": "select", "proxies": ["OrphanB"]}));
                    r["proxy-groups"]
                        .as_array_mut()
                        .unwrap()
                        .push(serde_json::json!({"name": "OrphanB", "type": "select", "proxies": ["OrphanA"]}));
                }),
            ),
            (
                "case-mutated Allow-Lan key bypass attempt",
                mutate_config(|r| {
                    r.insert("Allow-Lan".into(), serde_json::json!(true));
                }),
            ),
            // --- Regression tests for Review [8] P0-1, P0-2, P1-2..P1-7 ---
            (
                "omitted dns object (host OS DNS leak)",
                mutate_config(|r| {
                    r.remove("dns");
                }),
            ),
            (
                "dns.enable=false",
                mutate_config(|r| {
                    r["dns"]["enable"] = serde_json::json!(false);
                }),
            ),
            (
                "omitted dns.use-system-hosts",
                mutate_config(|r| {
                    r["dns"].as_object_mut().unwrap().remove("use-system-hosts");
                }),
            ),
            (
                "empty dns.nameserver array",
                mutate_config(|r| {
                    r["dns"]["nameserver"] = serde_json::json!([]);
                }),
            ),
            (
                "untagged dns.nameserver missing #GLOBAL",
                mutate_config(|r| {
                    r["dns"]["nameserver"] = serde_json::json!(["https://1.1.1.1/dns-query"]);
                }),
            ),
            (
                "omitted profile object",
                mutate_config(|r| {
                    r.remove("profile");
                }),
            ),
            (
                "omitted tun object",
                mutate_config(|r| {
                    r.remove("tun");
                }),
            ),
            (
                "omitted allow-lan",
                mutate_config(|r| {
                    r.remove("allow-lan");
                }),
            ),
            (
                "rule-target DIRECT injection via comma in group name",
                mutate_config(|r| {
                    r["proxy-groups"][1]["name"] = serde_json::json!("x,DIRECT");
                    r["listeners"][0]["proxy"] = serde_json::json!("x,DIRECT");
                    r["rules"] = serde_json::json!(["MATCH,x,DIRECT"]);
                }),
            ),
            (
                "NAT64 IPv6 SSRF address 64:ff9b::127.0.0.1",
                mutate_config(|r| {
                    r["proxies"][0]["server"] = serde_json::json!("64:ff9b::127.0.0.1");
                }),
            ),
            (
                "SIIT IPv4-translated IPv6 ::ffff:0:127.0.0.1",
                mutate_config(|r| {
                    r["proxies"][0]["server"] = serde_json::json!("::ffff:0:127.0.0.1");
                }),
            ),
            (
                "6to4 IPv6 SSRF 2002:7f00:0001::1",
                mutate_config(|r| {
                    r["proxies"][0]["server"] = serde_json::json!("2002:7f00:0001::1");
                }),
            ),
            (
                "Teredo IPv6 2001::1",
                mutate_config(|r| {
                    r["proxies"][0]["server"] = serde_json::json!("2001::1");
                }),
            ),
            (
                "forbidden url-test group type",
                mutate_config(|r| {
                    r["proxy-groups"][0]["type"] = serde_json::json!("url-test");
                }),
            ),
            (
                "forbidden load-balance group type",
                mutate_config(|r| {
                    r["proxy-groups"][0]["type"] = serde_json::json!("load-balance");
                }),
            ),
            (
                "listeners[0].proxy pointing to fallback instead of select",
                mutate_config(|r| {
                    r["listeners"][0]["proxy"] = serde_json::json!("ClaudeAuto");
                    r["rules"] = serde_json::json!(["MATCH,ClaudeAuto"]);
                }),
            ),
            (
                "fallback group with only 1 member",
                mutate_config(|r| {
                    r["proxy-groups"][0]["proxies"] = serde_json::json!(["Tokyo-01"]);
                }),
            ),
            (
                "fallback group missing required url",
                mutate_config(|r| {
                    r["proxy-groups"][0].as_object_mut().unwrap().remove("url");
                }),
            ),
            (
                "ws-opts non-ASCII path",
                mutate_config(|r| {
                    r["proxies"][1]["ws-opts"]["path"] = serde_json::json!("/ws/\u{00e9}");
                }),
            ),
            (
                "ws-opts ?ed= smuggling path",
                mutate_config(|r| {
                    r["proxies"][1]["ws-opts"]["path"] = serde_json::json!("/ws?ed=10000000");
                }),
            ),
            (
                "empty ws-opts missing path",
                mutate_config(|r| {
                    r["proxies"][1]["ws-opts"] = serde_json::json!({});
                }),
            ),
            (
                "VLESS reality-opts missing client-fingerprint",
                mutate_config(|r| {
                    r["proxies"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("client-fingerprint");
                }),
            ),
            (
                "VLESS reality-opts non-43-char public-key",
                mutate_config(|r| {
                    r["proxies"][0]["reality-opts"]["public-key"] = serde_json::json!("shortkey");
                }),
            ),
            (
                "VLESS forbidden flow xtls-rprx-vision-udp443",
                mutate_config(|r| {
                    r["proxies"][0]["flow"] = serde_json::json!("xtls-rprx-vision-udp443");
                }),
            ),
            (
                "VLESS non-RFC4122 uuid",
                mutate_config(|r| {
                    r["proxies"][0]["uuid"] = serde_json::json!("not-a-valid-uuid");
                }),
            ),
            (
                "Trojan control char in password",
                mutate_config(|r| {
                    r["proxies"][1]["password"] = serde_json::json!("bad\x07pass");
                }),
            ),
            (
                "bracketed IPv4 in DoH authority",
                mutate_config(|r| {
                    r["dns"]["proxy-server-nameserver"] =
                        serde_json::json!(["https://[1.1.1.1]/dns-query"]);
                }),
            ),
            (
                "signed port in DoH authority",
                mutate_config(|r| {
                    r["dns"]["proxy-server-nameserver"] =
                        serde_json::json!(["https://1.1.1.1:+443/dns-query"]);
                }),
            ),
        ];

        for (label, payload) in cases {
            let err = validate_helper_config_payload(&payload)
                .expect_err(&format!("expected rejection for case: {label}"));
            assert!(
                matches!(err, IpcError::InvalidConfig(_)),
                "case `{label}` returned unexpected error: {err:?}"
            );

            // End-to-end check: even wrapped in a valid signed ApplyManagedConfigBytes
            // frame, decode_request, read_request, and decode_verified_request MUST ALL reject it.
            let frame =
                encode_request(&HelperRequest::apply_managed_config_bytes(99, payload)).unwrap();
            assert!(
                decode_request(&frame).is_err(),
                "decode_request failed to reject unsafe case `{label}`"
            );
            assert!(
                decode_verified_request(&frame).is_err(),
                "decode_verified_request failed to reject unsafe case `{label}`"
            );
            let mut cursor = Cursor::new(frame);
            assert!(
                read_request(&mut cursor).is_err(),
                "read_request failed to reject unsafe case `{label}`"
            );
        }
    }

    #[test]
    fn validate_helper_config_rejects_duplicate_keys_deep_nesting_nul_and_oversize() {
        // Duplicate JSON key smuggling (`allow-lan: true` shadowed by `allow-lan: false`).
        let dup = br#"{"mode":"global","allow-lan":true,"allow-lan":false}"#;
        assert_eq!(
            validate_helper_config_payload(dup),
            Err(IpcError::DuplicateJsonKey("allow-lan".into()))
        );

        // Deep JSON nesting bomb (> MAX_CONFIG_JSON_DEPTH).
        let mut deep = String::new();
        for _ in 0..24 {
            deep.push_str(r#"{"a":"#);
        }
        deep.push('1');
        for _ in 0..24 {
            deep.push('}');
        }
        assert_eq!(
            validate_helper_config_payload(deep.as_bytes()),
            Err(IpcError::JsonDepthExceeded {
                max_depth: MAX_CONFIG_JSON_DEPTH
            })
        );

        // NUL byte & non-UTF-8 & empty & oversize.
        assert!(matches!(
            validate_helper_config_payload(b""),
            Err(IpcError::InvalidConfig(_))
        ));
        assert!(matches!(
            validate_helper_config_payload(b"{\"mode\":\"global\"\0}"),
            Err(IpcError::InvalidConfig(_))
        ));
        assert!(matches!(
            validate_helper_config_payload(&[0xff, 0xfe]),
            Err(IpcError::InvalidConfig(_))
        ));
        let oversize = vec![b' '; MAX_MANAGED_CONFIG_BYTES + 1];
        assert_eq!(
            validate_helper_config_payload(&oversize),
            Err(IpcError::FrameTooLarge {
                len: MAX_MANAGED_CONFIG_BYTES + 1,
                max_len: MAX_MANAGED_CONFIG_BYTES,
            })
        );

        // Node-count DoS bomb (> MAX_CONFIG_JSON_NODES) rejected before full expansion.
        let mut array_bomb = String::from("[");
        for i in 0..=MAX_CONFIG_JSON_NODES {
            if i > 0 {
                array_bomb.push(',');
            }
            array_bomb.push('0');
        }
        array_bomb.push(']');
        assert!(matches!(
            validate_helper_config_payload(array_bomb.as_bytes()),
            Err(IpcError::InvalidConfig(_))
        ));

        // Truncated 1 MiB header in read_request fails cleanly with TruncatedPayload without
        // panicking or allocating 1 MiB upfront.
        let trunc = [0x00u8, 0x10, 0x00, 0x00, FrameKind::ApplyManagedConfigBytes as u8];
        let mut cursor = Cursor::new(trunc);
        assert!(matches!(
            read_request(&mut cursor),
            Err(IpcError::TruncatedPayload { .. })
        ));
    }

    // -----------------------------------------------------------------------
    // 4. ClientRole Permission Matrix & Peer Verification Tests
    // -----------------------------------------------------------------------

    #[test]
    fn authorize_action_enforces_complete_three_layer_matrix() {
        use ClientAction::*;
        use ClientRole::*;

        let all_actions = [
            ForwardAppProxy,
            ForwardInternalProbe,
            ReadGatewayStatus,
            ReadProxyList,
            RunDelayProbe,
            ToggleManualBlock,
            SelectProxyNode,
            ManageFailoverTrust,
            ApplyManagedConfig,
            StopManagedCore,
            IssueProbeToken,
            DirectHelperRpc,
        ];

        let expected_allowed = |role: ClientRole, action: ClientAction| -> bool {
            match role {
                ProtectedApp => matches!(action, ForwardAppProxy),
                InternalGatewayProbe => matches!(
                    action,
                    ForwardInternalProbe | ReadGatewayStatus | ReadProxyList | RunDelayProbe
                ),
                ConsoleReadOnly => matches!(action, ReadGatewayStatus | ReadProxyList),
                ConsoleAdmin => matches!(
                    action,
                    ReadGatewayStatus
                        | ReadProxyList
                        | RunDelayProbe
                        | ToggleManualBlock
                        | SelectProxyNode
                        | ManageFailoverTrust
                        | ApplyManagedConfig
                        | StopManagedCore
                        | IssueProbeToken
                ),
            }
        };

        for role in [
            ProtectedApp,
            InternalGatewayProbe,
            ConsoleReadOnly,
            ConsoleAdmin,
        ] {
            for action in all_actions {
                let res = authorize_action(role, action);
                assert_eq!(
                    res.is_ok(),
                    expected_allowed(role, action),
                    "unexpected decision for ({role:?}, {action:?}): {res:?}"
                );
            }
        }
    }

    #[test]
    fn peer_identity_predicates_reject_protected_gid_spoofing_and_pid_reuse() {
        let uid = 501;
        let staff_gid = 20;
        let protected_gid = protected_gid_for_uid(uid).unwrap();
        assert_eq!(protected_gid, 60_501);

        let valid_console = PeerCredentials {
            uid,
            gid: staff_gid,
            pid: 4200,
            pid_version: Some(7),
        };
        assert!(verify_console_peer(&valid_console, uid, staff_gid).is_ok());

        // Protected app attempting to connect to console socket must be rejected.
        let protected_peer = PeerCredentials {
            uid,
            gid: protected_gid,
            pid: 4201,
            pid_version: Some(8),
        };
        assert!(is_protected_app_peer(&protected_peer, uid));
        assert!(verify_console_peer(&protected_peer, uid, staff_gid).is_err());
        assert!(verify_console_peer(&protected_peer, uid, protected_gid).is_err());

        // Root helper verification from gateway.
        let root_helper = PeerCredentials {
            uid: 0,
            gid: 0,
            pid: 5100,
            pid_version: Some(12),
        };
        assert!(verify_helper_peer(&root_helper, 5100).is_ok());
        assert!(verify_helper_peer(&root_helper, 5101).is_err());
        assert!(verify_helper_peer(&valid_console, 4200).is_err());

        // Gateway verification from root helper (rejects protected GID & PID reuse).
        assert!(verify_gateway_peer(&valid_console, uid, 4200, 7).is_ok());
        assert!(verify_gateway_peer(&valid_console, uid, 4200, 99).is_err());
        assert!(verify_gateway_peer(&protected_peer, uid, 4201, 8).is_err());
        let no_token = PeerCredentials {
            pid_version: None,
            ..valid_console
        };
        assert!(verify_gateway_peer(&no_token, uid, 4200, 7).is_err());
    }
}

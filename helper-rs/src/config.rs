//! Root Protection Helper (`cm-helper`) configuration validation, Stage-2
//! runtime synthesizer, and multiplexed binary IPC frame codec.
//!
//! Security invariants (`docs/M-1-ARCHITECTURE-DECISIONS.md` §3.3, §5.1, §6.1–6.3):
//! - `#![forbid(unsafe_code)]` across the entire module.
//! - **Zero-YAML Root TCB**: relies strictly on `serde`, `serde_json`, `sha2`,
//!   and `tokio` — zero YAML crates linked into `cm-helper`.
//! - **[`StrictJsonSeed`]**: rejects duplicate object keys at ALL nesting levels,
//!   container nesting depth `> 16`, total nodes `> 65_536`, cumulative expanded
//!   string/key bytes `> 4 MiB`, raw config size `> 512 KiB`, BOMs, invalid UTF-8,
//!   trailing tokens, YAML merge keys (`<<`), and raw or escaped NUL bytes.
//! - **Independent Closed-World Stage-1 Validation**: recomputes Config Digest V2
//!   (`cm-digest-v2:managed-config`) byte-for-byte identically to
//!   `gateway-rs/src/digest.rs`, verifies constant-time equality with
//!   `expected_digest_v2`, and independently enforces every security baseline
//!   invariant (never trusting the unprivileged `cfc-gateway`).
//! - **Stage-2 Runtime Synthesizer** ([`synthesize_runtime_config`]): generates
//!   ephemeral CSPRNG 128-bit hex username + 256-bit hex password from
//!   `/dev/urandom` (redacted `Debug`/`Display` + zeroized on `Drop`), injects
//!   `external-controller: ""`, `external-controller-unix`, `GLOBAL` group
//!   pointing to `entry_group`, `authentication`, `skip-auth-prefixes: []`, and
//!   `listeners[0].users`, and emits deterministic canonical compact JSON ready
//!   for atomic `0440 root:nobody` materialization.
//! - **Multiplexed Binary Frame Codec**: `[len:u32 BE][kind:u8][payload]` with
//!   `MAX_IPC_FRAME = 1 MiB`, chunked incremental reads preventing pre-allocation
//!   OOM amplification, and message tags `0x01..0x20` aligned 100% with
//!   `docs/M-1-ARCHITECTURE-DECISIONS.md` §3.3 and `gateway-rs/src/ipc.rs`.

#![forbid(unsafe_code)]

use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::hint::black_box;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

// ---------------------------------------------------------------------------
// Wire Bounds, Digest Constants, and Security Policy Limits
// ---------------------------------------------------------------------------

/// IPC wire protocol version (`docs/M-1-ARCHITECTURE-DECISIONS.md` §3.3).
pub const IPC_PROTOCOL_VERSION: u32 = 2;

/// Length in bytes of the big-endian `u32` frame length prefix.
pub const FRAME_HEADER_LEN: usize = 4;

/// Fixed chunk size used while incrementally reading wire frames so a malicious
/// peer advertising a 1 MiB frame cannot force upfront 1 MiB heap allocation.
pub const FRAME_READ_CHUNK_SIZE: usize = 8192;

/// Hard maximum total wire frame size (`kind + payload`) in bytes (`1 MiB`).
pub const MAX_IPC_FRAME: usize = 1024 * 1024;

/// Hard maximum raw Stage-1 managed config JSON byte size (`512 KiB`).
pub const MAX_MANAGED_CONFIG_BYTES: usize = 512 * 1024;

/// Maximum wire frame size for M1 control commands, `Hello`, `HelloAck`, and
/// `Heartbeat` frames (`8 KiB`).
pub const MAX_CMD_FRAME: usize = 8192;

/// Maximum wire frame size for M3 extended small RPC requests (`0x12..=0x16`, `16 KiB`).
pub const MAX_SMALL_RPC_FRAME: usize = 16_384;

/// Maximum wire frame size for `Heartbeat` (`0x03`) frames (`8 KiB`).
pub const MAX_HEARTBEAT_FRAME: usize = 8192;

/// Per-frame read timeout (`2.0s`, per §3.3).
pub const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Per-frame write timeout (`1.0s`, per §3.3).
pub const FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

/// Maximum JSON container nesting depth permitted by [`StrictJsonSeed`] (`16`).
pub const MAX_CONFIG_JSON_DEPTH: usize = 16;

/// Maximum JSON value nodes permitted by [`StrictJsonSeed`] (`65_536`).
pub const MAX_CONFIG_JSON_NODES: usize = 65_536;

/// Maximum cumulative expanded string/key bytes permitted by [`StrictJsonSeed`] (`4 MiB`).
pub const MAX_CONFIG_EXPANDED_BYTES: usize = 4 * 1024 * 1024;

/// Maximum credential byte length (matches RFC 1929 SOCKS5 255-byte ceiling).
pub const MAX_SECRET_LEN: usize = 255;

/// Raw CSPRNG entropy bytes for generated Mihomo proxy username (`128 bits` -> `32` hex chars).
pub const PROXY_USER_ENTROPY_BYTES: usize = 16;

/// Raw CSPRNG entropy bytes for generated Mihomo proxy password (`256 bits` -> `64` hex chars).
pub const PROXY_PASS_ENTROPY_BYTES: usize = 32;

/// Dedicated built-in Mihomo loopback proxy port (`17893`).
pub const MANAGED_UPSTREAM_PORT: u16 = 17_893;

/// Maximum proxy leaf nodes permitted in a built-in managed Mihomo config (`64`).
pub const MAX_MANAGED_PROXIES: usize = 64;

/// Maximum proxy groups permitted in a built-in managed Mihomo config (`16`).
pub const MAX_MANAGED_GROUPS: usize = 16;

/// Maximum group-to-leaf DAG depth (counting leaf hop) permitted (`4`).
pub const MAX_GROUP_DAG_DEPTH: usize = 4;

/// Maximum identifier byte length for proxy/group/listener names (`128`).
pub const MAX_IDENTIFIER_LEN: usize = 128;

/// Maximum macOS `sockaddr_un.sun_path` payload length excluding trailing NUL (`103` bytes).
pub const MAX_WORK_SOCK_PATH_LEN: usize = 103;

/// Domain-separation tag for Config Digest V2 managed configs (`§5.1`).
pub const DOMAIN_MANAGED_CONFIG: &str = "cm-digest-v2:managed-config";

/// Tier-1 fail-closed loopback trap for `dns.proxy-server-nameserver` when all
/// proxy servers are global IP literals (`§6.3`).
pub const TIER1_IP_ONLY_BOOTSTRAP_NAMESERVER: &str = "tcp://127.0.0.1:1";

/// Fail-closed loopback trap for `dns.default-nameserver` (`§6.3`).
pub const FAIL_CLOSED_DEFAULT_NAMESERVER: &str = "127.0.0.1:1";

/// Allowlisted connectivity test URLs for `fallback` groups and `DelayProbe` (`§6.2`, `§3.3`).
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

const SESSION_AUTH_PLACEHOLDER_PREFIX: &str = "__CFC_SESSION_";
const REDACTED_TEXT: &str = "[REDACTED]";
const MAX_DIAGNOSTIC_KEY_BYTES: usize = 64;
const MAX_DIAGNOSTIC_MSG_BYTES: usize = 256;

/// Sanitize and truncate an attacker-controlled key or error string so it can
/// never amplify an error message past `MAX_IPC_FRAME` (e.g., via `0x7F` DEL
/// characters expanding under `{:?}` / JSON escaping).
fn truncate_diagnostic_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes + 3));
    let mut truncated = false;
    for ch in raw.chars() {
        let safe = if ch.is_control() { '?' } else { ch };
        let ch_len = safe.len_utf8();
        if out.len() + ch_len > max_bytes {
            truncated = true;
            break;
        }
        out.push(safe);
    }
    if truncated {
        out.push_str("...");
    }
    out
}

#[inline]
fn truncate_diagnostic_key(key: &str) -> String {
    truncate_diagnostic_text(key, MAX_DIAGNOSTIC_KEY_BYTES)
}

// ---------------------------------------------------------------------------
// Error Type (Never Interpolates Secret Material)
// ---------------------------------------------------------------------------

/// Fail-closed error type for strict JSON parsing, Stage-1 validation,
/// Config Digest V2 verification, Stage-2 synthesis, and binary IPC framing.
///
/// Never embeds proxy credentials, UUIDs, Trojan passwords, or Reality keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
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
    ConfigTooLarge { len: usize, max_len: usize },
    EmbeddedNul,
    ByteOrderMarkForbidden,
    InvalidUtf8,
    MalformedJson(String),
    JsonDepthExceeded { max_depth: usize },
    JsonNodeLimitExceeded { max_nodes: usize },
    JsonExpandedBytesExceeded { max_bytes: usize },
    DuplicateJsonKey(String),
    ForbiddenJsonKey(&'static str),
    NonFiniteNumber,
    InvalidSha256Hex(&'static str),
    DigestMismatch,
    UnsupportedProtocolVersion(u32),
    ModeMismatch { expected: &'static str, actual: &'static str },
    InvalidWorkSockPath(&'static str),
    InvalidConfig(String),
    Timeout(&'static str),
    Io(String),
}

impl ConfigError {
    /// Stable machine-readable error code for structured RPC responses and logs.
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
            Self::FrameTooLarge { .. } | Self::ConfigTooLarge { .. } => "E_FRAME_TOO_LARGE",
            Self::UnknownFrameKind(_) | Self::FrameKindMismatch { .. } => "E_UNKNOWN_FRAME_KIND",
            Self::EmbeddedNul => "E_EMBEDDED_NUL",
            Self::ByteOrderMarkForbidden => "E_BOM_FORBIDDEN",
            Self::InvalidUtf8 => "E_INVALID_UTF8",
            Self::MalformedJson(_) | Self::NonFiniteNumber | Self::ForbiddenJsonKey(_) => {
                "E_MALFORMED_JSON"
            }
            Self::JsonDepthExceeded { .. } => "E_JSON_DEPTH_EXCEEDED",
            Self::JsonNodeLimitExceeded { .. } => "E_JSON_NODE_LIMIT",
            Self::JsonExpandedBytesExceeded { .. } => "E_JSON_BYTES_LIMIT",
            Self::DuplicateJsonKey(_) => "E_DUPLICATE_JSON_KEY",
            Self::InvalidSha256Hex(_) => "E_INVALID_DIGEST",
            Self::DigestMismatch => "E_DIGEST_MISMATCH",
            Self::UnsupportedProtocolVersion(_) => "E_UNSUPPORTED_PROTOCOL_VERSION",
            Self::ModeMismatch { .. } => "ERR_MODE_MISMATCH",
            Self::InvalidWorkSockPath(_) => "E_INVALID_WORK_SOCK_PATH",
            Self::InvalidConfig(_) => "E_INVALID_CONFIG",
            Self::Timeout(_) => "E_IPC_TIMEOUT",
            Self::Io(_) => "E_IPC_IO",
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySecret => f.write_str("session secret must not be empty"),
            Self::SecretTooLong { len, max } => {
                write!(f, "session secret length {len} exceeds maximum {max}")
            }
            Self::InvalidSecretChar => {
                f.write_str("session secret contains forbidden control, non-UTF-8, or ':' character")
            }
            Self::RandomGenerationFailed(reason) => {
                write!(f, "CSPRNG credential generation failed: {reason}")
            }
            Self::InvalidFrameLimit { max_len } => {
                write!(
                    f,
                    "invalid frame limit {max_len} (must be in 2..={MAX_IPC_FRAME})"
                )
            }
            Self::EmptyFrame => f.write_str("empty IPC frame rejected"),
            Self::FrameTooLarge { len, max_len } => {
                write!(f, "IPC frame size {len} exceeds limit {max_len}")
            }
            Self::TruncatedHeader { actual } => write!(
                f,
                "truncated IPC frame header: got {actual} bytes, need {FRAME_HEADER_LEN}"
            ),
            Self::TruncatedPayload { expected, actual } => write!(
                f,
                "truncated IPC frame payload: got {actual} bytes, expected {expected}"
            ),
            Self::TrailingBytes { extra } => {
                write!(f, "unexpected {extra} trailing bytes after IPC frame")
            }
            Self::UnknownFrameKind(kind) => write!(f, "unknown IPC frame kind 0x{kind:02x}"),
            Self::FrameKindMismatch { expected, actual } => write!(
                f,
                "IPC frame kind mismatch: expected 0x{expected:02x}, got 0x{actual:02x}"
            ),
            Self::MalformedFrame(detail) => write!(f, "malformed IPC frame: {detail}"),
            Self::ConfigTooLarge { len, max_len } => {
                write!(f, "config payload size {len} exceeds limit {max_len}")
            }
            Self::EmbeddedNul => f.write_str("embedded NUL byte or \\u0000 is forbidden"),
            Self::ByteOrderMarkForbidden => f.write_str("byte-order mark (BOM) is forbidden"),
            Self::InvalidUtf8 => f.write_str("payload is not valid UTF-8"),
            Self::MalformedJson(detail) => write!(f, "malformed JSON: {detail}"),
            Self::JsonDepthExceeded { max_depth } => {
                write!(f, "JSON nesting depth exceeds maximum {max_depth}")
            }
            Self::JsonNodeLimitExceeded { max_nodes } => {
                write!(f, "JSON total node count exceeds maximum {max_nodes}")
            }
            Self::JsonExpandedBytesExceeded { max_bytes } => {
                write!(f, "JSON expanded byte budget exceeds maximum {max_bytes}")
            }
            Self::DuplicateJsonKey(key) => write!(f, "duplicate JSON key rejected: {key:?}"),
            Self::ForbiddenJsonKey(reason) => write!(f, "forbidden JSON object key: {reason}"),
            Self::NonFiniteNumber => f.write_str("non-finite JSON number rejected"),
            Self::InvalidSha256Hex(field) => {
                write!(f, "{field} must be a 64-character lowercase SHA-256 hex string")
            }
            Self::DigestMismatch => f.write_str("Config Digest V2 or SHA-256 digest mismatch"),
            Self::UnsupportedProtocolVersion(v) => {
                write!(f, "unsupported IPC protocol version {v} (expected {IPC_PROTOCOL_VERSION})")
            }
            Self::ModeMismatch { expected, actual } => {
                write!(f, "helper mode mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidWorkSockPath(reason) => {
                write!(f, "invalid work/core.sock path: {reason}")
            }
            Self::InvalidConfig(detail) => {
                write!(f, "helper config validation failed: {detail}")
            }
            Self::Timeout(op) => write!(f, "IPC {op} timed out"),
            Self::Io(detail) => write!(f, "IPC I/O error: {detail}"),
        }
    }
}

impl std::error::Error for ConfigError {}

// ---------------------------------------------------------------------------
// Constant-Time Comparison, Zeroization, Hashing, and Ephemeral Credentials
// ---------------------------------------------------------------------------

/// Constant-time byte-slice equality comparison without short-circuiting on
/// content differences.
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

fn zeroize_vec(buf: &mut Vec<u8>) {
    buf.fill(0);
    black_box(buf.as_mut_slice());
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_slice(buf: &mut [u8]) {
    buf.fill(0);
    black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

/// Compute lowercase hexadecimal SHA-256 digest over `bytes`.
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

/// Ephemeral proxy credential wrapper with unconditional `[REDACTED]` formatting
/// in both [`fmt::Debug`] and [`fmt::Display`], constant-time equality, and
/// guaranteed zeroization on [`Drop`].
///
/// Intentionally does NOT implement `Serialize` so credentials cannot be
/// accidentally serialized into status broadcasts or error responses.
#[derive(Clone)]
pub struct SessionSecret {
    bytes: Vec<u8>,
}

impl SessionSecret {
    /// Validate and wrap raw credential bytes (strict UTF-8, `1..=255` bytes,
    /// no ASCII control chars `< 0x20`/`0x7f` and no `':'` delimiter).
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, ConfigError> {
        let mut bytes = bytes.into();
        if bytes.is_empty() {
            return Err(ConfigError::EmptySecret);
        }
        if bytes.len() > MAX_SECRET_LEN {
            let len = bytes.len();
            zeroize_vec(&mut bytes);
            return Err(ConfigError::SecretTooLong {
                len,
                max: MAX_SECRET_LEN,
            });
        }
        if std::str::from_utf8(&bytes).is_err()
            || bytes.iter().any(|&b| b < 0x20 || b == 0x7f || b == b':')
        {
            zeroize_vec(&mut bytes);
            return Err(ConfigError::InvalidSecretChar);
        }
        Ok(Self { bytes })
    }

    /// Convenience constructor for UTF-8 credential strings.
    pub fn from_str_checked(s: &str) -> Result<Self, ConfigError> {
        Self::new(s.as_bytes().to_vec())
    }

    /// Generate a fresh CSPRNG lowercase hex credential from `/dev/urandom`
    /// with `entropy_bytes` raw bytes of entropy (`2 * entropy_bytes` hex chars).
    pub fn generate_hex(entropy_bytes: usize) -> Result<Self, ConfigError> {
        if entropy_bytes == 0 || entropy_bytes.saturating_mul(2) > MAX_SECRET_LEN {
            return Err(ConfigError::RandomGenerationFailed(
                "invalid entropy byte count",
            ));
        }
        let mut raw = vec![0u8; entropy_bytes];
        let mut urandom = File::open("/dev/urandom")
            .map_err(|_| ConfigError::RandomGenerationFailed("cannot open /dev/urandom"))?;
        if urandom.read_exact(&mut raw).is_err() {
            zeroize_vec(&mut raw);
            return Err(ConfigError::RandomGenerationFailed(
                "short read from /dev/urandom",
            ));
        }
        let hex = encode_hex_lower(&raw);
        zeroize_vec(&mut raw);
        Self::new(hex.into_bytes())
    }

    /// Generate a fresh 128-bit CSPRNG username (`32` lowercase hex chars).
    pub fn generate_128bit_hex() -> Result<Self, ConfigError> {
        Self::generate_hex(PROXY_USER_ENTROPY_BYTES)
    }

    /// Generate a fresh 256-bit CSPRNG password (`64` lowercase hex chars).
    pub fn generate_256bit_hex() -> Result<Self, ConfigError> {
        Self::generate_hex(PROXY_PASS_ENTROPY_BYTES)
    }

    /// Constant-time equality comparison against another [`SessionSecret`].
    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq_slices(&self.bytes, &other.bytes)
    }

    /// Constant-time equality comparison against candidate bytes.
    pub fn ct_eq_bytes(&self, candidate: &[u8]) -> bool {
        ct_eq_slices(&self.bytes, candidate)
    }

    /// Expose raw credential bytes strictly for config synthesis or wire auth.
    ///
    /// Callers MUST NEVER log, display, or persist to user-readable files.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Expose validated UTF-8 credential string strictly for config synthesis
    /// or wire auth.
    pub fn expose_str(&self) -> &str {
        std::str::from_utf8(&self.bytes).expect("SessionSecret bytes are validated UTF-8")
    }

    /// Byte length of the underlying credential.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Always `false` for constructed secrets.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Non-reversible domain-separated SHA-256 fingerprint safe for logs.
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

impl Drop for SessionSecret {
    fn drop(&mut self) {
        zeroize_vec(&mut self.bytes);
    }
}

/// Pair of ephemeral per-session Mihomo proxy credentials:
/// 128-bit lowercase hex username (`32` chars) + 256-bit lowercase hex password
/// (`64` chars), redacted in `Debug`/`Display` and zeroized on `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyCredentials {
    username: SessionSecret,
    password: SessionSecret,
}

impl ProxyCredentials {
    /// Generate a fresh CSPRNG credential pair from `/dev/urandom`:
    /// 128-bit hex username (`32` chars) and 256-bit hex password (`64` chars).
    pub fn generate() -> Result<Self, ConfigError> {
        let username = SessionSecret::generate_128bit_hex()?;
        let password = SessionSecret::generate_256bit_hex()?;
        Ok(Self { username, password })
    }

    /// Construct from pre-validated [`SessionSecret`] values.
    pub const fn new(username: SessionSecret, password: SessionSecret) -> Self {
        Self { username, password }
    }

    /// Borrow the proxy username secret.
    pub const fn username(&self) -> &SessionSecret {
        &self.username
    }

    /// Borrow the proxy password secret.
    pub const fn password(&self) -> &SessionSecret {
        &self.password
    }

    /// Non-reversible domain-separated fingerprint safe for status/audit logs.
    pub fn fingerprint_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"cm-proxy-creds-v1:");
        hasher.update(self.username.expose_bytes());
        hasher.update(b"\0");
        hasher.update(self.password.expose_bytes());
        encode_hex_lower(&hasher.finalize())
    }
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_TEXT)
    }
}

impl fmt::Display for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_TEXT)
    }
}

// ---------------------------------------------------------------------------
// StrictJsonSeed: Duplicate-Key, Depth, Node, Expanded-Byte & NUL Hardening
// ---------------------------------------------------------------------------

/// Configurable resource limits enforced by [`StrictJsonSeed`] and
/// [`parse_strict_json_bytes_with_limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrictJsonLimits {
    /// Maximum raw JSON input size in bytes (default `512 KiB`).
    pub max_input_bytes: usize,
    /// Maximum container nesting depth (default `16`).
    pub max_depth: usize,
    /// Maximum total JSON value nodes (default `65_536`).
    pub max_nodes: usize,
    /// Maximum cumulative expanded key + string bytes (default `4 MiB`).
    pub max_expanded_bytes: usize,
}

impl Default for StrictJsonLimits {
    fn default() -> Self {
        Self::managed_config()
    }
}

impl StrictJsonLimits {
    /// Canonical limits for Stage-1 managed config IR JSON (`§3.3`, `§5.3`).
    pub const fn managed_config() -> Self {
        Self {
            max_input_bytes: MAX_MANAGED_CONFIG_BYTES,
            max_depth: MAX_CONFIG_JSON_DEPTH,
            max_nodes: MAX_CONFIG_JSON_NODES,
            max_expanded_bytes: MAX_CONFIG_EXPANDED_BYTES,
        }
    }

    /// Limits for bounded JSON metadata / small RPC control payloads.
    pub const fn control_json(max_input_bytes: usize) -> Self {
        Self {
            max_input_bytes,
            max_depth: MAX_CONFIG_JSON_DEPTH,
            max_nodes: MAX_CONFIG_JSON_NODES,
            max_expanded_bytes: MAX_CONFIG_EXPANDED_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StrictJsonFailure {
    DepthExceeded { max_depth: usize },
    NodeLimitExceeded { max_nodes: usize },
    ExpandedBytesExceeded { max_bytes: usize },
    EmbeddedNul,
    MergeKeyForbidden,
    NonFiniteNumber,
    DuplicateKey(String),
}

/// Stateful resource budget tracked across recursive [`StrictJsonSeed`] calls.
#[derive(Debug, Clone)]
pub struct JsonBudget {
    nodes: usize,
    expanded_bytes: usize,
    max_nodes: usize,
    max_expanded_bytes: usize,
    failure: Option<StrictJsonFailure>,
}

impl JsonBudget {
    /// Create a fresh budget initialized from [`StrictJsonLimits`].
    pub const fn new(limits: StrictJsonLimits) -> Self {
        Self {
            nodes: 0,
            expanded_bytes: 0,
            max_nodes: limits.max_nodes,
            max_expanded_bytes: limits.max_expanded_bytes,
            failure: None,
        }
    }

    /// Total JSON value nodes visited so far.
    pub const fn nodes(&self) -> usize {
        self.nodes
    }

    /// Cumulative expanded key + string bytes visited so far.
    pub const fn expanded_bytes(&self) -> usize {
        self.expanded_bytes
    }

    fn record_failure(&mut self, failure: StrictJsonFailure) {
        if self.failure.is_none() {
            self.failure = Some(failure);
        }
    }

    fn take_failure(&mut self) -> Option<StrictJsonFailure> {
        self.failure.take()
    }

    fn charge_node<E: de::Error>(&mut self) -> Result<(), E> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > self.max_nodes {
            self.record_failure(StrictJsonFailure::NodeLimitExceeded {
                max_nodes: self.max_nodes,
            });
            return Err(de::Error::custom("JSON node limit exceeded"));
        }
        Ok(())
    }

    fn charge_bytes<E: de::Error>(&mut self, len: usize) -> Result<(), E> {
        self.expanded_bytes = self.expanded_bytes.saturating_add(len);
        if self.expanded_bytes > self.max_expanded_bytes {
            self.record_failure(StrictJsonFailure::ExpandedBytesExceeded {
                max_bytes: self.max_expanded_bytes,
            });
            return Err(de::Error::custom("JSON expanded byte budget exceeded"));
        }
        Ok(())
    }
}

/// Strict `serde` JSON [`DeserializeSeed`] that rejects:
/// - duplicate object keys at EVERY nesting level (eliminating Go/Rust parser
///   differentials),
/// - container nesting depth `> max_depth` (default `16`),
/// - total JSON nodes `> max_nodes` (default `65_536`),
/// - cumulative expanded key + string bytes `> max_expanded_bytes` (default `4 MiB`),
/// - embedded NUL (`\u0000`) in any object key or string value,
/// - YAML merge keys (`<<`),
/// - non-finite floats (normalizing `-0.0` to `0.0`).
pub struct StrictJsonSeed<'a> {
    depth: usize,
    max_depth: usize,
    budget: &'a mut JsonBudget,
}

impl<'a> StrictJsonSeed<'a> {
    /// Create a root [`StrictJsonSeed`] starting at container depth `0`.
    pub fn new(max_depth: usize, budget: &'a mut JsonBudget) -> Self {
        Self {
            depth: 0,
            max_depth,
            budget,
        }
    }
}

impl<'de> DeserializeSeed<'de> for StrictJsonSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictJsonVisitor {
            depth: self.depth,
            max_depth: self.max_depth,
            budget: self.budget,
        })
    }
}

struct StrictJsonVisitor<'a> {
    depth: usize,
    max_depth: usize,
    budget: &'a mut JsonBudget,
}

impl<'de> Visitor<'de> for StrictJsonVisitor<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a strict JSON value without duplicate keys, NUL bytes, or excess depth")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        if !v.is_finite() {
            self.budget.record_failure(StrictJsonFailure::NonFiniteNumber);
            return Err(de::Error::custom("non-finite JSON number"));
        }
        let normalized = if v == 0.0 { 0.0 } else { v };
        Number::from_f64(normalized)
            .map(Value::Number)
            .ok_or_else(|| {
                self.budget.record_failure(StrictJsonFailure::NonFiniteNumber);
                de::Error::custom("non-finite JSON number")
            })
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        if v.as_bytes().contains(&0) {
            self.budget.record_failure(StrictJsonFailure::EmbeddedNul);
            return Err(de::Error::custom("embedded NUL byte"));
        }
        self.budget.charge_bytes(v.len())?;
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        if v.as_bytes().contains(&0) {
            self.budget.record_failure(StrictJsonFailure::EmbeddedNul);
            return Err(de::Error::custom("embedded NUL byte"));
        }
        self.budget.charge_bytes(v.len())?;
        Ok(Value::String(v))
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(Value::Null)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.budget.charge_node()?;
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        self.budget.charge_node()?;
        if self.depth >= self.max_depth {
            self.budget.record_failure(StrictJsonFailure::DepthExceeded {
                max_depth: self.max_depth,
            });
            return Err(de::Error::custom("JSON depth exceeded"));
        }
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictJsonSeed {
            depth: self.depth + 1,
            max_depth: self.max_depth,
            budget: self.budget,
        })? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        self.budget.charge_node()?;
        if self.depth >= self.max_depth {
            self.budget.record_failure(StrictJsonFailure::DepthExceeded {
                max_depth: self.max_depth,
            });
            return Err(de::Error::custom("JSON depth exceeded"));
        }
        let mut obj = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if key.as_bytes().contains(&0) {
                self.budget.record_failure(StrictJsonFailure::EmbeddedNul);
                return Err(de::Error::custom("embedded NUL byte"));
            }
            if key == "<<" {
                self.budget.record_failure(StrictJsonFailure::MergeKeyForbidden);
                return Err(de::Error::custom("YAML merge key is forbidden"));
            }
            self.budget.charge_bytes(key.len())?;
            if obj.contains_key(&key) {
                let display_key = truncate_diagnostic_key(&key);
                self.budget
                    .record_failure(StrictJsonFailure::DuplicateKey(display_key.clone()));
                return Err(de::Error::custom(format!(
                    "duplicate JSON key '{display_key}'"
                )));
            }
            let val = map.next_value_seed(StrictJsonSeed {
                depth: self.depth + 1,
                max_depth: self.max_depth,
                budget: self.budget,
            })?;
            obj.insert(key, val);
        }
        Ok(Value::Object(obj))
    }
}

/// Strictly parse raw managed config JSON bytes using [`StrictJsonLimits::managed_config`].
pub fn parse_strict_json_bytes(bytes: &[u8]) -> Result<Value, ConfigError> {
    parse_strict_json_bytes_with_limits(bytes, StrictJsonLimits::managed_config())
}

/// Strictly parse raw JSON bytes under explicit [`StrictJsonLimits`].
pub fn parse_strict_json_bytes_with_limits(
    bytes: &[u8],
    limits: StrictJsonLimits,
) -> Result<Value, ConfigError> {
    if bytes.is_empty() {
        return Err(ConfigError::MalformedJson("JSON payload is empty".into()));
    }
    if bytes.len() > limits.max_input_bytes {
        return Err(ConfigError::ConfigTooLarge {
            len: bytes.len(),
            max_len: limits.max_input_bytes,
        });
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF])
        || bytes.starts_with(&[0xFF, 0xFE])
        || bytes.starts_with(&[0xFE, 0xFF])
        || bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
    {
        return Err(ConfigError::ByteOrderMarkForbidden);
    }
    if bytes.contains(&0) {
        return Err(ConfigError::EmbeddedNul);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ConfigError::InvalidUtf8)?;
    let mut de = serde_json::Deserializer::from_str(text);
    let mut budget = JsonBudget::new(limits);
    let value = match StrictJsonSeed::new(limits.max_depth, &mut budget).deserialize(&mut de) {
        Ok(v) => v,
        Err(e) => return Err(classify_strict_json_error(e, &mut budget)),
    };
    if let Err(e) = de.end() {
        return Err(classify_strict_json_error(e, &mut budget));
    }
    Ok(value)
}

/// Parse a bounded JSON payload strictly via [`StrictJsonSeed`] (rejecting
/// duplicate keys, depth overflow, NULs, and budget violations) and then
/// deserialize into `T` (enforcing `#[serde(deny_unknown_fields)]`).
pub fn parse_strict_json_typed<T: DeserializeOwned>(
    bytes: &[u8],
    max_input_bytes: usize,
) -> Result<T, ConfigError> {
    let val = parse_strict_json_bytes_with_limits(
        bytes,
        StrictJsonLimits::control_json(max_input_bytes),
    )?;
    serde_json::from_value(val)
        .map_err(|e| ConfigError::MalformedJson(truncate_diagnostic_text(&e.to_string(), MAX_DIAGNOSTIC_MSG_BYTES)))
}

fn classify_strict_json_error(err: serde_json::Error, budget: &mut JsonBudget) -> ConfigError {
    if let Some(failure) = budget.take_failure() {
        return match failure {
            StrictJsonFailure::DepthExceeded { max_depth } => {
                ConfigError::JsonDepthExceeded { max_depth }
            }
            StrictJsonFailure::NodeLimitExceeded { max_nodes } => {
                ConfigError::JsonNodeLimitExceeded { max_nodes }
            }
            StrictJsonFailure::ExpandedBytesExceeded { max_bytes } => {
                ConfigError::JsonExpandedBytesExceeded { max_bytes }
            }
            StrictJsonFailure::EmbeddedNul => ConfigError::EmbeddedNul,
            StrictJsonFailure::MergeKeyForbidden => {
                ConfigError::ForbiddenJsonKey("YAML merge key '<<' is forbidden")
            }
            StrictJsonFailure::NonFiniteNumber => ConfigError::NonFiniteNumber,
            StrictJsonFailure::DuplicateKey(key) => ConfigError::DuplicateJsonKey(key),
        };
    }
    ConfigError::MalformedJson(truncate_diagnostic_text(
        &err.to_string(),
        MAX_DIAGNOSTIC_MSG_BYTES,
    ))
}

// ---------------------------------------------------------------------------
// Canonical Compact JSON & Config Digest V2 (`cm-digest-v2:managed-config`)
// ---------------------------------------------------------------------------

/// Format a finite `f64` identically to `gateway-rs/src/digest.rs` and Python
/// `json.dumps(..., allow_nan=False)` so Rust/Python canonical JSON bytes match
/// byte-for-byte.
fn write_canonical_f64(out: &mut Vec<u8>, value: f64) -> Result<(), ConfigError> {
    if !value.is_finite() {
        return Err(ConfigError::NonFiniteNumber);
    }
    let normalized = if value == 0.0 { 0.0 } else { value };
    if normalized == 0.0 {
        out.extend_from_slice(b"0.0");
        return Ok(());
    }
    let negative = normalized.is_sign_negative();
    let abs_val = normalized.abs();
    let raw = serde_json::to_string(&abs_val).map_err(|_| ConfigError::NonFiniteNumber)?;
    let (mantissa_str, raw_exp): (&str, i32) = match raw.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().map_err(|_| ConfigError::NonFiniteNumber)?),
        None => (raw.as_str(), 0),
    };

    let mut digits = String::with_capacity(mantissa_str.len());
    let mut dot_pos: Option<usize> = None;
    for ch in mantissa_str.chars() {
        if ch == '.' {
            dot_pos = Some(digits.len());
        } else {
            digits.push(ch);
        }
    }
    let int_digits = dot_pos.unwrap_or(digits.len()) as i32;
    let leading_zeros = digits.bytes().take_while(|&b| b == b'0').count();
    let trimmed = digits[leading_zeros..].trim_end_matches('0');
    if trimmed.is_empty() {
        out.extend_from_slice(b"0.0");
        return Ok(());
    }
    let exp = raw_exp + int_digits - (leading_zeros as i32) - 1;

    if negative {
        out.push(b'-');
    }
    if (-4..16).contains(&exp) {
        if exp < 0 {
            out.extend_from_slice(b"0.");
            for _ in 0..((-exp - 1) as usize) {
                out.push(b'0');
            }
            out.extend_from_slice(trimmed.as_bytes());
        } else {
            let split = (exp as usize) + 1;
            if split >= trimmed.len() {
                out.extend_from_slice(trimmed.as_bytes());
                for _ in 0..(split - trimmed.len()) {
                    out.push(b'0');
                }
                out.extend_from_slice(b".0");
            } else {
                out.extend_from_slice(&trimmed.as_bytes()[..split]);
                out.push(b'.');
                out.extend_from_slice(&trimmed.as_bytes()[split..]);
            }
        }
    } else {
        out.push(trimmed.as_bytes()[0]);
        if trimmed.len() > 1 {
            out.push(b'.');
            out.extend_from_slice(&trimmed.as_bytes()[1..]);
        }
        out.push(b'e');
        if exp >= 0 {
            out.push(b'+');
        } else {
            out.push(b'-');
        }
        let abs_exp = exp.unsigned_abs();
        if abs_exp < 10 {
            let _ = write!(out, "0{abs_exp}");
        } else {
            let _ = write!(out, "{abs_exp}");
        }
    }
    Ok(())
}

/// Serialize `value` into deterministic compact RFC 8259 canonical JSON bytes:
/// - Recursively sorts ALL object keys by UTF-8 / Unicode scalar order using
///   `BTreeMap` (immune to `serde_json/preserve_order` feature unification).
/// - Strictly preserves array ordering.
/// - Rejects depth `> MAX_CONFIG_JSON_DEPTH`, nodes `> MAX_CONFIG_JSON_NODES`,
///   output bytes `> MAX_CONFIG_EXPANDED_BYTES`, embedded NUL keys/strings,
///   YAML merge keys (`<<`), and non-finite numbers.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, ConfigError> {
    let mut out = Vec::new();
    let mut nodes = 0usize;
    write_canonical_value(value, &mut out, 0, &mut nodes)?;
    Ok(out)
}

fn write_canonical_value(
    value: &Value,
    out: &mut Vec<u8>,
    depth: usize,
    nodes: &mut usize,
) -> Result<(), ConfigError> {
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_CONFIG_JSON_NODES {
        return Err(ConfigError::JsonNodeLimitExceeded {
            max_nodes: MAX_CONFIG_JSON_NODES,
        });
    }
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                let _ = write!(out, "{u}");
            } else if let Some(i) = n.as_i64() {
                let _ = write!(out, "{i}");
            } else if let Some(f) = n.as_f64() {
                write_canonical_f64(out, f)?;
            } else {
                return Err(ConfigError::NonFiniteNumber);
            }
        }
        Value::String(s) => {
            if s.as_bytes().contains(&0) {
                return Err(ConfigError::EmbeddedNul);
            }
            serde_json::to_writer(&mut *out, s)
                .map_err(|e| ConfigError::MalformedJson(e.to_string()))?;
        }
        Value::Array(items) => {
            let next_depth = depth + 1;
            if next_depth > MAX_CONFIG_JSON_DEPTH {
                return Err(ConfigError::JsonDepthExceeded {
                    max_depth: MAX_CONFIG_JSON_DEPTH,
                });
            }
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_value(item, out, next_depth, nodes)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let next_depth = depth + 1;
            if next_depth > MAX_CONFIG_JSON_DEPTH {
                return Err(ConfigError::JsonDepthExceeded {
                    max_depth: MAX_CONFIG_JSON_DEPTH,
                });
            }
            // Sort explicitly via BTreeMap so ordering is guaranteed UTF-8 even if
            // serde_json's `preserve_order` feature is ever enabled.
            let mut sorted: BTreeMap<&str, &Value> = BTreeMap::new();
            for (k, v) in map {
                if k == "<<" {
                    return Err(ConfigError::ForbiddenJsonKey(
                        "YAML merge key '<<' is forbidden",
                    ));
                }
                if k.as_bytes().contains(&0) {
                    return Err(ConfigError::EmbeddedNul);
                }
                sorted.insert(k.as_str(), v);
            }
            out.push(b'{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k)
                    .map_err(|e| ConfigError::MalformedJson(e.to_string()))?;
                out.push(b':');
                write_canonical_value(v, out, next_depth, nodes)?;
            }
            out.push(b'}');
        }
    }
    if out.len() > MAX_CONFIG_EXPANDED_BYTES {
        return Err(ConfigError::JsonExpandedBytesExceeded {
            max_bytes: MAX_CONFIG_EXPANDED_BYTES,
        });
    }
    Ok(())
}

/// Compute Config Digest V2 (`cm-digest-v2:managed-config`) over a Stage-1
/// managed configuration object, matching `gateway-rs/src/digest.rs::managed_config_digest_v2`
/// bit-for-bit:
///
/// 1. Replaces top-level `proxies` array with an object keyed by unique proxy `name`
///    (so permuting unrelated proxy declarations yields the same digest).
/// 2. Inserts `"v": 2` and `"kind": "managed-config"`.
/// 3. Serializes via recursive UTF-8 key-sorted compact JSON (`canonical_json_bytes`).
/// 4. Returns `hex_lower(SHA-256("cm-digest-v2:managed-config\n" || canonical_bytes))`.
pub fn compute_managed_config_digest_v2(stage1_value: &Value) -> Result<String, ConfigError> {
    let obj = stage1_value.as_object().ok_or_else(|| {
        ConfigError::InvalidConfig("top-level managed config must be a JSON object".into())
    })?;
    let proxies = obj
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or_else(|| ConfigError::InvalidConfig("missing required `proxies` array".into()))?;

    let mut proxies_by_name = Map::with_capacity(proxies.len());
    for (idx, node) in proxies.iter().enumerate() {
        let nobj = node.as_object().ok_or_else(|| {
            ConfigError::InvalidConfig(format!("`proxies[{idx}]` must be a JSON object"))
        })?;
        let name = nobj
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConfigError::InvalidConfig(format!("`proxies[{idx}]` missing non-empty `name`"))
            })?;
        if proxies_by_name
            .insert(name.to_owned(), node.clone())
            .is_some()
        {
            return Err(ConfigError::InvalidConfig(format!(
                "duplicate proxy name `{name}`"
            )));
        }
    }

    let mut payload = obj.clone();
    payload.insert("proxies".into(), Value::Object(proxies_by_name));
    payload.insert("v".into(), Value::Number(Number::from(2u64)));
    payload.insert("kind".into(), Value::String("managed-config".into()));

    let canonical = canonical_json_bytes(&Value::Object(payload))?;
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_MANAGED_CONFIG.as_bytes());
    hasher.update(b"\n");
    hasher.update(&canonical);
    Ok(encode_hex_lower(&hasher.finalize()))
}

// ---------------------------------------------------------------------------
// Independent Helper-Side Closed-World Stage-1 Config Validation
// ---------------------------------------------------------------------------

/// Bootstrap DNS policy tier inferred from a validated Stage-1 configuration (`§6.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapDnsTier {
    /// Tier 1: all proxy servers are global IP literals and `proxy-server-nameserver`
    /// is pinned to the fail-closed loopback trap `["tcp://127.0.0.1:1"]`.
    IpOnlyZeroBootstrapDns,
    /// Tier 2: explicit encrypted global IP-literal DoH/DoT resolvers.
    ExplicitBootstrapDns,
}

/// Verified Stage-1 managed Mihomo IR produced by [`validate_stage1_config_bytes`].
///
/// The internal JSON tree is private (cannot be mutated post-validation) and
/// unconditionally redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct ValidatedStage1Config {
    value: Value,
    digest_v2: String,
    raw_sha256: String,
    entry_group: String,
    listener_port: u16,
    proxy_count: usize,
    group_count: usize,
    leaf_names: BTreeSet<String>,
    select_groups: BTreeMap<String, Vec<String>>,
    all_servers_are_ip: bool,
    bootstrap_tier: BootstrapDnsTier,
}

impl ValidatedStage1Config {
    /// Verified Config Digest V2 (`cm-digest-v2:managed-config`).
    pub fn digest_v2(&self) -> &str {
        &self.digest_v2
    }

    /// SHA-256 hex digest of the exact received Stage-1 UTF-8 JSON bytes.
    pub fn raw_sha256(&self) -> &str {
        &self.raw_sha256
    }

    /// Validated dedicated entry `select` group bound to `listeners[0].proxy`.
    pub fn entry_group(&self) -> &str {
        &self.entry_group
    }

    /// Validated loopback listener port (`17893`).
    pub const fn listener_port(&self) -> u16 {
        self.listener_port
    }

    /// Number of validated leaf proxy nodes (`1..=64`).
    pub const fn proxy_count(&self) -> usize {
        self.proxy_count
    }

    /// Number of validated proxy groups (`1..=16`, excluding Stage-2 `GLOBAL`).
    pub const fn group_count(&self) -> usize {
        self.group_count
    }

    /// Allowlisted leaf proxy names (for `DelayProbe` validation).
    pub const fn leaf_names(&self) -> &BTreeSet<String> {
        &self.leaf_names
    }

    /// Allowlisted `select` groups mapped to their validated member lists
    /// (for `ProxySelect` validation; never includes `GLOBAL`).
    pub const fn select_groups(&self) -> &BTreeMap<String, Vec<String>> {
        &self.select_groups
    }

    /// `true` iff every validated proxy node uses a global public IP literal.
    pub const fn all_servers_are_ip(&self) -> bool {
        self.all_servers_are_ip
    }

    /// Validated bootstrap DNS tier (`§6.3`).
    pub const fn bootstrap_tier(&self) -> BootstrapDnsTier {
        self.bootstrap_tier
    }

    /// Returns `true` iff `(group, member)` is a permitted `ProxySelect` target
    /// (`group != "GLOBAL"`, declared `select` group, `member` in its member list).
    pub fn is_valid_select_target(&self, group: &str, member: &str) -> bool {
        if group.eq_ignore_ascii_case("GLOBAL") {
            return false;
        }
        self.select_groups
            .get(group)
            .is_some_and(|members| members.iter().any(|m| m == member))
    }
}

impl fmt::Debug for ValidatedStage1Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedStage1Config")
            .field("digest_v2", &self.digest_v2)
            .field("raw_sha256", &self.raw_sha256)
            .field("entry_group", &self.entry_group)
            .field("listener_port", &self.listener_port)
            .field("proxy_count", &self.proxy_count)
            .field("group_count", &self.group_count)
            .field("all_servers_are_ip", &self.all_servers_are_ip)
            .field("bootstrap_tier", &self.bootstrap_tier)
            .field("value", &REDACTED_TEXT)
            .finish()
    }
}

/// Independently parse, verify Config Digest V2 (`cm-digest-v2:managed-config`),
/// and closed-world validate Stage-1 managed config IR JSON bytes received by
/// the root Protection Helper.
///
/// Fails closed on:
/// - invalid `expected_digest_v2` format or constant-time digest mismatch,
/// - `> 512 KiB`, embedded NUL / `\u0000`, BOM, invalid UTF-8, duplicate keys,
///   depth `> 16`, nodes `> 65_536`, expanded bytes `> 4 MiB`,
/// - `tun.enable != false`, `allow-lan != false`, `external-controller*`,
///   `script`, `proxy-providers`, `rule-providers`, caller-injected
///   `authentication`/`skip-auth-prefixes`/`listeners[0].users`,
/// - `skip-cert-verify: true`, non-VLESS/Trojan nodes, `DIRECT`/`GLOBAL`/cycles/
///   DAG depth `> 4`, non-loopback or non-`17893` listeners,
/// - missing `dns.enable=true`, missing `#GLOBAL` nameservers, or unapproved
///   bootstrap DNS.
pub fn validate_stage1_config_bytes(
    bytes: &[u8],
    expected_digest_v2: &str,
) -> Result<ValidatedStage1Config, ConfigError> {
    if !is_valid_sha256_hex(expected_digest_v2) {
        return Err(ConfigError::InvalidSha256Hex("expected_digest_v2"));
    }
    let root = parse_strict_json_bytes(bytes)?;
    let actual_digest_v2 = compute_managed_config_digest_v2(&root)?;
    if !ct_eq_slices(actual_digest_v2.as_bytes(), expected_digest_v2.as_bytes()) {
        return Err(ConfigError::DigestMismatch);
    }
    validate_stage1_value(root, actual_digest_v2, sha256_hex(bytes))
}

fn validate_stage1_value(
    root: Value,
    digest_v2: String,
    raw_sha256: String,
) -> Result<ValidatedStage1Config, ConfigError> {
    let obj = root
        .as_object()
        .ok_or_else(|| ConfigError::InvalidConfig("top-level config must be a JSON object".into()))?;

    // Explicit high-signal rejections for dangerous or helper-owned top-level keys.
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
            "`external-controller` is forbidden in Stage-1 IR (helper-owned)",
        ),
        (
            "external-controller-tls",
            "`external-controller-tls` is forbidden in helper config",
        ),
        (
            "external-controller-unix",
            "`external-controller-unix` is forbidden in Stage-1 IR (helper-owned)",
        ),
        (
            "external-controller-pipe",
            "`external-controller-pipe` is forbidden in helper config",
        ),
        (
            "external-controller-cors",
            "`external-controller-cors` is forbidden in helper config",
        ),
        (
            "external-ui",
            "`external-ui` path directive is forbidden in helper config",
        ),
        (
            "external-ui-name",
            "`external-ui-name` is forbidden in helper config",
        ),
        (
            "external-ui-url",
            "`external-ui-url` is forbidden in helper config",
        ),
        ("secret", "controller `secret` is forbidden in helper config"),
        ("geox-url", "`geox-url` is forbidden in helper config"),
        (
            "authentication",
            "`authentication` must be synthesized by helper, not supplied by untrusted caller",
        ),
        (
            "skip-auth-prefixes",
            "`skip-auth-prefixes` must be synthesized by helper, not supplied by untrusted caller",
        ),
        ("users", "top-level `users` is forbidden in Stage-1 IR"),
    ] {
        if obj.contains_key(forbidden) {
            return Err(ConfigError::InvalidConfig(reason.into()));
        }
    }

    // Closed-world top-level key whitelist.
    for key in obj.keys() {
        if !ALLOWED_TOP_LEVEL_KEYS.contains(&key.as_str()) {
            let safe_key = truncate_diagnostic_key(key);
            return Err(ConfigError::InvalidConfig(format!(
                "forbidden or unknown top-level config key `{safe_key}`"
            )));
        }
    }

    // 1. mode == "global"
    if obj.get("mode").and_then(Value::as_str) != Some("global") {
        return Err(ConfigError::InvalidConfig(
            "`mode` must be explicitly set to \"global\"".into(),
        ));
    }

    // 2. allow-lan == false
    if obj.get("allow-lan").and_then(Value::as_bool) != Some(false) {
        return Err(ConfigError::InvalidConfig(
            "`allow-lan` must be explicitly set to boolean false".into(),
        ));
    }

    // 3. bind-address == "127.0.0.1"
    if obj.get("bind-address").and_then(Value::as_str) != Some("127.0.0.1") {
        return Err(ConfigError::InvalidConfig(
            "`bind-address` must be explicitly set to \"127.0.0.1\"".into(),
        ));
    }

    // 4. All legacy proxy ports explicitly 0
    for port_key in &[
        "port",
        "socks-port",
        "mixed-port",
        "redir-port",
        "tproxy-port",
    ] {
        if obj.get(*port_key).and_then(Value::as_u64) != Some(0) {
            return Err(ConfigError::InvalidConfig(format!(
                "`{port_key}` must be explicitly set to 0"
            )));
        }
    }

    // 5. tun explicitly disabled
    let tun_val = obj
        .get("tun")
        .ok_or_else(|| ConfigError::InvalidConfig("missing required `tun` object".into()))?;
    validate_tun_disabled(tun_val)?;

    // 6. Geo/process/profile/logging baseline
    if obj.get("geo-auto-update").and_then(Value::as_bool) != Some(false) {
        return Err(ConfigError::InvalidConfig(
            "`geo-auto-update` must be explicitly boolean false".into(),
        ));
    }
    if obj.get("geodata-mode").and_then(Value::as_bool) != Some(false) {
        return Err(ConfigError::InvalidConfig(
            "`geodata-mode` must be explicitly boolean false".into(),
        ));
    }
    if obj.get("find-process-mode").and_then(Value::as_str) != Some("off") {
        return Err(ConfigError::InvalidConfig(
            "`find-process-mode` must be explicitly \"off\"".into(),
        ));
    }
    if obj.get("tcp-concurrent").and_then(Value::as_bool) != Some(false) {
        return Err(ConfigError::InvalidConfig(
            "`tcp-concurrent` must be explicitly boolean false".into(),
        ));
    }
    if let Some(v) = obj.get("ipv6") {
        if !v.is_boolean() {
            return Err(ConfigError::InvalidConfig("`ipv6` must be boolean".into()));
        }
    }
    if let Some(v) = obj.get("unified-delay") {
        if !v.is_boolean() {
            return Err(ConfigError::InvalidConfig(
                "`unified-delay` must be boolean".into(),
            ));
        }
    }
    if let Some(v) = obj.get("log-level") {
        match v.as_str() {
            Some("silent" | "error" | "warning" | "info") => {}
            _ => {
                return Err(ConfigError::InvalidConfig(
                    "`log-level` must be one of silent|error|warning|info".into(),
                ));
            }
        }
    }
    let profile_val = obj
        .get("profile")
        .ok_or_else(|| ConfigError::InvalidConfig("missing required `profile` object".into()))?;
    validate_profile(profile_val)?;

    // 7. Proxies (validated before DNS to know if Tier 1 IP-only bootstrap applies)
    let proxies_val = obj
        .get("proxies")
        .ok_or_else(|| ConfigError::InvalidConfig("missing required `proxies` list".into()))?;
    let (proxy_names, all_servers_are_ip) = validate_proxies(proxies_val)?;

    // 8. DNS (required; enforces enable=true, #GLOBAL nameservers, approved bootstrap DNS)
    let dns_val = obj
        .get("dns")
        .ok_or_else(|| ConfigError::InvalidConfig("missing required `dns` object".into()))?;
    let bootstrap_tier = validate_dns(dns_val, all_servers_are_ip)?;

    // 9. Proxy groups (select / fallback only, zero reserved names)
    let groups_val = obj
        .get("proxy-groups")
        .ok_or_else(|| ConfigError::InvalidConfig("missing required `proxy-groups` list".into()))?;
    let (groups, group_types) = validate_proxy_groups(groups_val, &proxy_names)?;

    // 10. Listeners (single 127.0.0.1:17893 mixed|socks udp=false without caller `users`)
    let listeners_val = obj
        .get("listeners")
        .ok_or_else(|| ConfigError::InvalidConfig("missing required `listeners` list".into()))?;
    let (entry_group, listener_port) = validate_listeners(listeners_val, &groups, &group_types)?;

    // 11. Group DAG acyclicity and depth <= 4 (counting leaf hop)
    validate_group_dag(&entry_group, &groups, &proxy_names)?;

    // 12. Rules ([] or ["MATCH,<entry_group>"])
    if let Some(rules_val) = obj.get("rules") {
        validate_rules(rules_val, &entry_group)?;
    }

    let leaf_names: BTreeSet<String> = proxy_names.into_iter().collect();
    let mut select_groups = BTreeMap::new();
    for (gname, members) in &groups {
        if group_types.get(gname).map(String::as_str) == Some("select") {
            select_groups.insert(gname.clone(), members.clone());
        }
    }

    Ok(ValidatedStage1Config {
        value: root,
        digest_v2,
        raw_sha256,
        entry_group,
        listener_port,
        proxy_count: leaf_names.len(),
        group_count: groups.len(),
        leaf_names,
        select_groups,
        all_servers_are_ip,
        bootstrap_tier,
    })
}

fn validate_tun_disabled(val: &Value) -> Result<(), ConfigError> {
    let tun = val
        .as_object()
        .ok_or_else(|| ConfigError::InvalidConfig("`tun` must be a JSON object".into()))?;
    for (k, v) in tun {
        match k.as_str() {
            "enable" | "auto-route" | "auto-detect-interface" => {
                if v.as_bool() != Some(false) {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`tun.{k}` must be boolean false"
                    )));
                }
            }
            other => {
                let safe = truncate_diagnostic_key(other);
                return Err(ConfigError::InvalidConfig(format!(
                    "forbidden `tun` field `{safe}`"
                )));
            }
        }
    }
    for req_key in &["enable", "auto-route", "auto-detect-interface"] {
        if tun.get(*req_key).and_then(Value::as_bool) != Some(false) {
            return Err(ConfigError::InvalidConfig(format!(
                "`tun.{req_key}` must be explicitly false"
            )));
        }
    }
    Ok(())
}

fn validate_profile(val: &Value) -> Result<(), ConfigError> {
    let profile = val
        .as_object()
        .ok_or_else(|| ConfigError::InvalidConfig("`profile` must be a JSON object".into()))?;
    for (k, v) in profile {
        match k.as_str() {
            "store-selected" | "store-fake-ip" => {
                if v.as_bool() != Some(false) {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`profile.{k}` must be boolean false"
                    )));
                }
            }
            other => {
                let safe = truncate_diagnostic_key(other);
                return Err(ConfigError::InvalidConfig(format!(
                    "forbidden `profile` field `{safe}`"
                )));
            }
        }
    }
    for req_key in &["store-selected", "store-fake-ip"] {
        if profile.get(*req_key).and_then(Value::as_bool) != Some(false) {
            return Err(ConfigError::InvalidConfig(format!(
                "`profile.{req_key}` must be explicitly false"
            )));
        }
    }
    Ok(())
}

fn validate_dns(val: &Value, all_servers_are_ip: bool) -> Result<BootstrapDnsTier, ConfigError> {
    let dns = val
        .as_object()
        .ok_or_else(|| ConfigError::InvalidConfig("`dns` must be a JSON object".into()))?;
    for forbidden in &[
        "listen",
        "direct-nameserver",
        "nameserver-policy",
        "fake-ip-range",
        "fake-ip-filter",
    ] {
        if dns.contains_key(*forbidden) {
            return Err(ConfigError::InvalidConfig(format!(
                "`dns.{forbidden}` is forbidden in helper config"
            )));
        }
    }
    for key in dns.keys() {
        if !ALLOWED_DNS_FIELDS.contains(&key.as_str()) {
            let safe = truncate_diagnostic_key(key);
            return Err(ConfigError::InvalidConfig(format!(
                "forbidden or unknown `dns` field `{safe}`"
            )));
        }
    }
    if dns.get("enable").and_then(Value::as_bool) != Some(true) {
        return Err(ConfigError::InvalidConfig(
            "`dns.enable` must be explicitly boolean true".into(),
        ));
    }
    if let Some(v) = dns.get("ipv6") {
        if !v.is_boolean() {
            return Err(ConfigError::InvalidConfig("`dns.ipv6` must be boolean".into()));
        }
    }
    for false_key in &["use-hosts", "use-system-hosts", "prefer-h3", "respect-rules"] {
        if dns.get(*false_key).and_then(Value::as_bool) != Some(false) {
            return Err(ConfigError::InvalidConfig(format!(
                "`dns.{false_key}` must be explicitly boolean false"
            )));
        }
    }
    if dns.get("enhanced-mode").and_then(Value::as_str) != Some("redir-host") {
        return Err(ConfigError::InvalidConfig(
            "`dns.enhanced-mode` must be explicitly \"redir-host\"".into(),
        ));
    }
    match dns.get("fallback").and_then(Value::as_array) {
        Some(arr) if arr.is_empty() => {}
        _ => {
            return Err(ConfigError::InvalidConfig(
                "`dns.fallback` must be explicitly an empty array".into(),
            ));
        }
    }
    let ff = dns
        .get("fallback-filter")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            ConfigError::InvalidConfig("`dns.fallback-filter` must be explicitly present".into())
        })?;
    if ff.len() != 1 || ff.get("geoip").and_then(Value::as_bool) != Some(false) {
        return Err(ConfigError::InvalidConfig(
            "`dns.fallback-filter` must be exactly {\"geoip\": false}".into(),
        ));
    }

    let nameserver = dns.get("nameserver").ok_or_else(|| {
        ConfigError::InvalidConfig("missing required `dns.nameserver` list".into())
    })?;
    validate_dns_server_list(nameserver, "dns.nameserver", true, false, false)?;

    let psn = dns.get("proxy-server-nameserver").ok_or_else(|| {
        ConfigError::InvalidConfig("missing required `dns.proxy-server-nameserver` list".into())
    })?;
    let used_tier1_trap = validate_dns_server_list(
        psn,
        "dns.proxy-server-nameserver",
        false,
        all_servers_are_ip,
        false,
    )?;

    // Per M-1 §6.3, `dns.default-nameserver` MUST be pinned strictly to
    // `["127.0.0.1:1"]` in both Tier 1 and Tier 2 so Mihomo can never dial
    // unproxied external bootstrap resolvers outside `#GLOBAL`.
    let def_ns = dns
        .get("default-nameserver")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ConfigError::InvalidConfig(format!(
                "`dns.default-nameserver` must be strictly [\"{FAIL_CLOSED_DEFAULT_NAMESERVER}\"]"
            ))
        })?;
    if def_ns.len() != 1 || def_ns[0].as_str() != Some(FAIL_CLOSED_DEFAULT_NAMESERVER) {
        return Err(ConfigError::InvalidConfig(format!(
            "`dns.default-nameserver` must be strictly [\"{FAIL_CLOSED_DEFAULT_NAMESERVER}\"]"
        )));
    }

    Ok(if used_tier1_trap {
        BootstrapDnsTier::IpOnlyZeroBootstrapDns
    } else {
        BootstrapDnsTier::ExplicitBootstrapDns
    })
}

/// Returns `Ok(true)` iff the Tier-1 loopback trap (`tcp://127.0.0.1:1`) was used.
fn validate_dns_server_list(
    val: &Value,
    field: &str,
    require_global_tag: bool,
    allow_tier1_tcp_trap: bool,
    _allow_default_loopback_trap: bool,
) -> Result<bool, ConfigError> {
    let arr = val
        .as_array()
        .ok_or_else(|| ConfigError::InvalidConfig(format!("`{field}` must be an array")))?;
    if arr.is_empty() {
        return Err(ConfigError::InvalidConfig(format!(
            "`{field}` must not be empty (silent system DNS fallback is forbidden)"
        )));
    }
    if arr.len() > 4 {
        return Err(ConfigError::InvalidConfig(format!(
            "`{field}` exceeds maximum 4 entries"
        )));
    }
    let mut seen = BTreeSet::new();
    let mut used_tier1_trap = false;

    for entry in arr {
        let raw = entry.as_str().ok_or_else(|| {
            ConfigError::InvalidConfig(format!("`{field}` entries must be strings"))
        })?;
        if raw.is_empty()
            || raw.len() > 256
            || raw
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'?' | b'@'))
        {
            return Err(ConfigError::InvalidConfig(format!(
                "`{field}` contains empty, control, whitespace, query, or userinfo characters"
            )));
        }
        if raw == TIER1_IP_ONLY_BOOTSTRAP_NAMESERVER {
            if !allow_tier1_tcp_trap {
                return Err(ConfigError::InvalidConfig(format!(
                    "`{field}` Tier-1 trap `{raw}` is only permitted when all proxy servers are IP literals"
                )));
            }
            if arr.len() != 1 {
                return Err(ConfigError::InvalidConfig(format!(
                    "`{field}` Tier-1 trap `{raw}` must be the sole entry"
                )));
            }
            used_tier1_trap = true;
            continue;
        }
        let lower = raw.to_ascii_lowercase();
        if lower == "system"
            || lower.starts_with("dhcp://")
            || lower.starts_with("udp://")
            || lower.starts_with("http://")
            || lower.starts_with("tcp://")
        {
            return Err(ConfigError::InvalidConfig(format!(
                "`{field}` forbids system/DHCP/plaintext resolver `{raw}`"
            )));
        }
        let base = if require_global_tag {
            let Some(stripped) = raw.strip_suffix("#GLOBAL") else {
                return Err(ConfigError::InvalidConfig(format!(
                    "`{field}` entry `{raw}` MUST carry explicit `#GLOBAL` proxy tag"
                )));
            };
            if stripped.contains('#') {
                return Err(ConfigError::InvalidConfig(format!(
                    "`{field}` contains extra fragment in `{raw}`"
                )));
            }
            stripped
        } else {
            if raw.contains('#') {
                return Err(ConfigError::InvalidConfig(format!(
                    "`{field}` forbids fragment tags in bootstrap resolver `{raw}`"
                )));
            }
            raw
        };

        let canonical_key = if let Some(rest) = base.strip_prefix("https://") {
            let Some((authority, path)) = rest.split_once('/') else {
                return Err(ConfigError::InvalidConfig(format!(
                    "`{field}` DoH URL must include path `/dns-query`: `{raw}`"
                )));
            };
            if path != "dns-query" {
                return Err(ConfigError::InvalidConfig(format!(
                    "`{field}` DoH path must be `/dns-query`: `{raw}`"
                )));
            }
            let (ip, port) = validate_ip_authority(authority, false, field, raw)?;
            format!("https://{ip}:{}/dns-query", port.unwrap_or(443))
        } else if let Some(authority) = base.strip_prefix("tls://") {
            if authority.contains('/') {
                return Err(ConfigError::InvalidConfig(format!(
                    "`{field}` DoT URL must not contain a path: `{raw}`"
                )));
            }
            let (ip, port) = validate_ip_authority(authority, true, field, raw)?;
            format!("tls://{ip}:{}", port.unwrap_or(853))
        } else {
            return Err(ConfigError::InvalidConfig(format!(
                "`{field}` must use encrypted IP-literal DoH (https://) or DoT (tls://): `{raw}`"
            )));
        };

        if !seen.insert(canonical_key) {
            return Err(ConfigError::InvalidConfig(format!(
                "`{field}` contains duplicate resolver `{raw}`"
            )));
        }
    }
    Ok(used_tier1_trap)
}

fn validate_ip_authority(
    authority: &str,
    require_port: bool,
    field: &str,
    raw: &str,
) -> Result<(IpAddr, Option<u16>), ConfigError> {
    let (ip, port_opt): (IpAddr, Option<&str>) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip_part, tail)) = rest.split_once(']') else {
            return Err(ConfigError::InvalidConfig(format!(
                "`{field}` malformed IPv6 authority `{raw}`"
            )));
        };
        let v6: Ipv6Addr = ip_part.parse().map_err(|_| {
            ConfigError::InvalidConfig(format!(
                "`{field}` bracketed authority must be an IPv6 literal `{raw}`"
            ))
        })?;
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err(ConfigError::InvalidConfig(format!(
                "`{field}` malformed IPv6 port `{raw}`"
            )));
        };
        (IpAddr::V6(v6), port)
    } else if let Some((h, p)) = authority.split_once(':') {
        let v4: Ipv4Addr = h.parse().map_err(|_| {
            ConfigError::InvalidConfig(format!(
                "`{field}` resolver must use a literal IPv4 address `{raw}`"
            ))
        })?;
        (IpAddr::V4(v4), Some(p))
    } else {
        let v4: Ipv4Addr = authority.parse().map_err(|_| {
            ConfigError::InvalidConfig(format!(
                "`{field}` resolver must use a literal IP address, not domain `{raw}`"
            ))
        })?;
        (IpAddr::V4(v4), None)
    };
    if require_port && port_opt.is_none() {
        return Err(ConfigError::InvalidConfig(format!(
            "`{field}` requires explicit numeric port `{raw}`"
        )));
    }
    let parsed_port = if let Some(p) = port_opt {
        if p.is_empty() || p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ConfigError::InvalidConfig(format!(
                "`{field}` invalid resolver port `{raw}`"
            )));
        }
        let port: u16 = p.parse().map_err(|_| {
            ConfigError::InvalidConfig(format!("`{field}` invalid resolver port `{raw}`"))
        })?;
        if port == 0 {
            return Err(ConfigError::InvalidConfig(format!(
                "`{field}` resolver port must be non-zero `{raw}`"
            )));
        }
        Some(port)
    } else {
        None
    };
    if !is_public_global_ip(ip) {
        return Err(ConfigError::InvalidConfig(format!(
            "`{field}` resolver IP must be a global public IP `{raw}`"
        )));
    }
    Ok((ip, parsed_port))
}

fn validate_proxies(val: &Value) -> Result<(HashSet<String>, bool), ConfigError> {
    let arr = val
        .as_array()
        .ok_or_else(|| ConfigError::InvalidConfig("`proxies` must be an array".into()))?;
    if arr.is_empty() || arr.len() > MAX_MANAGED_PROXIES {
        return Err(ConfigError::InvalidConfig(format!(
            "`proxies` must contain 1..={MAX_MANAGED_PROXIES} entries"
        )));
    }
    let mut names = HashSet::with_capacity(arr.len());
    let mut all_servers_are_ip = true;

    for (idx, item) in arr.iter().enumerate() {
        let node = item.as_object().ok_or_else(|| {
            ConfigError::InvalidConfig(format!("`proxies[{idx}]` must be a JSON object"))
        })?;
        for forbidden in &[
            "dialer-proxy",
            "interface-name",
            "routing-mark",
            "smux",
            "ss-opts",
        ] {
            if node.contains_key(*forbidden) {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxies[{idx}]` forbids `{forbidden}`"
                )));
            }
        }
        let kind = node
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ConfigError::InvalidConfig(format!("`proxies[{idx}]` missing string `type`"))
            })?;
        let allowed_fields = match kind {
            "vless" => ALLOWED_VLESS_FIELDS,
            "trojan" => ALLOWED_TROJAN_FIELDS,
            other => {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxies[{idx}]` unsupported proxy type `{other}` (only vless|trojan allowed)"
                )));
            }
        };
        for key in node.keys() {
            if !allowed_fields.contains(&key.as_str()) {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxies[{idx}]` forbidden or unknown field `{key}`"
                )));
            }
        }
        let name = node
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ConfigError::InvalidConfig(format!("`proxies[{idx}]` missing string `name`"))
            })?;
        validate_safe_name(name, "proxy name")?;
        if !names.insert(name.to_owned()) {
            return Err(ConfigError::InvalidConfig(format!(
                "duplicate proxy name `{name}`"
            )));
        }
        let server = node
            .get("server")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ConfigError::InvalidConfig(format!("`proxies[{idx}]` missing string `server`"))
            })?;
        let server_is_ip = validate_proxy_server(server)?;
        if !server_is_ip {
            all_servers_are_ip = false;
        }
        let port = node
            .get("port")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                ConfigError::InvalidConfig(format!("`proxies[{idx}]` missing integer `port`"))
            })?;
        if !(1..=65535).contains(&port) {
            return Err(ConfigError::InvalidConfig(format!(
                "`proxies[{idx}]` port out of range 1..=65535"
            )));
        }
        if node.get("skip-cert-verify").and_then(Value::as_bool) != Some(false) {
            return Err(ConfigError::InvalidConfig(format!(
                "`proxies[{idx}]` requires explicit `skip-cert-verify: false`"
            )));
        }
        if node.get("udp").and_then(Value::as_bool) != Some(false) {
            return Err(ConfigError::InvalidConfig(format!(
                "`proxies[{idx}]` requires explicit `udp: false`"
            )));
        }
        let network = match node.get("network") {
            None => "tcp",
            Some(v) => match v.as_str() {
                Some(n @ ("tcp" | "ws" | "grpc")) => n,
                _ => {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}]` unsupported `network` (only tcp|ws|grpc allowed)"
                    )));
                }
            },
        };
        if let Some(v) = node.get("client-fingerprint") {
            match v.as_str() {
                Some(fp) if ALLOWED_UTLS_FINGERPRINTS.contains(&fp) => {}
                _ => {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}]` invalid `client-fingerprint`"
                    )));
                }
            }
        }
        if let Some(v) = node.get("alpn") {
            let alpns = v.as_array().ok_or_else(|| {
                ConfigError::InvalidConfig(format!("`proxies[{idx}].alpn` must be an array"))
            })?;
            if alpns.is_empty() || alpns.len() > 2 {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxies[{idx}].alpn` must have 1..=2 entries"
                )));
            }
            let mut seen_alpn = BTreeSet::new();
            for entry in alpns {
                match entry.as_str() {
                    Some(a @ ("h2" | "http/1.1")) => {
                        if !seen_alpn.insert(a) {
                            return Err(ConfigError::InvalidConfig(format!(
                                "`proxies[{idx}].alpn` contains duplicate entry"
                            )));
                        }
                    }
                    _ => {
                        return Err(ConfigError::InvalidConfig(format!(
                            "`proxies[{idx}].alpn` allows only h2 or http/1.1"
                        )));
                    }
                }
            }
        }
        if let Some(ws) = node.get("ws-opts") {
            if network != "ws" {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxies[{idx}].ws-opts` requires `network: \"ws\"`"
                )));
            }
            validate_ws_opts(ws, idx)?;
        }
        if let Some(grpc) = node.get("grpc-opts") {
            if network != "grpc" {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxies[{idx}].grpc-opts` requires `network: \"grpc\"`"
                )));
            }
            validate_grpc_opts(grpc, idx)?;
        }

        if kind == "vless" {
            let uuid = node
                .get("uuid")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ConfigError::InvalidConfig(format!("`proxies[{idx}]` VLESS missing `uuid`"))
                })?;
            if !is_valid_uuid_rfc4122(uuid) {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxies[{idx}]` invalid VLESS `uuid` (expected 36-char RFC 4122)"
                )));
            }
            if node.get("tls").and_then(Value::as_bool) != Some(true) {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxies[{idx}]` VLESS requires `tls: true`"
                )));
            }
            if let Some(flow) = node.get("flow") {
                match flow.as_str() {
                    Some("") => {}
                    Some("xtls-rprx-vision") if network == "tcp" => {}
                    _ => {
                        return Err(ConfigError::InvalidConfig(format!(
                            "`proxies[{idx}]` unsupported VLESS `flow` for network `{network}`"
                        )));
                    }
                }
            }
            if let Some(pe) = node.get("packet-encoding") {
                if !matches!(pe.as_str(), Some("" | "xudp" | "packetaddr")) {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}]` unsupported VLESS `packet-encoding`"
                    )));
                }
            }
            let sni = node.get("servername").and_then(Value::as_str);
            if let Some(host) = sni {
                if host.parse::<IpAddr>().is_ok() || !is_valid_rfc1123_hostname(host) {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}]` invalid VLESS `servername`"
                    )));
                }
            } else if server_is_ip || node.contains_key("reality-opts") {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxies[{idx}]` VLESS requires `servername` for IP or Reality nodes"
                )));
            }
            if let Some(reality) = node.get("reality-opts") {
                if network == "ws" {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}].reality-opts` is only permitted on tcp|grpc"
                    )));
                }
                if !node.contains_key("client-fingerprint") {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}]` VLESS `reality-opts` requires `client-fingerprint`"
                    )));
                }
                validate_reality_opts(reality, idx)?;
            }
        } else {
            let pw = node
                .get("password")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ConfigError::InvalidConfig(format!("`proxies[{idx}]` Trojan missing `password`"))
                })?;
            if pw.is_empty()
                || pw.len() > 256
                || pw.bytes().any(|b| b < 0x20 || b == 0x7f)
                || pw.contains(SESSION_AUTH_PLACEHOLDER_PREFIX)
            {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxies[{idx}]` invalid Trojan `password`"
                )));
            }
            let sni = node.get("sni").and_then(Value::as_str);
            if let Some(host) = sni {
                if host.parse::<IpAddr>().is_ok() || !is_valid_rfc1123_hostname(host) {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}]` invalid Trojan `sni`"
                    )));
                }
            } else if server_is_ip {
                return Err(ConfigError::InvalidConfig(format!(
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

fn validate_reality_opts(val: &Value, idx: usize) -> Result<(), ConfigError> {
    let obj = val.as_object().ok_or_else(|| {
        ConfigError::InvalidConfig(format!("`proxies[{idx}].reality-opts` must be an object"))
    })?;
    for (k, v) in obj {
        match k.as_str() {
            "public-key" => {
                let s = v.as_str().ok_or_else(|| {
                    ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}].reality-opts.public-key` must be a string"
                    ))
                })?;
                if s.len() != 43
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}].reality-opts.public-key` must be 43-char base64url"
                    )));
                }
            }
            "short-id" => {
                let s = v.as_str().ok_or_else(|| {
                    ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}].reality-opts.short-id` must be a string"
                    ))
                })?;
                if s.len() > 16 || s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}].reality-opts.short-id` must be even-length 0..=16 hex chars"
                    )));
                }
            }
            other => {
                let safe = truncate_diagnostic_key(other);
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxies[{idx}].reality-opts` forbids `{safe}`"
                )));
            }
        }
    }
    if !obj.contains_key("public-key") {
        return Err(ConfigError::InvalidConfig(format!(
            "`proxies[{idx}].reality-opts` missing `public-key`"
        )));
    }
    Ok(())
}

fn validate_ws_opts(val: &Value, idx: usize) -> Result<(), ConfigError> {
    let obj = val.as_object().ok_or_else(|| {
        ConfigError::InvalidConfig(format!("`proxies[{idx}].ws-opts` must be an object"))
    })?;
    if !obj.contains_key("path") {
        return Err(ConfigError::InvalidConfig(format!(
            "`proxies[{idx}].ws-opts` missing required `path`"
        )));
    }
    for (k, v) in obj {
        match k.as_str() {
            "path" => {
                let p = v.as_str().ok_or_else(|| {
                    ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}].ws-opts.path` must be a string"
                    ))
                })?;
                if !p.starts_with('/')
                    || p.len() > 512
                    || p.bytes()
                        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'?' | b'#' | b'='))
                    || p.contains(SESSION_AUTH_PLACEHOLDER_PREFIX)
                {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}].ws-opts.path` must start with '/', be printable ASCII, and omit '?','#','='"
                    )));
                }
            }
            "headers" => {
                let headers = v.as_object().ok_or_else(|| {
                    ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}].ws-opts.headers` must be an object"
                    ))
                })?;
                for (hk, hv) in headers {
                    if hk != "Host" {
                        let safe = truncate_diagnostic_key(hk);
                        return Err(ConfigError::InvalidConfig(format!(
                            "`proxies[{idx}].ws-opts.headers` forbids `{safe}` (only Host allowed)"
                        )));
                    }
                    let host = hv.as_str().ok_or_else(|| {
                        ConfigError::InvalidConfig(format!(
                            "`proxies[{idx}].ws-opts.headers.Host` must be a string"
                        ))
                    })?;
                    if host.parse::<IpAddr>().is_ok() || !is_valid_rfc1123_hostname(host) {
                        return Err(ConfigError::InvalidConfig(format!(
                            "`proxies[{idx}].ws-opts.headers.Host` is not a valid hostname"
                        )));
                    }
                }
            }
            "max-early-data" => {
                let n = v.as_u64().ok_or_else(|| {
                    ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}].ws-opts.max-early-data` must be an integer"
                    ))
                })?;
                if n > 4096 {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}].ws-opts.max-early-data` exceeds 4096"
                    )));
                }
            }
            "early-data-header-name" => {
                if v.as_str() != Some("Sec-WebSocket-Protocol") {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxies[{idx}].ws-opts.early-data-header-name` must be Sec-WebSocket-Protocol"
                    )));
                }
            }
            other => {
                let safe = truncate_diagnostic_key(other);
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxies[{idx}].ws-opts` forbids `{safe}`"
                )));
            }
        }
    }
    Ok(())
}

fn validate_grpc_opts(val: &Value, idx: usize) -> Result<(), ConfigError> {
    let obj = val.as_object().ok_or_else(|| {
        ConfigError::InvalidConfig(format!("`proxies[{idx}].grpc-opts` must be an object"))
    })?;
    if !obj.contains_key("grpc-service-name") {
        return Err(ConfigError::InvalidConfig(format!(
            "`proxies[{idx}].grpc-opts` missing required `grpc-service-name`"
        )));
    }
    for (k, v) in obj {
        if k != "grpc-service-name" {
            let safe = truncate_diagnostic_key(k);
            return Err(ConfigError::InvalidConfig(format!(
                "`proxies[{idx}].grpc-opts` forbids `{safe}`"
            )));
        }
        let s = v.as_str().ok_or_else(|| {
            ConfigError::InvalidConfig(format!(
                "`proxies[{idx}].grpc-opts.grpc-service-name` must be a string"
            ))
        })?;
        if s.is_empty()
            || s.len() > 128
            || s.bytes().any(|b| !b.is_ascii_graphic())
            || s.contains(SESSION_AUTH_PLACEHOLDER_PREFIX)
        {
            return Err(ConfigError::InvalidConfig(format!(
                "`proxies[{idx}].grpc-opts.grpc-service-name` must be 1..=128 graphic ASCII chars"
            )));
        }
    }
    Ok(())
}

fn validate_proxy_groups(
    val: &Value,
    proxy_names: &HashSet<String>,
) -> Result<(HashMap<String, Vec<String>>, HashMap<String, String>), ConfigError> {
    let arr = val
        .as_array()
        .ok_or_else(|| ConfigError::InvalidConfig("`proxy-groups` must be an array".into()))?;
    if arr.is_empty() || arr.len() > MAX_MANAGED_GROUPS {
        return Err(ConfigError::InvalidConfig(format!(
            "`proxy-groups` must contain 1..={MAX_MANAGED_GROUPS} entries"
        )));
    }
    let mut groups: HashMap<String, Vec<String>> = HashMap::with_capacity(arr.len());
    let mut group_types: HashMap<String, String> = HashMap::with_capacity(arr.len());

    for (idx, item) in arr.iter().enumerate() {
        let group = item.as_object().ok_or_else(|| {
            ConfigError::InvalidConfig(format!("`proxy-groups[{idx}]` must be a JSON object"))
        })?;
        let name = group
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ConfigError::InvalidConfig(format!("`proxy-groups[{idx}]` missing string `name`"))
            })?;
        validate_safe_name(name, "group name")?;
        if proxy_names.contains(name) || groups.contains_key(name) {
            return Err(ConfigError::InvalidConfig(format!(
                "duplicate or colliding group name `{name}`"
            )));
        }
        let kind = group
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ConfigError::InvalidConfig(format!("`proxy-groups[{idx}]` missing string `type`"))
            })?;
        let allowed_group_fields = match kind {
            "select" => ALLOWED_SELECT_GROUP_FIELDS,
            "fallback" => ALLOWED_FALLBACK_GROUP_FIELDS,
            other => {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxy-groups[{idx}]` unsupported group type `{other}` (only select|fallback permitted)"
                )));
            }
        };
        for key in group.keys() {
            if !allowed_group_fields.contains(&key.as_str()) {
                let safe = truncate_diagnostic_key(key);
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxy-groups[{idx}]` forbidden or unknown field `{safe}` for `{kind}` group"
                )));
            }
        }
        if kind == "fallback" {
            let url = group
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ConfigError::InvalidConfig(format!(
                        "`proxy-groups[{idx}].url` is required on fallback groups"
                    ))
                })?;
            if !ALLOWED_TEST_URLS.contains(&url) {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxy-groups[{idx}].url` `{url}` is not in ALLOWED_TEST_URLS"
                )));
            }
            if let Some(v) = group.get("interval") {
                let n = v.as_u64().ok_or_else(|| {
                    ConfigError::InvalidConfig(format!(
                        "`proxy-groups[{idx}].interval` must be integer"
                    ))
                })?;
                if !(60..=3600).contains(&n) {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxy-groups[{idx}].interval` must be in 60..=3600"
                    )));
                }
            }
            if let Some(v) = group.get("timeout") {
                let n = v.as_u64().ok_or_else(|| {
                    ConfigError::InvalidConfig(format!(
                        "`proxy-groups[{idx}].timeout` must be integer"
                    ))
                })?;
                if !(1000..=5000).contains(&n) {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxy-groups[{idx}].timeout` must be in 1000..=5000"
                    )));
                }
            }
            if let Some(v) = group.get("lazy") {
                if !v.is_boolean() {
                    return Err(ConfigError::InvalidConfig(format!(
                        "`proxy-groups[{idx}].lazy` must be boolean"
                    )));
                }
            }
        }
        let members_val = group
            .get("proxies")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                ConfigError::InvalidConfig(format!(
                    "`proxy-groups[{idx}]` missing `proxies` array"
                ))
            })?;
        if kind == "fallback" {
            if !(2..=8).contains(&members_val.len()) {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxy-groups[{idx}]` fallback group must have 2..=8 leaf members"
                )));
            }
        } else if members_val.is_empty() || members_val.len() > MAX_MANAGED_PROXIES {
            return Err(ConfigError::InvalidConfig(format!(
                "`proxy-groups[{idx}].proxies` must have 1..={MAX_MANAGED_PROXIES} members"
            )));
        }
        let mut seen_members = HashSet::with_capacity(members_val.len());
        let mut members = Vec::with_capacity(members_val.len());
        for member in members_val {
            let m = member.as_str().ok_or_else(|| {
                ConfigError::InvalidConfig(format!(
                    "`proxy-groups[{idx}].proxies` entries must be strings"
                ))
            })?;
            validate_safe_name(m, "group member")?;
            if !seen_members.insert(m.to_owned()) {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxy-groups[{idx}]` contains duplicate member `{m}`"
                )));
            }
            if kind == "fallback" && !proxy_names.contains(m) {
                return Err(ConfigError::InvalidConfig(format!(
                    "`proxy-groups[{idx}]` fallback member `{m}` must be a leaf proxy node"
                )));
            }
            members.push(m.to_owned());
        }
        groups.insert(name.to_owned(), members);
        group_types.insert(name.to_owned(), kind.to_owned());
    }

    for (group_name, members) in &groups {
        for member in members {
            if !proxy_names.contains(member) && !groups.contains_key(member) {
                return Err(ConfigError::InvalidConfig(format!(
                    "group `{group_name}` references unknown member `{member}`"
                )));
            }
        }
    }

    Ok((groups, group_types))
}

fn validate_listeners(
    val: &Value,
    groups: &HashMap<String, Vec<String>>,
    group_types: &HashMap<String, String>,
) -> Result<(String, u16), ConfigError> {
    let arr = val
        .as_array()
        .ok_or_else(|| ConfigError::InvalidConfig("`listeners` must be an array".into()))?;
    if arr.len() != 1 {
        return Err(ConfigError::InvalidConfig(
            "`listeners` must contain exactly one loopback listener".into(),
        ));
    }
    let listener = arr[0]
        .as_object()
        .ok_or_else(|| ConfigError::InvalidConfig("`listeners[0]` must be a JSON object".into()))?;
    if listener.contains_key("users") {
        return Err(ConfigError::InvalidConfig(
            "`listeners[0].users` must be synthesized by helper, not supplied by untrusted caller"
                .into(),
        ));
    }
    for key in listener.keys() {
        if !ALLOWED_LISTENER_FIELDS.contains(&key.as_str()) {
            let safe = truncate_diagnostic_key(key);
            return Err(ConfigError::InvalidConfig(format!(
                "`listeners[0]` forbidden or unknown field `{safe}`"
            )));
        }
    }
    let listen = listener
        .get("listen")
        .and_then(Value::as_str)
        .ok_or_else(|| ConfigError::InvalidConfig("`listeners[0]` missing string `listen`".into()))?;
    if listen != "127.0.0.1" {
        return Err(ConfigError::InvalidConfig(format!(
            "non-loopback listener `{listen}` rejected (only 127.0.0.1 allowed)"
        )));
    }
    let port_u64 = listener
        .get("port")
        .and_then(Value::as_u64)
        .ok_or_else(|| ConfigError::InvalidConfig("`listeners[0]` missing integer `port`".into()))?;
    if port_u64 != u64::from(MANAGED_UPSTREAM_PORT) {
        return Err(ConfigError::InvalidConfig(format!(
            "`listeners[0].port` must be {MANAGED_UPSTREAM_PORT}, got {port_u64}"
        )));
    }
    let kind = listener
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| ConfigError::InvalidConfig("`listeners[0]` missing string `type`".into()))?;
    if !matches!(kind, "mixed" | "socks") {
        return Err(ConfigError::InvalidConfig(format!(
            "`listeners[0].type` `{kind}` forbidden (only mixed|socks allowed)"
        )));
    }
    if listener.get("udp").and_then(Value::as_bool) != Some(false) {
        return Err(ConfigError::InvalidConfig(
            "`listeners[0].udp` must be explicitly boolean false".into(),
        ));
    }
    if let Some(name) = listener.get("name") {
        let s = name.as_str().ok_or_else(|| {
            ConfigError::InvalidConfig("`listeners[0].name` must be a string".into())
        })?;
        validate_safe_name(s, "listener name")?;
    }
    let proxy = listener
        .get("proxy")
        .and_then(Value::as_str)
        .ok_or_else(|| ConfigError::InvalidConfig("`listeners[0]` missing string `proxy`".into()))?;
    if !groups.contains_key(proxy) {
        return Err(ConfigError::InvalidConfig(format!(
            "`listeners[0].proxy` `{proxy}` does not match any validated proxy group"
        )));
    }
    if group_types.get(proxy).map(String::as_str) != Some("select") {
        return Err(ConfigError::InvalidConfig(format!(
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
) -> Result<(), ConfigError> {
    fn dfs<'a>(
        node: &'a str,
        current_depth: usize,
        groups: &'a HashMap<String, Vec<String>>,
        proxy_names: &HashSet<String>,
        state: &mut HashMap<&'a str, DagVisit>,
    ) -> Result<usize, ConfigError> {
        if current_depth > MAX_GROUP_DAG_DEPTH {
            return Err(ConfigError::InvalidConfig(format!(
                "proxy group nesting exceeds max depth {MAX_GROUP_DAG_DEPTH}"
            )));
        }
        if proxy_names.contains(node) {
            return Ok(1);
        }
        if let Some(existing) = state.get(node) {
            return match *existing {
                DagVisit::Visiting => Err(ConfigError::InvalidConfig(format!(
                    "cycle detected in proxy group graph at `{node}`"
                ))),
                DagVisit::Visited(subtree_depth) => {
                    if current_depth.saturating_add(subtree_depth.saturating_sub(1))
                        > MAX_GROUP_DAG_DEPTH
                    {
                        Err(ConfigError::InvalidConfig(format!(
                            "proxy group nesting exceeds max depth {MAX_GROUP_DAG_DEPTH}"
                        )))
                    } else {
                        Ok(subtree_depth)
                    }
                }
            };
        }
        let members = groups.get(node).ok_or_else(|| {
            ConfigError::InvalidConfig(format!("unreachable/unknown node `{node}` in group graph"))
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
            return Err(ConfigError::InvalidConfig(format!(
                "proxy group nesting exceeds max depth {MAX_GROUP_DAG_DEPTH}"
            )));
        }
        state.insert(node, DagVisit::Visited(subtree_depth));
        Ok(subtree_depth)
    }

    let mut state: HashMap<&str, DagVisit> = HashMap::with_capacity(groups.len());
    dfs(entry_group, 1, groups, proxy_names, &mut state)?;
    for group_name in groups.keys() {
        dfs(group_name, 1, groups, proxy_names, &mut state)?;
    }
    Ok(())
}

fn validate_rules(val: &Value, entry_group: &str) -> Result<(), ConfigError> {
    let arr = val
        .as_array()
        .ok_or_else(|| ConfigError::InvalidConfig("`rules` must be an array".into()))?;
    if arr.is_empty() {
        return Ok(());
    }
    let expected = format!("MATCH,{entry_group}");
    if arr.len() == 1 && arr[0].as_str() == Some(expected.as_str()) {
        return Ok(());
    }
    Err(ConfigError::InvalidConfig(format!(
        "`rules` must be empty [] or [\"{expected}\"] in managed global mode"
    )))
}

fn validate_safe_name(name: &str, label: &str) -> Result<(), ConfigError> {
    if name.is_empty() || name.len() > MAX_IDENTIFIER_LEN {
        return Err(ConfigError::InvalidConfig(format!(
            "{label} must be 1..={MAX_IDENTIFIER_LEN} UTF-8 bytes"
        )));
    }
    if name == "." || name == ".." || name == "<<" {
        return Err(ConfigError::InvalidConfig(format!(
            "{label} cannot be `.`, `..`, or `<<`"
        )));
    }
    if name.trim() != name {
        return Err(ConfigError::InvalidConfig(format!(
            "{label} cannot have leading or trailing whitespace"
        )));
    }
    if name.contains(SESSION_AUTH_PLACEHOLDER_PREFIX) {
        return Err(ConfigError::InvalidConfig(format!(
            "{label} cannot contain reserved session placeholder sentinel"
        )));
    }
    if RESERVED_PROXY_NAMES
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
    {
        return Err(ConfigError::InvalidConfig(format!(
            "{label} `{name}` is reserved and forbidden"
        )));
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '\\' | '%' | '?' | '#' | ','))
    {
        return Err(ConfigError::InvalidConfig(format!(
            "{label} `{name}` contains forbidden path/rule/control characters"
        )));
    }
    Ok(())
}

fn validate_proxy_server(server: &str) -> Result<bool, ConfigError> {
    if let Ok(ip) = server.parse::<IpAddr>() {
        if !is_public_global_ip(ip) {
            return Err(ConfigError::InvalidConfig(format!(
                "proxy server `{server}` must be a global public IP (loopback/private/link-local/Fake-IP rejected)"
            )));
        }
        return Ok(true);
    }
    if is_valid_rfc1123_hostname(server) {
        return Ok(false);
    }
    Err(ConfigError::InvalidConfig(format!(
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
        return false; // 0.0.0.0/8
    }
    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
    {
        return false;
    }
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return false; // 100.64.0.0/10 CGNAT
    }
    if (o[0] == 192 && o[1] == 0 && o[2] == 0) || (o[0] == 192 && o[1] == 88 && o[2] == 99) {
        return false; // IETF protocol assignments & 6to4 relay
    }
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false; // 198.18.0.0/15 benchmarking & Mihomo Fake-IP
    }
    if o[0] >= 240 {
        return false; // 240.0.0.0/4 reserved
    }
    true
}

fn is_public_global_ipv6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    if (s[0] & 0xe000) != 0x2000 {
        return false; // Restrict strictly to IANA 2000::/3
    }
    if s[0] == 0x2001 && (s[1] & 0xfe00) == 0x0000 {
        return false; // 2001::/23 (Teredo/IETF/ORCHID)
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return false; // 2001:db8::/32 documentation
    }
    if s[0] == 0x2002 {
        return false; // 2002::/16 6to4
    }
    if s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000 {
        return false; // 3fff::/20 documentation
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
    let tld = labels[labels.len() - 1];
    (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || (tld.len() > 4 && tld.to_ascii_lowercase().starts_with("xn--"))
}

// ---------------------------------------------------------------------------
// Stage-2 Runtime Config Synthesizer (`0440 root:nobody` Ready Canonical JSON)
// ---------------------------------------------------------------------------

/// Validate a Unix domain socket path for `external-controller-unix`.
///
/// Enforces absolute normalized path, macOS `sockaddr_un.sun_path` ceiling
/// (`<= 103` bytes), no control/NUL bytes, no `..`/`.` traversal components,
/// and no duplicate or trailing slashes.
pub fn validate_work_sock_path(work_sock_path: &str) -> Result<(), ConfigError> {
    if work_sock_path.is_empty() {
        return Err(ConfigError::InvalidWorkSockPath("path must not be empty"));
    }
    if !work_sock_path.starts_with('/') {
        return Err(ConfigError::InvalidWorkSockPath(
            "path must be absolute (start with '/')",
        ));
    }
    if work_sock_path.ends_with('/') {
        return Err(ConfigError::InvalidWorkSockPath(
            "path must refer to a socket file, not a directory",
        ));
    }
    if work_sock_path.len() > MAX_WORK_SOCK_PATH_LEN {
        return Err(ConfigError::InvalidWorkSockPath(
            "path exceeds macOS AF_UNIX sun_path limit (103 bytes)",
        ));
    }
    if work_sock_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ConfigError::InvalidWorkSockPath(
            "path contains forbidden NUL or control character",
        ));
    }
    if work_sock_path.contains("//") {
        return Err(ConfigError::InvalidWorkSockPath(
            "path must not contain empty '//' components",
        ));
    }
    for segment in work_sock_path.split('/').skip(1) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ConfigError::InvalidWorkSockPath(
                "path must not contain '.' or '..' traversal components",
            ));
        }
    }
    Ok(())
}

/// Strictly verify the canonical production `work/core.sock` path for `uid`:
/// `/private/var/run/clash-monitor-<uid>/work/core.sock`.
pub fn validate_production_work_sock_path(
    work_sock_path: &str,
    uid: u32,
) -> Result<(), ConfigError> {
    if uid == u32::MAX {
        return Err(ConfigError::InvalidWorkSockPath("invalid u32::MAX uid"));
    }
    validate_work_sock_path(work_sock_path)?;
    let expected = format!("/private/var/run/clash-monitor-{uid}/work/core.sock");
    if work_sock_path != expected {
        return Err(ConfigError::InvalidWorkSockPath(
            "path does not match canonical /private/var/run/clash-monitor-<uid>/work/core.sock",
        ));
    }
    Ok(())
}

/// Deterministic canonical Stage-2 runtime configuration synthesized by
/// `cm-helper`, ready for atomic `0440 root:nobody` write to `cfg/config.json`.
///
/// Security invariants:
/// - [`fmt::Debug`] unconditionally redacts the JSON byte buffer.
/// - [`Drop`] overwrites every byte of the serialized JSON buffer with zeroes.
pub struct SynthesizedRuntimeConfig {
    canonical_json: Vec<u8>,
    runtime_sha256: String,
    stage1_digest_v2: String,
    entry_group: String,
    listener_port: u16,
    work_sock_path: String,
}

impl SynthesizedRuntimeConfig {
    /// Deterministic compact canonical JSON bytes ready for atomic `0440 root:nobody` write.
    pub fn as_bytes(&self) -> &[u8] {
        &self.canonical_json
    }

    /// Byte length of the synthesized canonical JSON.
    pub fn len(&self) -> usize {
        self.canonical_json.len()
    }

    /// Always `false` for synthesized configs.
    pub fn is_empty(&self) -> bool {
        self.canonical_json.is_empty()
    }

    /// SHA-256 hex digest of the synthesized Stage-2 runtime JSON bytes.
    pub fn runtime_sha256(&self) -> &str {
        &self.runtime_sha256
    }

    /// Verified Stage-1 Config Digest V2 (`cm-digest-v2:managed-config`).
    pub fn stage1_digest_v2(&self) -> &str {
        &self.stage1_digest_v2
    }

    /// Entry `select` group locked behind `GLOBAL` and `listeners[0].proxy`.
    pub fn entry_group(&self) -> &str {
        &self.entry_group
    }

    /// Dedicated loopback listener port (`17893`).
    pub const fn listener_port(&self) -> u16 {
        self.listener_port
    }

    /// Injected `external-controller-unix` socket path.
    pub fn work_sock_path(&self) -> &str {
        &self.work_sock_path
    }
}

impl fmt::Debug for SynthesizedRuntimeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SynthesizedRuntimeConfig")
            .field("len", &self.canonical_json.len())
            .field("runtime_sha256", &self.runtime_sha256)
            .field("stage1_digest_v2", &self.stage1_digest_v2)
            .field("entry_group", &self.entry_group)
            .field("listener_port", &self.listener_port)
            .field("work_sock_path", &self.work_sock_path)
            .field("canonical_json", &REDACTED_TEXT)
            .finish()
    }
}

impl Drop for SynthesizedRuntimeConfig {
    fn drop(&mut self) {
        zeroize_vec(&mut self.canonical_json);
    }
}

/// Stage-2 runtime configuration synthesizer (`§6.1`).
///
/// Accepts an already validated Stage-1 IR ([`ValidatedStage1Config`]), a
/// validated `work/core.sock` path, and ephemeral proxy credentials
/// (`proxy_user`, `proxy_pass`), and injects:
/// - `"external-controller": ""`
/// - `"external-controller-unix": work_sock_path`
/// - `"authentication": ["<user>:<pass>"]`
/// - `"skip-auth-prefixes": []`
/// - `GLOBAL` `select` proxy group pointing strictly to `[entry_group]`
/// - `listeners[0].users = [{ "username": "<user>", "password": "<pass>" }]`
/// - explicit `"rules": []` if omitted in Stage-1 IR
///
/// Emits deterministic recursively key-sorted compact RFC 8259 canonical JSON
/// bytes wrapped in [`SynthesizedRuntimeConfig`] (redacted `Debug` + zeroized
/// `Drop`), ready for `0440 root:nobody` atomic file deployment.
pub fn synthesize_runtime_config(
    stage1_ir: &ValidatedStage1Config,
    work_sock_path: &str,
    proxy_user: &SessionSecret,
    proxy_pass: &SessionSecret,
) -> Result<SynthesizedRuntimeConfig, ConfigError> {
    validate_work_sock_path(work_sock_path)?;

    let user_str = proxy_user.expose_str();
    let pass_str = proxy_pass.expose_str();
    if user_str.is_empty() || pass_str.is_empty() {
        return Err(ConfigError::EmptySecret);
    }

    let mut root = stage1_ir
        .value
        .as_object()
        .ok_or_else(|| ConfigError::InvalidConfig("validated Stage-1 IR is not a JSON object".into()))?
        .clone();

    // Defense-in-depth: confirm Stage-1 IR never carried helper-owned keys.
    for forbidden in &[
        "external-controller",
        "external-controller-unix",
        "authentication",
        "skip-auth-prefixes",
    ] {
        if root.contains_key(*forbidden) {
            return Err(ConfigError::InvalidConfig(format!(
                "Stage-1 IR unexpectedly contained helper-owned key `{forbidden}`"
            )));
        }
    }

    // 1. Inject controller isolation (disable TCP, bind root-controlled Unix socket).
    root.insert("external-controller".into(), Value::String(String::new()));
    root.insert(
        "external-controller-unix".into(),
        Value::String(work_sock_path.to_owned()),
    );

    // 2. Inject top-level proxy authentication & forbid skip-auth-prefixes.
    let mut auth_entry = String::with_capacity(user_str.len() + 1 + pass_str.len());
    auth_entry.push_str(user_str);
    auth_entry.push(':');
    auth_entry.push_str(pass_str);
    root.insert(
        "authentication".into(),
        Value::Array(vec![Value::String(auth_entry)]),
    );
    root.insert("skip-auth-prefixes".into(), Value::Array(Vec::new()));

    // 3. Inject locked GLOBAL selector pointing exclusively to `entry_group`.
    let groups = root
        .get_mut("proxy-groups")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| {
            ConfigError::InvalidConfig("validated Stage-1 IR missing `proxy-groups` array".into())
        })?;
    if groups.iter().any(|g| {
        g.get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.eq_ignore_ascii_case("GLOBAL"))
    }) {
        return Err(ConfigError::InvalidConfig(
            "Stage-1 IR unexpectedly contained `GLOBAL` group".into(),
        ));
    }
    let mut global_group = Map::new();
    global_group.insert("name".into(), Value::String("GLOBAL".into()));
    global_group.insert("type".into(), Value::String("select".into()));
    global_group.insert(
        "proxies".into(),
        Value::Array(vec![Value::String(stage1_ir.entry_group.clone())]),
    );
    groups.push(Value::Object(global_group));

    // 4. Inject per-listener `users` credentials on `listeners[0]`.
    let listeners = root
        .get_mut("listeners")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| {
            ConfigError::InvalidConfig("validated Stage-1 IR missing `listeners` array".into())
        })?;
    if listeners.len() != 1 {
        return Err(ConfigError::InvalidConfig(
            "validated Stage-1 IR must contain exactly 1 listener".into(),
        ));
    }
    let listener0 = listeners[0].as_object_mut().ok_or_else(|| {
        ConfigError::InvalidConfig("validated Stage-1 IR `listeners[0]` is not an object".into())
    })?;
    if listener0.contains_key("users") {
        return Err(ConfigError::InvalidConfig(
            "Stage-1 IR unexpectedly contained `listeners[0].users`".into(),
        ));
    }
    let mut user_obj = Map::new();
    user_obj.insert("username".into(), Value::String(user_str.to_owned()));
    user_obj.insert("password".into(), Value::String(pass_str.to_owned()));
    listener0.insert("users".into(), Value::Array(vec![Value::Object(user_obj)]));

    // 5. Ensure explicit `rules` array is present (`[]` default per §6.1).
    if !root.contains_key("rules") {
        root.insert("rules".into(), Value::Array(Vec::new()));
    }

    let canonical_json = canonical_json_bytes(&Value::Object(root))?;
    let runtime_sha256 = sha256_hex(&canonical_json);

    Ok(SynthesizedRuntimeConfig {
        canonical_json,
        runtime_sha256,
        stage1_digest_v2: stage1_ir.digest_v2.clone(),
        entry_group: stage1_ir.entry_group.clone(),
        listener_port: stage1_ir.listener_port,
        work_sock_path: work_sock_path.to_owned(),
    })
}

/// Convenience helper that generates fresh CSPRNG credentials (128-bit hex user
/// + 256-bit hex pass from `/dev/urandom`) and synthesizes Stage-2 runtime JSON.
pub fn synthesize_runtime_config_with_fresh_creds(
    stage1_ir: &ValidatedStage1Config,
    work_sock_path: &str,
) -> Result<(SynthesizedRuntimeConfig, ProxyCredentials), ConfigError> {
    let creds = ProxyCredentials::generate()?;
    let synthesized = synthesize_runtime_config(
        stage1_ir,
        work_sock_path,
        creds.username(),
        creds.password(),
    )?;
    Ok((synthesized, creds))
}

// ---------------------------------------------------------------------------
// Multiplexed Binary Frame Codec (`[len:u32 BE][kind:u8][payload]`, 0x01..0x20)
// ---------------------------------------------------------------------------

/// Wire frame kind tags aligned 100% with `docs/M-1-ARCHITECTURE-DECISIONS.md`
/// §3.3 and `gateway-rs/src/ipc.rs`:
///
/// - `0x01` `Hello`: Helper → Gateway
/// - `0x02` `HelloAck`: Gateway → Helper
/// - `0x03` `Heartbeat`: Helper → Gateway (priority strictly above `0x20`)
/// - `0x10` `ApplyManagedConfigBytes`: Gateway → Helper (`<= 1 MiB`)
/// - `0x11` `StopManagedCore`: Gateway → Helper (`<= 8 KiB`)
/// - `0x12` `GetConfigs`: Gateway → Helper (`<= 16 KiB`)
/// - `0x13` `GetProxies`: Gateway → Helper (`<= 16 KiB`)
/// - `0x14` `ProxySelect`: Gateway → Helper (`<= 16 KiB`)
/// - `0x15` `DelayProbe`: Gateway → Helper (`<= 16 KiB`)
/// - `0x16` `Shutdown`: Gateway → Helper (`<= 16 KiB`)
/// - `0x17` `QueryAuditSample`: Gateway → Helper (`<= 8 KiB`)
/// - `0x18` `VerifyFirewallBaseline`: Gateway → Helper (`<= 8 KiB`)
/// - `0x20` `Response`: Helper → Gateway (`<= 1 MiB`)
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameKind {
    Hello = 0x01,
    HelloAck = 0x02,
    Heartbeat = 0x03,
    ApplyManagedConfigBytes = 0x10,
    StopManagedCore = 0x11,
    GetConfigs = 0x12,
    GetProxies = 0x13,
    ProxySelect = 0x14,
    DelayProbe = 0x15,
    Shutdown = 0x16,
    QueryAuditSample = 0x17,
    VerifyFirewallBaseline = 0x18,
    Response = 0x20,
}

impl FrameKind {
    /// Parse a single wire discriminator byte into a known [`FrameKind`].
    pub const fn from_byte(b: u8) -> Result<Self, ConfigError> {
        match b {
            0x01 => Ok(Self::Hello),
            0x02 => Ok(Self::HelloAck),
            0x03 => Ok(Self::Heartbeat),
            0x10 => Ok(Self::ApplyManagedConfigBytes),
            0x11 => Ok(Self::StopManagedCore),
            0x12 => Ok(Self::GetConfigs),
            0x13 => Ok(Self::GetProxies),
            0x14 => Ok(Self::ProxySelect),
            0x15 => Ok(Self::DelayProbe),
            0x16 => Ok(Self::Shutdown),
            0x17 => Ok(Self::QueryAuditSample),
            0x18 => Ok(Self::VerifyFirewallBaseline),
            0x20 => Ok(Self::Response),
            other => Err(ConfigError::UnknownFrameKind(other)),
        }
    }

    /// Maximum total frame length (`1 + payload.len()`) allowed for this kind.
    pub const fn max_frame_len(self) -> usize {
        match self {
            Self::Hello
            | Self::HelloAck
            | Self::Heartbeat
            | Self::StopManagedCore
            | Self::QueryAuditSample
            | Self::VerifyFirewallBaseline => MAX_CMD_FRAME,
            Self::GetConfigs
            | Self::GetProxies
            | Self::ProxySelect
            | Self::DelayProbe
            | Self::Shutdown => MAX_SMALL_RPC_FRAME,
            Self::ApplyManagedConfigBytes | Self::Response => MAX_IPC_FRAME,
        }
    }

    /// Maximum payload bytes excluding the 1-byte kind discriminator.
    pub const fn max_payload_len(self) -> usize {
        self.max_frame_len() - 1
    }

    /// `true` iff this frame is validly transmitted from `cm-helper` to `cfc-gateway`.
    pub const fn is_helper_to_gateway(self) -> bool {
        matches!(self, Self::Hello | Self::Heartbeat | Self::Response)
    }

    /// `true` iff this frame is validly transmitted from `cfc-gateway` to `cm-helper`.
    pub const fn is_gateway_to_helper(self) -> bool {
        !self.is_helper_to_gateway()
    }

    /// `true` iff this frame has strict write priority above normal RPC responses (`§3.3`).
    pub const fn is_high_priority(self) -> bool {
        matches!(self, Self::Heartbeat)
    }
}

/// Decoded multiplexed binary IPC frame (`kind` + `payload` bytes).
///
/// Redacts payload contents in [`fmt::Debug`] and zeroizes payload bytes on
/// [`Drop`] so config secrets and `proxy_auth` responses never linger in memory.
#[derive(Clone, PartialEq, Eq)]
pub struct RawFrame {
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

impl RawFrame {
    /// Construct a new [`RawFrame`], enforcing the per-kind wire bounds.
    pub fn new(kind: FrameKind, payload: Vec<u8>) -> Result<Self, ConfigError> {
        validate_kind_payload_bounds(kind, payload.len())?;
        Ok(Self { kind, payload })
    }

    /// Encode this frame into `[len:u32 BE][kind:u8][payload]`.
    pub fn encode(&self) -> Result<Vec<u8>, ConfigError> {
        encode_frame(self.kind, &self.payload)
    }
}

impl fmt::Debug for RawFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawFrame")
            .field("kind", &self.kind)
            .field("payload_len", &self.payload.len())
            .field("payload", &REDACTED_TEXT)
            .finish()
    }
}

impl Drop for RawFrame {
    fn drop(&mut self) {
        zeroize_vec(&mut self.payload);
    }
}

fn validate_kind_payload_bounds(kind: FrameKind, payload_len: usize) -> Result<usize, ConfigError> {
    if payload_len == 0 {
        return Err(ConfigError::EmptyFrame);
    }
    let total_len = 1usize
        .checked_add(payload_len)
        .ok_or(ConfigError::FrameTooLarge {
            len: usize::MAX,
            max_len: kind.max_frame_len(),
        })?;
    let max_len = kind.max_frame_len();
    if total_len > max_len {
        return Err(ConfigError::FrameTooLarge {
            len: total_len,
            max_len,
        });
    }
    Ok(total_len)
}

/// Encode `[len:u32 BE][kind:u8][payload]` where `len = 1 + payload.len()`,
/// strictly enforcing per-[`FrameKind`] size limits (`<= MAX_IPC_FRAME`).
pub fn encode_frame(kind: FrameKind, payload: &[u8]) -> Result<Vec<u8>, ConfigError> {
    let total_len = validate_kind_payload_bounds(kind, payload.len())?;
    let len_u32 = u32::try_from(total_len).map_err(|_| ConfigError::FrameTooLarge {
        len: total_len,
        max_len: kind.max_frame_len(),
    })?;
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + total_len);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.push(kind as u8);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode one `[len:u32 BE][kind:u8][payload]` frame from `buf`, returning
/// `(frame, remaining_bytes)`.
pub fn decode_frame(buf: &[u8]) -> Result<(RawFrame, &[u8]), ConfigError> {
    if buf.len() < FRAME_HEADER_LEN {
        return Err(ConfigError::TruncatedHeader { actual: buf.len() });
    }
    let total_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if total_len == 0 {
        return Err(ConfigError::EmptyFrame);
    }
    if total_len > MAX_IPC_FRAME {
        return Err(ConfigError::FrameTooLarge {
            len: total_len,
            max_len: MAX_IPC_FRAME,
        });
    }
    let avail = buf.len() - FRAME_HEADER_LEN;
    if avail == 0 {
        return Err(ConfigError::TruncatedPayload {
            expected: total_len,
            actual: 0,
        });
    }
    let kind = FrameKind::from_byte(buf[FRAME_HEADER_LEN])?;
    let max_len = kind.max_frame_len();
    if total_len > max_len {
        return Err(ConfigError::FrameTooLarge {
            len: total_len,
            max_len,
        });
    }
    if total_len == 1 {
        return Err(ConfigError::EmptyFrame);
    }
    if avail < total_len {
        return Err(ConfigError::TruncatedPayload {
            expected: total_len,
            actual: avail,
        });
    }
    let payload_start = FRAME_HEADER_LEN + 1;
    let frame_end = FRAME_HEADER_LEN + total_len;
    let payload = buf[payload_start..frame_end].to_vec();
    Ok((RawFrame { kind, payload }, &buf[frame_end..]))
}

/// Decode a single complete frame from `buf`, rejecting trailing bytes.
pub fn decode_single_frame(buf: &[u8]) -> Result<RawFrame, ConfigError> {
    let (frame, rest) = decode_frame(buf)?;
    if !rest.is_empty() {
        return Err(ConfigError::TrailingBytes { extra: rest.len() });
    }
    Ok(frame)
}

/// Write a framed message synchronously to `writer`.
pub fn write_frame<W: Write>(
    writer: &mut W,
    kind: FrameKind,
    payload: &[u8],
) -> Result<(), ConfigError> {
    let mut encoded = encode_frame(kind, payload)?;
    let res = writer
        .write_all(&encoded)
        .map_err(|e| ConfigError::Io(e.to_string()));
    zeroize_vec(&mut encoded);
    res
}

/// Read a single multiplexed binary frame synchronously from `reader` using
/// chunked incremental reads (`FRAME_READ_CHUNK_SIZE = 8 KiB`) so an attacker
/// advertising `len = 1 MiB` and disconnecting immediately NEVER causes an
/// upfront 1 MiB heap allocation.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<RawFrame, ConfigError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut got_hdr = 0usize;
    while got_hdr < FRAME_HEADER_LEN {
        match reader.read(&mut header[got_hdr..]) {
            Ok(0) => return Err(ConfigError::TruncatedHeader { actual: got_hdr }),
            Ok(n) => got_hdr += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ConfigError::Io(e.to_string())),
        }
    }
    let total_len = u32::from_be_bytes(header) as usize;
    if total_len == 0 {
        return Err(ConfigError::EmptyFrame);
    }
    if total_len > MAX_IPC_FRAME {
        return Err(ConfigError::FrameTooLarge {
            len: total_len,
            max_len: MAX_IPC_FRAME,
        });
    }

    let mut kind_byte = [0u8; 1];
    loop {
        match reader.read(&mut kind_byte) {
            Ok(0) => {
                return Err(ConfigError::TruncatedPayload {
                    expected: total_len,
                    actual: 0,
                });
            }
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ConfigError::Io(e.to_string())),
        }
    }

    let kind = FrameKind::from_byte(kind_byte[0])?;
    let max_len = kind.max_frame_len();
    if total_len > max_len {
        return Err(ConfigError::FrameTooLarge {
            len: total_len,
            max_len,
        });
    }
    if total_len == 1 {
        return Err(ConfigError::EmptyFrame);
    }

    let payload_len = total_len - 1;
    let mut payload = Vec::with_capacity(payload_len.min(FRAME_READ_CHUNK_SIZE));
    let mut chunk = [0u8; FRAME_READ_CHUNK_SIZE];
    while payload.len() < payload_len {
        let want = (payload_len - payload.len()).min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => {
                let actual = 1 + payload.len();
                zeroize_vec(&mut payload);
                zeroize_slice(&mut chunk);
                return Err(ConfigError::TruncatedPayload {
                    expected: total_len,
                    actual,
                });
            }
            Ok(n) => {
                payload.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                zeroize_vec(&mut payload);
                zeroize_slice(&mut chunk);
                return Err(ConfigError::Io(e.to_string()));
            }
        }
    }
    zeroize_slice(&mut chunk);
    Ok(RawFrame { kind, payload })
}

/// Write a framed message asynchronously to `writer`.
pub async fn write_frame_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: FrameKind,
    payload: &[u8],
) -> Result<(), ConfigError> {
    let mut encoded = encode_frame(kind, payload)?;
    let res = writer
        .write_all(&encoded)
        .await
        .map_err(|e| ConfigError::Io(e.to_string()));
    zeroize_vec(&mut encoded);
    res
}

/// Write a framed message asynchronously with an explicit timeout duration.
pub async fn write_frame_async_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: FrameKind,
    payload: &[u8],
    timeout_dur: Duration,
) -> Result<(), ConfigError> {
    match tokio::time::timeout(timeout_dur, write_frame_async(writer, kind, payload)).await {
        Ok(res) => res,
        Err(_) => Err(ConfigError::Timeout("frame write")),
    }
}

/// Write a framed message asynchronously with the canonical §3.3 `1.0s` timeout.
pub async fn write_frame_async_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: FrameKind,
    payload: &[u8],
) -> Result<(), ConfigError> {
    write_frame_async_with_timeout(writer, kind, payload, FRAME_WRITE_TIMEOUT).await
}

/// Read a single multiplexed binary frame asynchronously using OOM-safe chunked
/// incremental reads (`FRAME_READ_CHUNK_SIZE = 8 KiB`).
pub async fn read_frame_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<RawFrame, ConfigError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut got_hdr = 0usize;
    while got_hdr < FRAME_HEADER_LEN {
        match reader.read(&mut header[got_hdr..]).await {
            Ok(0) => return Err(ConfigError::TruncatedHeader { actual: got_hdr }),
            Ok(n) => got_hdr += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ConfigError::Io(e.to_string())),
        }
    }
    let total_len = u32::from_be_bytes(header) as usize;
    if total_len == 0 {
        return Err(ConfigError::EmptyFrame);
    }
    if total_len > MAX_IPC_FRAME {
        return Err(ConfigError::FrameTooLarge {
            len: total_len,
            max_len: MAX_IPC_FRAME,
        });
    }

    let mut kind_byte = [0u8; 1];
    loop {
        match reader.read(&mut kind_byte).await {
            Ok(0) => {
                return Err(ConfigError::TruncatedPayload {
                    expected: total_len,
                    actual: 0,
                });
            }
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ConfigError::Io(e.to_string())),
        }
    }

    let kind = FrameKind::from_byte(kind_byte[0])?;
    let max_len = kind.max_frame_len();
    if total_len > max_len {
        return Err(ConfigError::FrameTooLarge {
            len: total_len,
            max_len,
        });
    }
    if total_len == 1 {
        return Err(ConfigError::EmptyFrame);
    }

    let payload_len = total_len - 1;
    let mut payload = Vec::with_capacity(payload_len.min(FRAME_READ_CHUNK_SIZE));
    let mut chunk = [0u8; FRAME_READ_CHUNK_SIZE];
    while payload.len() < payload_len {
        let want = (payload_len - payload.len()).min(chunk.len());
        match reader.read(&mut chunk[..want]).await {
            Ok(0) => {
                let actual = 1 + payload.len();
                zeroize_vec(&mut payload);
                zeroize_slice(&mut chunk);
                return Err(ConfigError::TruncatedPayload {
                    expected: total_len,
                    actual,
                });
            }
            Ok(n) => {
                payload.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                zeroize_vec(&mut payload);
                zeroize_slice(&mut chunk);
                return Err(ConfigError::Io(e.to_string()));
            }
        }
    }
    zeroize_slice(&mut chunk);
    Ok(RawFrame { kind, payload })
}

/// Read a framed message asynchronously with an explicit timeout duration.
pub async fn read_frame_async_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout_dur: Duration,
) -> Result<RawFrame, ConfigError> {
    match tokio::time::timeout(timeout_dur, read_frame_async(reader)).await {
        Ok(res) => res,
        Err(_) => Err(ConfigError::Timeout("frame read")),
    }
}

/// Read a framed message asynchronously with the canonical §3.3 `2.0s` timeout.
pub async fn read_frame_async_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<RawFrame, ConfigError> {
    read_frame_async_with_timeout(reader, FRAME_READ_TIMEOUT).await
}

// ---------------------------------------------------------------------------
// Typed Wire Payloads (0x01..0x20, §3.3 + gateway-rs/src/ipc.rs Aligned)
// ---------------------------------------------------------------------------

/// Helper operating mode (`external` vs `managed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperMode {
    #[serde(alias = "external_tun")]
    External,
    #[serde(alias = "builtin_app_only")]
    Managed,
}

impl HelperMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::Managed => "managed",
        }
    }
}

/// `0x01 Hello` payload (Helper → Gateway).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloPayload {
    pub protocol: u32,
    pub helper_pid: u32,
    pub mode: HelperMode,
    pub pf_baseline: [String; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_sha256: Option<String>,
}

/// `0x02 HelloAck` payload (Gateway → Helper).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloAckPayload {
    pub protocol: u32,
    pub gateway_pid: u32,
    pub gateway_port: u16,
    pub mode: HelperMode,
}

/// Managed Mihomo status snapshot embedded inside `0x03 Heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MihomoHeartbeatState {
    pub active: bool,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birth_us: Option<u64>,
    pub listener_owned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_epoch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_group: Option<String>,
    #[serde(default)]
    pub active_chain: Vec<String>,
    pub tun_disabled: bool,
    pub mode_global: bool,
    pub restart_count: u32,
}

/// `0x03 Heartbeat` payload (Helper → Gateway, every `750ms` or event-driven).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatPayload {
    pub seq: u64,
    pub checked_monotonic_ns: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub pf_ok: bool,
    pub process_count: u32,
    pub recheck_ps: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub santa: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updates: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo: Option<MihomoHeartbeatState>,
}

/// `0x10 ApplyManagedConfigBytes` metadata header JSON (`§3.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyManagedConfigMeta {
    pub version: u32,
    pub expected_digest_v2: String,
    pub expected_mode: HelperMode,
    pub request_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
}

/// Encode a complete `0x10 ApplyManagedConfigBytes` binary frame:
/// `[len:u32 BE][0x10][meta_len:u16 BE][meta_json][raw_config_bytes]`.
pub fn encode_apply_managed_config_frame(
    meta: &ApplyManagedConfigMeta,
    config_bytes: &[u8],
) -> Result<Vec<u8>, ConfigError> {
    if meta.version != IPC_PROTOCOL_VERSION {
        return Err(ConfigError::UnsupportedProtocolVersion(meta.version));
    }
    if meta.expected_mode != HelperMode::Managed {
        return Err(ConfigError::ModeMismatch {
            expected: "managed",
            actual: meta.expected_mode.as_str(),
        });
    }
    if !is_valid_sha256_hex(&meta.expected_digest_v2) {
        return Err(ConfigError::InvalidSha256Hex("expected_digest_v2"));
    }
    if let Some(ref raw_sha) = meta.expected_sha256 {
        if !is_valid_sha256_hex(raw_sha) {
            return Err(ConfigError::InvalidSha256Hex("expected_sha256"));
        }
    }
    if config_bytes.is_empty() {
        return Err(ConfigError::InvalidConfig("config payload is empty".into()));
    }
    if config_bytes.len() > MAX_MANAGED_CONFIG_BYTES {
        return Err(ConfigError::ConfigTooLarge {
            len: config_bytes.len(),
            max_len: MAX_MANAGED_CONFIG_BYTES,
        });
    }
    let meta_json =
        serde_json::to_vec(meta).map_err(|e| ConfigError::MalformedJson(e.to_string()))?;
    if meta_json.len() > MAX_CMD_FRAME {
        return Err(ConfigError::FrameTooLarge {
            len: meta_json.len(),
            max_len: MAX_CMD_FRAME,
        });
    }
    let meta_len = u16::try_from(meta_json.len())
        .map_err(|_| ConfigError::MalformedFrame("ApplyManagedConfigBytes metadata overflow"))?;
    let payload_len = 2usize
        .saturating_add(meta_json.len())
        .saturating_add(config_bytes.len());
    let mut payload = Vec::with_capacity(payload_len);
    payload.extend_from_slice(&meta_len.to_be_bytes());
    payload.extend_from_slice(&meta_json);
    payload.extend_from_slice(config_bytes);
    let encoded = encode_frame(FrameKind::ApplyManagedConfigBytes, &payload);
    zeroize_vec(&mut payload);
    encoded
}

/// Decode and independently validate the payload bytes of a
/// `0x10 ApplyManagedConfigBytes` frame (`[meta_len:u16 BE][meta_json][raw_config_bytes]`).
///
/// Unconditionally runs [`StrictJsonSeed`] on both `meta_json` and `config_bytes`,
/// checks protocol version & `expected_mode == Managed`, verifies Config Digest V2
/// (`cm-digest-v2:managed-config`) against `expected_digest_v2` (plus optional
/// `expected_sha256`), and enforces closed-world Stage-1 validation.
pub fn decode_apply_managed_config_payload(
    payload: &[u8],
) -> Result<(ApplyManagedConfigMeta, ValidatedStage1Config), ConfigError> {
    if payload.len() < 2 {
        return Err(ConfigError::MalformedFrame(
            "missing u16 metadata length for ApplyManagedConfigBytes",
        ));
    }
    let meta_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if meta_len == 0 || meta_len > MAX_CMD_FRAME {
        return Err(ConfigError::MalformedFrame(
            "invalid metadata length for ApplyManagedConfigBytes",
        ));
    }
    let meta_end = 2usize.saturating_add(meta_len);
    if payload.len() < meta_end {
        return Err(ConfigError::TruncatedPayload {
            expected: meta_end,
            actual: payload.len(),
        });
    }
    let meta_slice = &payload[2..meta_end];
    let meta: ApplyManagedConfigMeta = parse_strict_json_typed(meta_slice, MAX_CMD_FRAME)?;
    if meta.version != IPC_PROTOCOL_VERSION {
        return Err(ConfigError::UnsupportedProtocolVersion(meta.version));
    }
    if meta.expected_mode != HelperMode::Managed {
        return Err(ConfigError::ModeMismatch {
            expected: "managed",
            actual: meta.expected_mode.as_str(),
        });
    }
    let config_slice = &payload[meta_end..];
    if config_slice.is_empty() {
        return Err(ConfigError::InvalidConfig("config payload is empty".into()));
    }
    if config_slice.len() > MAX_MANAGED_CONFIG_BYTES {
        return Err(ConfigError::ConfigTooLarge {
            len: config_slice.len(),
            max_len: MAX_MANAGED_CONFIG_BYTES,
        });
    }
    if let Some(ref expected_raw_sha) = meta.expected_sha256 {
        if !is_valid_sha256_hex(expected_raw_sha) {
            return Err(ConfigError::InvalidSha256Hex("expected_sha256"));
        }
        let actual_raw = sha256_hex(config_slice);
        if !ct_eq_slices(actual_raw.as_bytes(), expected_raw_sha.as_bytes()) {
            return Err(ConfigError::DigestMismatch);
        }
    }
    let validated = validate_stage1_config_bytes(config_slice, &meta.expected_digest_v2)?;
    Ok((meta, validated))
}

/// `0x11 StopManagedCore` payload (Gateway → Helper).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopManagedCorePayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub request_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `0x12 GetConfigs` payload (Gateway → Helper).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetConfigsPayload {
    pub req_id: u64,
}

/// `0x13 GetProxies` payload (Gateway → Helper).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetProxiesPayload {
    pub req_id: u64,
}

/// `0x14 ProxySelect` payload (Gateway → Helper).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxySelectPayload {
    pub req_id: u64,
    pub group: String,
    pub member: String,
}

/// `0x15 DelayProbe` payload (Gateway → Helper).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelayProbePayload {
    pub req_id: u64,
    pub proxy: String,
    pub url: String,
    pub timeout_ms: u32,
}

impl DelayProbePayload {
    /// Validate delay probe bounds per §3.3 (`proxy` in allowlisted leaves,
    /// `url` in `ALLOWED_TEST_URLS`, `timeout_ms` in `500..=5000`).
    pub fn validate(&self, allowed_leaves: &BTreeSet<String>) -> Result<(), ConfigError> {
        if !allowed_leaves.contains(&self.proxy) {
            return Err(ConfigError::InvalidConfig(
                "DelayProbe target proxy is not an allowlisted leaf node".into(),
            ));
        }
        if !ALLOWED_TEST_URLS.contains(&self.url.as_str()) {
            return Err(ConfigError::InvalidConfig(
                "DelayProbe URL is not in ALLOWED_TEST_URLS".into(),
            ));
        }
        if !(500..=5000).contains(&self.timeout_ms) {
            return Err(ConfigError::InvalidConfig(
                "DelayProbe timeout_ms must be in 500..=5000".into(),
            ));
        }
        Ok(())
    }
}

/// `0x16 Shutdown` payload (Gateway → Helper).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShutdownPayload {
    pub req_id: u64,
}

/// `0x17 QueryAuditSample` payload (Gateway → Helper).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryAuditSamplePayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub request_id: u64,
}

/// `0x18 VerifyFirewallBaseline` payload (Gateway → Helper).
///
/// Supports both M3 §3.3 (`{request_id, app_port, expected_mode}`) and M1
/// `gateway-rs/src/ipc.rs` (`{action, request_id, expected_parent_sha256, expected_anchor_sha256}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyFirewallBaselinePayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub request_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_mode: Option<HelperMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_parent_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_anchor_sha256: Option<String>,
}

/// `0x20 Response` JSON envelope (Helper → Gateway).
///
/// Redacts `data` in [`fmt::Debug`] so `ApplyManagedConfigBytes` replies
/// carrying `proxy_auth` credentials can never leak into logs.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcResponsePayload {
    pub req_id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl fmt::Debug for RpcResponsePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcResponsePayload")
            .field("req_id", &self.req_id)
            .field("ok", &self.ok)
            .field("data", &self.data.as_ref().map(|_| REDACTED_TEXT))
            .field("error_code", &self.error_code)
            .field("message", &self.message)
            .finish()
    }
}

/// High-level typed RPC message decoded from a [`RawFrame`] across all tags
/// `0x01..0x20` (`docs/M-1-ARCHITECTURE-DECISIONS.md` §3.3).
#[derive(Debug, Clone)]
pub enum HelperMessage {
    Hello(HelloPayload),
    HelloAck(HelloAckPayload),
    Heartbeat(HeartbeatPayload),
    ApplyManagedConfigBytes {
        meta: ApplyManagedConfigMeta,
        config: ValidatedStage1Config,
    },
    StopManagedCore(StopManagedCorePayload),
    GetConfigs(GetConfigsPayload),
    GetProxies(GetProxiesPayload),
    ProxySelect(ProxySelectPayload),
    DelayProbe(DelayProbePayload),
    Shutdown(ShutdownPayload),
    QueryAuditSample(QueryAuditSamplePayload),
    VerifyFirewallBaseline(VerifyFirewallBaselinePayload),
    Response(RpcResponsePayload),
}

impl HelperMessage {
    /// Corresponding wire [`FrameKind`] tag for this message.
    pub const fn frame_kind(&self) -> FrameKind {
        match self {
            Self::Hello(_) => FrameKind::Hello,
            Self::HelloAck(_) => FrameKind::HelloAck,
            Self::Heartbeat(_) => FrameKind::Heartbeat,
            Self::ApplyManagedConfigBytes { .. } => FrameKind::ApplyManagedConfigBytes,
            Self::StopManagedCore(_) => FrameKind::StopManagedCore,
            Self::GetConfigs(_) => FrameKind::GetConfigs,
            Self::GetProxies(_) => FrameKind::GetProxies,
            Self::ProxySelect(_) => FrameKind::ProxySelect,
            Self::DelayProbe(_) => FrameKind::DelayProbe,
            Self::Shutdown(_) => FrameKind::Shutdown,
            Self::QueryAuditSample(_) => FrameKind::QueryAuditSample,
            Self::VerifyFirewallBaseline(_) => FrameKind::VerifyFirewallBaseline,
            Self::Response(_) => FrameKind::Response,
        }
    }

    /// Encode any JSON-bodied [`HelperMessage`] variant (all tags except
    /// `ApplyManagedConfigBytes`, which uses [`encode_apply_managed_config_frame`])
    /// into a framed wire buffer.
    pub fn encode_json_frame(&self) -> Result<Vec<u8>, ConfigError> {
        let kind = self.frame_kind();
        let mut json = match self {
            Self::Hello(p) => serde_json::to_vec(p),
            Self::HelloAck(p) => serde_json::to_vec(p),
            Self::Heartbeat(p) => serde_json::to_vec(p),
            Self::StopManagedCore(p) => serde_json::to_vec(p),
            Self::GetConfigs(p) => serde_json::to_vec(p),
            Self::GetProxies(p) => serde_json::to_vec(p),
            Self::ProxySelect(p) => serde_json::to_vec(p),
            Self::DelayProbe(p) => serde_json::to_vec(p),
            Self::Shutdown(p) => serde_json::to_vec(p),
            Self::QueryAuditSample(p) => serde_json::to_vec(p),
            Self::VerifyFirewallBaseline(p) => serde_json::to_vec(p),
            Self::Response(p) => serde_json::to_vec(p),
            Self::ApplyManagedConfigBytes { .. } => {
                return Err(ConfigError::MalformedFrame(
                    "use encode_apply_managed_config_frame for ApplyManagedConfigBytes",
                ));
            }
        }
        .map_err(|e| ConfigError::MalformedJson(e.to_string()))?;
        let res = encode_frame(kind, &json);
        zeroize_vec(&mut json);
        res
    }

    /// Decode and strictly validate any [`RawFrame`] (`0x01..0x20`) into a typed
    /// [`HelperMessage`].
    pub fn decode_raw_frame(frame: &RawFrame) -> Result<Self, ConfigError> {
        let max_payload = frame.kind.max_payload_len();
        match frame.kind {
            FrameKind::Hello => {
                let p: HelloPayload = parse_strict_json_typed(&frame.payload, max_payload)?;
                if p.protocol != IPC_PROTOCOL_VERSION {
                    return Err(ConfigError::UnsupportedProtocolVersion(p.protocol));
                }
                for h in &p.pf_baseline {
                    if !is_valid_sha256_hex(h) {
                        return Err(ConfigError::InvalidSha256Hex("pf_baseline"));
                    }
                }
                if let Some(ref mh) = p.mihomo_sha256 {
                    if !is_valid_sha256_hex(mh) {
                        return Err(ConfigError::InvalidSha256Hex("mihomo_sha256"));
                    }
                }
                Ok(Self::Hello(p))
            }
            FrameKind::HelloAck => {
                let p: HelloAckPayload = parse_strict_json_typed(&frame.payload, max_payload)?;
                if p.protocol != IPC_PROTOCOL_VERSION {
                    return Err(ConfigError::UnsupportedProtocolVersion(p.protocol));
                }
                if p.gateway_pid == 0 || p.gateway_port == 0 {
                    return Err(ConfigError::MalformedFrame(
                        "HelloAck gateway_pid and gateway_port must be non-zero",
                    ));
                }
                Ok(Self::HelloAck(p))
            }
            FrameKind::Heartbeat => {
                let p: HeartbeatPayload = parse_strict_json_typed(&frame.payload, max_payload)?;
                Ok(Self::Heartbeat(p))
            }
            FrameKind::ApplyManagedConfigBytes => {
                let (meta, config) = decode_apply_managed_config_payload(&frame.payload)?;
                Ok(Self::ApplyManagedConfigBytes { meta, config })
            }
            FrameKind::StopManagedCore => {
                let p: StopManagedCorePayload =
                    parse_strict_json_typed(&frame.payload, max_payload)?;
                if let Some(ref action) = p.action {
                    if action != "stop_managed_core" {
                        return Err(ConfigError::FrameKindMismatch {
                            expected: FrameKind::StopManagedCore as u8,
                            actual: 0,
                        });
                    }
                }
                Ok(Self::StopManagedCore(p))
            }
            FrameKind::GetConfigs => {
                let p: GetConfigsPayload = parse_strict_json_typed(&frame.payload, max_payload)?;
                Ok(Self::GetConfigs(p))
            }
            FrameKind::GetProxies => {
                let p: GetProxiesPayload = parse_strict_json_typed(&frame.payload, max_payload)?;
                Ok(Self::GetProxies(p))
            }
            FrameKind::ProxySelect => {
                let p: ProxySelectPayload = parse_strict_json_typed(&frame.payload, max_payload)?;
                validate_safe_name(&p.group, "ProxySelect group")?;
                validate_safe_name(&p.member, "ProxySelect member")?;
                Ok(Self::ProxySelect(p))
            }
            FrameKind::DelayProbe => {
                let p: DelayProbePayload = parse_strict_json_typed(&frame.payload, max_payload)?;
                validate_safe_name(&p.proxy, "DelayProbe proxy")?;
                Ok(Self::DelayProbe(p))
            }
            FrameKind::Shutdown => {
                let p: ShutdownPayload = parse_strict_json_typed(&frame.payload, max_payload)?;
                Ok(Self::Shutdown(p))
            }
            FrameKind::QueryAuditSample => {
                let p: QueryAuditSamplePayload =
                    parse_strict_json_typed(&frame.payload, max_payload)?;
                if let Some(ref action) = p.action {
                    if action != "query_audit_sample" {
                        return Err(ConfigError::FrameKindMismatch {
                            expected: FrameKind::QueryAuditSample as u8,
                            actual: 0,
                        });
                    }
                }
                Ok(Self::QueryAuditSample(p))
            }
            FrameKind::VerifyFirewallBaseline => {
                let p: VerifyFirewallBaselinePayload =
                    parse_strict_json_typed(&frame.payload, max_payload)?;
                if let Some(ref action) = p.action {
                    if action != "verify_firewall_baseline" {
                        return Err(ConfigError::FrameKindMismatch {
                            expected: FrameKind::VerifyFirewallBaseline as u8,
                            actual: 0,
                        });
                    }
                }
                let has_hashes =
                    p.expected_parent_sha256.is_some() || p.expected_anchor_sha256.is_some();
                let has_mode_port = p.app_port.is_some() || p.expected_mode.is_some();
                if !has_hashes && !has_mode_port {
                    return Err(ConfigError::MalformedFrame(
                        "VerifyFirewallBaseline must supply baseline hashes or (app_port, expected_mode)",
                    ));
                }
                if has_hashes {
                    let parent = p.expected_parent_sha256.as_deref().ok_or(
                        ConfigError::MalformedFrame("missing expected_parent_sha256"),
                    )?;
                    let anchor = p.expected_anchor_sha256.as_deref().ok_or(
                        ConfigError::MalformedFrame("missing expected_anchor_sha256"),
                    )?;
                    if !is_valid_sha256_hex(parent) {
                        return Err(ConfigError::InvalidSha256Hex("expected_parent_sha256"));
                    }
                    if !is_valid_sha256_hex(anchor) {
                        return Err(ConfigError::InvalidSha256Hex("expected_anchor_sha256"));
                    }
                }
                if has_mode_port {
                    if p.app_port.unwrap_or(0) == 0 || p.expected_mode.is_none() {
                        return Err(ConfigError::MalformedFrame(
                            "VerifyFirewallBaseline requires non-zero app_port and expected_mode",
                        ));
                    }
                }
                Ok(Self::VerifyFirewallBaseline(p))
            }
            FrameKind::Response => {
                let p: RpcResponsePayload = parse_strict_json_typed(&frame.payload, max_payload)?;
                Ok(Self::Response(p))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_stage1_value() -> Value {
        serde_json::json!({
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
                "nameserver": [
                    "https://1.1.1.1/dns-query#GLOBAL",
                    "https://1.0.0.1/dns-query#GLOBAL"
                ],
                "proxy-server-nameserver": [
                    "https://1.1.1.1/dns-query",
                    "https://1.0.0.1/dns-query"
                ],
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
            "rules": []
        })
    }

    fn sample_ip_only_stage1_value() -> Value {
        let mut val = sample_stage1_value();
        let obj = val.as_object_mut().unwrap();
        obj["proxies"] = serde_json::json!([
            {
                "name": "Tokyo-IP",
                "type": "vless",
                "server": "93.184.216.34",
                "port": 443,
                "uuid": "550e8400-e29b-41d4-a716-446655440000",
                "tls": true,
                "network": "tcp",
                "servername": "cdn.example.com",
                "udp": false,
                "skip-cert-verify": false
            }
        ]);
        obj["proxy-groups"] = serde_json::json!([
            {
                "name": "ClaudeEntry",
                "type": "select",
                "proxies": ["Tokyo-IP"]
            }
        ]);
        obj["dns"]["proxy-server-nameserver"] = serde_json::json!(["tcp://127.0.0.1:1"]);
        val
    }

    fn serialize_and_digest(val: &Value) -> (Vec<u8>, String) {
        let bytes = canonical_json_bytes(val).unwrap();
        let digest = compute_managed_config_digest_v2(val).unwrap();
        (bytes, digest)
    }

    fn mutate_and_rehash(f: impl FnOnce(&mut Map<String, Value>)) -> (Vec<u8>, String) {
        let mut val = sample_stage1_value();
        f(val.as_object_mut().unwrap());
        let bytes = serde_json::to_vec(&val).unwrap();
        let digest = compute_managed_config_digest_v2(&val).unwrap_or_else(|_| "0".repeat(64));
        (bytes, digest)
    }

    // -----------------------------------------------------------------------
    // 1. StrictJsonSeed Bounds, Duplicate Keys, Depth, Nodes, Bytes, NUL
    // -----------------------------------------------------------------------

    #[test]
    fn strict_json_rejects_duplicate_keys_at_every_nesting_level() {
        // Top-level duplicate
        let top = br#"{"a":1,"a":2}"#;
        assert_eq!(
            parse_strict_json_bytes(top),
            Err(ConfigError::DuplicateJsonKey("a".into()))
        );

        // Nested object duplicate (parser-differential smuggling attack)
        let nested = br#"{"tun":{"enable":false,"enable":true}}"#;
        assert_eq!(
            parse_strict_json_bytes(nested),
            Err(ConfigError::DuplicateJsonKey("enable".into()))
        );

        // Deeply nested inside array of objects
        let deep = br#"{"proxies":[{"reality-opts":{"public-key":"A","public-key":"B"}}]}"#;
        assert_eq!(
            parse_strict_json_bytes(deep),
            Err(ConfigError::DuplicateJsonKey("public-key".into()))
        );
    }

    #[test]
    fn strict_json_enforces_exact_depth_16_limit() {
        // Depth 16 (16 nested arrays around scalar 1) -> ALLOWED
        let ok_16 = format!("{}1{}", "[".repeat(16), "]".repeat(16));
        assert!(parse_strict_json_bytes(ok_16.as_bytes()).is_ok());

        // Depth 17 -> REJECTED
        let bad_17 = format!("{}1{}", "[".repeat(17), "]".repeat(17));
        assert_eq!(
            parse_strict_json_bytes(bad_17.as_bytes()),
            Err(ConfigError::JsonDepthExceeded { max_depth: 16 })
        );

        // Nested objects depth 16 vs 17
        let mut ok_obj = "1".to_string();
        for _ in 0..16 {
            ok_obj = format!("{{\"k\":{ok_obj}}}");
        }
        assert!(parse_strict_json_bytes(ok_obj.as_bytes()).is_ok());

        let bad_obj = format!("{{\"k\":{ok_obj}}}");
        assert_eq!(
            parse_strict_json_bytes(bad_obj.as_bytes()),
            Err(ConfigError::JsonDepthExceeded { max_depth: 16 })
        );
    }

    #[test]
    fn strict_json_enforces_node_count_expanded_bytes_config_size_and_nul() {
        // Total nodes > 65,536 within 512 KiB input (`[0,0,...]` -> 65,537 nodes = 1 + 65,536)
        let mut many_nodes = String::with_capacity(140_000);
        many_nodes.push('[');
        for i in 0..65_536 {
            if i > 0 {
                many_nodes.push(',');
            }
            many_nodes.push('0');
        }
        many_nodes.push(']');
        assert!(many_nodes.len() <= MAX_MANAGED_CONFIG_BYTES);
        assert_eq!(
            parse_strict_json_bytes(many_nodes.as_bytes()),
            Err(ConfigError::JsonNodeLimitExceeded {
                max_nodes: MAX_CONFIG_JSON_NODES,
            })
        );

        // Expanded bytes > 4 MiB (verified with StrictJsonSeed directly on >4 MiB string)
        let huge_str = format!("\"{}\"", "a".repeat(MAX_CONFIG_EXPANDED_BYTES + 1));
        let mut limits = StrictJsonLimits::managed_config();
        limits.max_input_bytes = huge_str.len() + 16;
        assert_eq!(
            parse_strict_json_bytes_with_limits(huge_str.as_bytes(), limits),
            Err(ConfigError::JsonExpandedBytesExceeded {
                max_bytes: MAX_CONFIG_EXPANDED_BYTES,
            })
        );

        // Config bytes > 512 KiB
        let oversize = vec![b' '; MAX_MANAGED_CONFIG_BYTES + 1];
        assert_eq!(
            parse_strict_json_bytes(&oversize),
            Err(ConfigError::ConfigTooLarge {
                len: MAX_MANAGED_CONFIG_BYTES + 1,
                max_len: MAX_MANAGED_CONFIG_BYTES,
            })
        );

        // Raw embedded NUL byte
        assert_eq!(
            parse_strict_json_bytes(b"{\"a\":\"b\0c\"}"),
            Err(ConfigError::EmbeddedNul)
        );

        // JSON-escaped \u0000 NUL inside string value AND object key
        assert_eq!(
            parse_strict_json_bytes(br#"{"a":"b\u0000c"}"#),
            Err(ConfigError::EmbeddedNul)
        );
        assert_eq!(
            parse_strict_json_bytes(br#"{"a\u0000b":1}"#),
            Err(ConfigError::EmbeddedNul)
        );

        // UTF-8 BOM & trailing bytes & YAML merge key '<<'
        assert_eq!(
            parse_strict_json_bytes(&[0xEF, 0xBB, 0xBF, b'{', b'}']),
            Err(ConfigError::ByteOrderMarkForbidden)
        );
        assert!(matches!(
            parse_strict_json_bytes(br#"{}{}"#),
            Err(ConfigError::MalformedJson(_))
        ));
        assert!(matches!(
            parse_strict_json_bytes(br#"{"<<":{"a":1}}"#),
            Err(ConfigError::ForbiddenJsonKey(_))
        ));
    }

    // -----------------------------------------------------------------------
    // 2. Config Digest V2 Exact Match & Invariance / Tamper Sensitivity
    // -----------------------------------------------------------------------

    #[test]
    fn digest_v2_matches_exact_canonical_domain_separated_formula() {
        let val = sample_stage1_value();
        let (bytes, digest) = serialize_and_digest(&val);
        assert!(is_valid_sha256_hex(&digest));

        // Validated cleanly against matching expected_digest_v2
        let validated = validate_stage1_config_bytes(&bytes, &digest).unwrap();
        assert_eq!(validated.digest_v2(), digest);
        assert_eq!(validated.entry_group(), "ClaudeEntry");
        assert_eq!(validated.listener_port(), MANAGED_UPSTREAM_PORT);
        assert_eq!(validated.proxy_count(), 2);
        assert_eq!(validated.group_count(), 2);
        assert!(!validated.all_servers_are_ip());
        assert_eq!(
            validated.bootstrap_tier(),
            BootstrapDnsTier::ExplicitBootstrapDns
        );
        assert!(validated.is_valid_select_target("ClaudeEntry", "Tokyo-01"));
        assert!(!validated.is_valid_select_target("GLOBAL", "ClaudeEntry"));
        assert!(!validated.is_valid_select_target("ClaudeAuto", "Tokyo-01"));

        // Debug view must redact secrets
        let dbg = format!("{validated:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!dbg.contains("example-trojan-password-not-real"));

        // Key reordering (nested + top-level) AND proxy declaration permutation produce IDENTICAL Digest V2!
        let mut reordered = sample_stage1_value();
        let proxies = reordered["proxies"].as_array_mut().unwrap();
        proxies.reverse();
        let reordered_bytes = serde_json::to_vec_pretty(&reordered).unwrap();
        let validated_reordered = validate_stage1_config_bytes(&reordered_bytes, &digest).unwrap();
        assert_eq!(validated_reordered.digest_v2(), digest);

        // Changing fallback member order MUST flip Digest V2
        let mut swapped_priority = sample_stage1_value();
        swapped_priority["proxy-groups"][0]["proxies"] =
            serde_json::json!(["Singapore-02", "Tokyo-01"]);
        let swapped_bytes = canonical_json_bytes(&swapped_priority).unwrap();
        assert_eq!(
            validate_stage1_config_bytes(&swapped_bytes, &digest).unwrap_err(),
            ConfigError::DigestMismatch
        );

        // Flipping 1 hex char in expected_digest_v2 -> DigestMismatch
        let mut bad_digest = digest.clone();
        let last = if bad_digest.ends_with('0') { '1' } else { '0' };
        bad_digest.pop();
        bad_digest.push(last);
        assert_eq!(
            validate_stage1_config_bytes(&bytes, &bad_digest).unwrap_err(),
            ConfigError::DigestMismatch
        );

        // Non-hex or uppercase digest rejected fail-closed
        assert_eq!(
            validate_stage1_config_bytes(&bytes, &digest.to_uppercase()).unwrap_err(),
            ConfigError::InvalidSha256Hex("expected_digest_v2")
        );
    }

    #[test]
    fn tier1_ip_only_zero_bootstrap_dns_accepted_and_rejected_for_domain_nodes() {
        let ip_only = sample_ip_only_stage1_value();
        let (bytes, digest) = serialize_and_digest(&ip_only);
        let validated = validate_stage1_config_bytes(&bytes, &digest).unwrap();
        assert!(validated.all_servers_are_ip());
        assert_eq!(
            validated.bootstrap_tier(),
            BootstrapDnsTier::IpOnlyZeroBootstrapDns
        );

        // Tier 1 trap MUST be rejected if ANY proxy server is a domain
        let (bad_bytes, bad_digest) = mutate_and_rehash(|m| {
            m["dns"]["proxy-server-nameserver"] = serde_json::json!(["tcp://127.0.0.1:1"]);
        });
        assert!(matches!(
            validate_stage1_config_bytes(&bad_bytes, &bad_digest),
            Err(ConfigError::InvalidConfig(_))
        ));
    }

    // -----------------------------------------------------------------------
    // 3. Independent Closed-World Tamper Rejections (Even With Recomputed Digest!)
    // -----------------------------------------------------------------------

    #[test]
    fn closed_world_validation_rejects_all_forbidden_directives_and_injections() {
        let forbidden_mutations: Vec<(&str, Box<dyn FnOnce(&mut Map<String, Value>)>)> = vec![
            (
                "tun.enable=true",
                Box::new(|m| {
                    m["tun"]["enable"] = Value::Bool(true);
                }),
            ),
            (
                "tun.auto-route=true",
                Box::new(|m| {
                    m["tun"]["auto-route"] = Value::Bool(true);
                }),
            ),
            (
                "allow-lan=true",
                Box::new(|m| {
                    m["allow-lan"] = Value::Bool(true);
                }),
            ),
            (
                "external-controller",
                Box::new(|m| {
                    m.insert("external-controller".into(), serde_json::json!("127.0.0.1:9090"));
                }),
            ),
            (
                "external-controller-unix",
                Box::new(|m| {
                    m.insert(
                        "external-controller-unix".into(),
                        serde_json::json!("/tmp/evil.sock"),
                    );
                }),
            ),
            (
                "external-controller-tls",
                Box::new(|m| {
                    m.insert(
                        "external-controller-tls".into(),
                        serde_json::json!("127.0.0.1:9443"),
                    );
                }),
            ),
            (
                "script",
                Box::new(|m| {
                    m.insert("script".into(), serde_json::json!({"code": "evil"}));
                }),
            ),
            (
                "proxy-providers",
                Box::new(|m| {
                    m.insert(
                        "proxy-providers".into(),
                        serde_json::json!({"p": {"type": "http", "url": "https://example.com"}}),
                    );
                }),
            ),
            (
                "rule-providers",
                Box::new(|m| {
                    m.insert(
                        "rule-providers".into(),
                        serde_json::json!({"r": {"type": "file", "path": "/etc/passwd"}}),
                    );
                }),
            ),
            (
                "caller-injected authentication",
                Box::new(|m| {
                    m.insert("authentication".into(), serde_json::json!(["user:pass"]));
                }),
            ),
            (
                "caller-injected skip-auth-prefixes",
                Box::new(|m| {
                    m.insert(
                        "skip-auth-prefixes".into(),
                        serde_json::json!(["127.0.0.1/32"]),
                    );
                }),
            ),
            (
                "caller-injected listeners[0].users",
                Box::new(|m| {
                    m["listeners"][0]["users"] =
                        serde_json::json!([{"username": "u", "password": "p"}]);
                }),
            ),
            (
                "skip-cert-verify=true",
                Box::new(|m| {
                    m["proxies"][0]["skip-cert-verify"] = Value::Bool(true);
                }),
            ),
            (
                "skip-cert-verify omitted",
                Box::new(|m| {
                    m["proxies"][0].as_object_mut().unwrap().remove("skip-cert-verify");
                }),
            ),
            (
                "DIRECT in proxy-groups",
                Box::new(|m| {
                    m["proxy-groups"][1]["proxies"] = serde_json::json!(["Tokyo-01", "DIRECT"]);
                }),
            ),
            (
                "GLOBAL group injected in Stage-1",
                Box::new(|m| {
                    m["proxy-groups"].as_array_mut().unwrap().push(serde_json::json!({
                        "name": "GLOBAL",
                        "type": "select",
                        "proxies": ["ClaudeEntry"]
                    }));
                }),
            ),
            (
                "non-loopback listener",
                Box::new(|m| {
                    m["listeners"][0]["listen"] = serde_json::json!("0.0.0.0");
                }),
            ),
            (
                "wrong listener port",
                Box::new(|m| {
                    m["listeners"][0]["port"] = serde_json::json!(7893);
                }),
            ),
            (
                "dns.enable=false",
                Box::new(|m| {
                    m["dns"]["enable"] = Value::Bool(false);
                }),
            ),
            (
                "dns missing entirely",
                Box::new(|m| {
                    m.remove("dns");
                }),
            ),
            (
                "dns.nameserver missing #GLOBAL tag",
                Box::new(|m| {
                    m["dns"]["nameserver"] = serde_json::json!(["https://1.1.1.1/dns-query"]);
                }),
            ),
            (
                "unapproved bootstrap DNS: system",
                Box::new(|m| {
                    m["dns"]["proxy-server-nameserver"] = serde_json::json!(["system"]);
                }),
            ),
            (
                "unapproved bootstrap DNS: domain DoH",
                Box::new(|m| {
                    m["dns"]["proxy-server-nameserver"] =
                        serde_json::json!(["https://dns.google/dns-query"]);
                }),
            ),
            (
                "unapproved bootstrap DNS: bare IP plaintext UDP/53",
                Box::new(|m| {
                    m["dns"]["proxy-server-nameserver"] = serde_json::json!(["1.1.1.1"]);
                }),
            ),
            (
                "unapproved bootstrap DNS: private IP DoH",
                Box::new(|m| {
                    m["dns"]["proxy-server-nameserver"] =
                        serde_json::json!(["https://192.168.1.1/dns-query"]);
                }),
            ),
            (
                "unapproved bootstrap DNS: Fake-IP range",
                Box::new(|m| {
                    m["dns"]["proxy-server-nameserver"] =
                        serde_json::json!(["https://198.18.0.1/dns-query"]);
                }),
            ),
            (
                "unapproved bootstrap DNS: empty list",
                Box::new(|m| {
                    m["dns"]["proxy-server-nameserver"] = serde_json::json!([]);
                }),
            ),
            (
                "dns.listen injected",
                Box::new(|m| {
                    m["dns"]["listen"] = serde_json::json!("127.0.0.1:1053");
                }),
            ),
            (
                "proxy server private IP",
                Box::new(|m| {
                    m["proxies"][0]["server"] = serde_json::json!("127.0.0.1");
                }),
            ),
            (
                "unsupported proxy type ss",
                Box::new(|m| {
                    m["proxies"][0]["type"] = serde_json::json!("ss");
                }),
            ),
            (
                "arbitrary rule injection",
                Box::new(|m| {
                    m["rules"] = serde_json::json!(["DOMAIN,example.com,DIRECT"]);
                }),
            ),
        ];

        for (label, mutate) in forbidden_mutations {
            let (bytes, digest) = mutate_and_rehash(mutate);
            let res = validate_stage1_config_bytes(&bytes, &digest);
            assert!(
                matches!(res, Err(ConfigError::InvalidConfig(_))),
                "expected InvalidConfig for `{label}`, got {res:?}"
            );
        }
    }

    #[test]
    fn closed_world_validation_rejects_group_cycles_and_dag_depth_gt_4() {
        // Direct 2-group cycle: G1 -> G2 -> G1
        let (cyc_bytes, cyc_digest) = mutate_and_rehash(|m| {
            m["proxy-groups"] = serde_json::json!([
                {"name": "ClaudeEntry", "type": "select", "proxies": ["G2"]},
                {"name": "G2", "type": "select", "proxies": ["ClaudeEntry"]}
            ]);
        });
        assert!(matches!(
            validate_stage1_config_bytes(&cyc_bytes, &cyc_digest),
            Err(ConfigError::InvalidConfig(msg)) if msg.contains("cycle")
        ));

        // Unreachable cycle alongside valid entry group
        let (unreach_bytes, unreach_digest) = mutate_and_rehash(|m| {
            m["proxy-groups"] = serde_json::json!([
                {"name": "ClaudeEntry", "type": "select", "proxies": ["Tokyo-01"]},
                {"name": "GhostA", "type": "select", "proxies": ["GhostB"]},
                {"name": "GhostB", "type": "select", "proxies": ["GhostA"]}
            ]);
        });
        assert!(matches!(
            validate_stage1_config_bytes(&unreach_bytes, &unreach_digest),
            Err(ConfigError::InvalidConfig(msg)) if msg.contains("cycle")
        ));

        // Exact depth 4 (G1 -> G2 -> G3 -> Leaf) -> ALLOWED
        let (ok4_bytes, ok4_digest) = mutate_and_rehash(|m| {
            m["proxy-groups"] = serde_json::json!([
                {"name": "ClaudeEntry", "type": "select", "proxies": ["G2"]},
                {"name": "G2", "type": "select", "proxies": ["G3"]},
                {
                    "name": "G3",
                    "type": "fallback",
                    "proxies": ["Tokyo-01", "Singapore-02"],
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": 300,
                    "timeout": 3500,
                    "lazy": true
                }
            ]);
        });
        assert!(validate_stage1_config_bytes(&ok4_bytes, &ok4_digest).is_ok());

        // Depth 5 (G1 -> G2 -> G3 -> G4 -> Leaf) -> REJECTED
        let (bad5_bytes, bad5_digest) = mutate_and_rehash(|m| {
            m["proxy-groups"] = serde_json::json!([
                {"name": "ClaudeEntry", "type": "select", "proxies": ["G2"]},
                {"name": "G2", "type": "select", "proxies": ["G3"]},
                {"name": "G3", "type": "select", "proxies": ["G4"]},
                {
                    "name": "G4",
                    "type": "fallback",
                    "proxies": ["Tokyo-01", "Singapore-02"],
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": 300,
                    "timeout": 3500,
                    "lazy": true
                }
            ]);
        });
        assert!(matches!(
            validate_stage1_config_bytes(&bad5_bytes, &bad5_digest),
            Err(ConfigError::InvalidConfig(msg)) if msg.contains("max depth 4")
        ));
    }

    // -----------------------------------------------------------------------
    // 4. Stage-2 Runtime Config Synthesizer & CSPRNG Credentials
    // -----------------------------------------------------------------------

    #[test]
    fn csprng_proxy_credentials_are_128bit_user_256bit_pass_and_redacted() {
        let c1 = ProxyCredentials::generate().unwrap();
        let c2 = ProxyCredentials::generate().unwrap();

        assert_eq!(c1.username().len(), 32);
        assert_eq!(c1.password().len(), 64);
        assert!(c1
            .username()
            .expose_str()
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(is_valid_sha256_hex(c1.password().expose_str()));
        assert_ne!(c1, c2);

        // Redaction checks
        assert_eq!(format!("{c1}"), "[REDACTED]");
        assert_eq!(format!("{c1:?}"), "[REDACTED]");
        assert_eq!(format!("{}", c1.username()), "[REDACTED]");
        assert_eq!(format!("{:?}", c1.password()), "[REDACTED]");
        let fp = c1.fingerprint_sha256();
        assert!(is_valid_sha256_hex(&fp));
        assert!(!fp.contains(c1.username().expose_str()));
        assert!(!fp.contains(c1.password().expose_str()));
    }

    #[test]
    fn stage2_synthesizer_injects_exact_security_fields_and_is_deterministic() {
        let stage1_val = sample_stage1_value();
        let (stage1_bytes, digest_v2) = serialize_and_digest(&stage1_val);
        let validated = validate_stage1_config_bytes(&stage1_bytes, &digest_v2).unwrap();

        let work_sock = "/private/var/run/clash-monitor-501/work/core.sock";
        assert!(validate_production_work_sock_path(work_sock, 501).is_ok());
        assert!(validate_production_work_sock_path(work_sock, 502).is_err());

        let user = SessionSecret::from_str_checked("0123456789abcdef0123456789abcdef").unwrap();
        let pass = SessionSecret::from_str_checked(
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
        )
        .unwrap();

        let synth1 = synthesize_runtime_config(&validated, work_sock, &user, &pass).unwrap();
        let synth2 = synthesize_runtime_config(&validated, work_sock, &user, &pass).unwrap();

        // Deterministic canonical byte output!
        assert_eq!(synth1.as_bytes(), synth2.as_bytes());
        assert_eq!(synth1.runtime_sha256(), synth2.runtime_sha256());
        assert_eq!(synth1.stage1_digest_v2(), digest_v2);
        assert_eq!(synth1.entry_group(), "ClaudeEntry");
        assert_eq!(synth1.listener_port(), MANAGED_UPSTREAM_PORT);

        // Redacted Debug on SynthesizedRuntimeConfig
        let synth_dbg = format!("{synth1:?}");
        assert!(synth_dbg.contains("[REDACTED]"));
        assert!(!synth_dbg.contains(user.expose_str()));
        assert!(!synth_dbg.contains(pass.expose_str()));
        assert!(!synth_dbg.contains("550e8400-e29b-41d4-a716-446655440000"));

        // Parse synthesized output via StrictJsonSeed (proves zero duplicate keys!)
        let parsed = parse_strict_json_bytes(synth1.as_bytes()).unwrap();
        assert_eq!(parsed["external-controller"], serde_json::json!(""));
        assert_eq!(parsed["external-controller-unix"], serde_json::json!(work_sock));
        assert_eq!(parsed["skip-auth-prefixes"], serde_json::json!([]));
        assert_eq!(
            parsed["authentication"],
            serde_json::json!([format!("{}:{}", user.expose_str(), pass.expose_str())])
        );
        assert_eq!(
            parsed["listeners"][0]["users"],
            serde_json::json!([{
                "username": user.expose_str(),
                "password": pass.expose_str()
            }])
        );
        let groups = parsed["proxy-groups"].as_array().unwrap();
        assert_eq!(
            groups.last().unwrap(),
            &serde_json::json!({
                "name": "GLOBAL",
                "type": "select",
                "proxies": ["ClaudeEntry"]
            })
        );
        assert_eq!(parsed["mode"], serde_json::json!("global"));
        assert_eq!(parsed["allow-lan"], serde_json::json!(false));
        assert_eq!(parsed["tun"]["enable"], serde_json::json!(false));

        // Verify output is compact canonical JSON (top-level keys sorted UTF-8, no pretty whitespace)
        let text = std::str::from_utf8(synth1.as_bytes()).unwrap();
        assert!(text.starts_with("{\"allow-lan\":false,\"authentication\":"));
        assert!(!text.contains('\n'));

        // Fresh-credentials convenience path
        let (fresh_synth, fresh_creds) =
            synthesize_runtime_config_with_fresh_creds(&validated, work_sock).unwrap();
        let fresh_parsed = parse_strict_json_bytes(fresh_synth.as_bytes()).unwrap();
        assert_eq!(
            fresh_parsed["listeners"][0]["users"][0]["username"],
            serde_json::json!(fresh_creds.username().expose_str())
        );
        assert_eq!(
            fresh_parsed["listeners"][0]["users"][0]["password"],
            serde_json::json!(fresh_creds.password().expose_str())
        );

        // Invalid work_sock_path rejected
        for bad_sock in [
            "",
            "relative/core.sock",
            "/tmp/dir/",
            "/private/var/run/../tmp/core.sock",
            "/private/var/run//core.sock",
            "/tmp/bad\nsock",
            &format!("/{}", "a".repeat(MAX_WORK_SOCK_PATH_LEN)),
        ] {
            assert!(
                matches!(
                    synthesize_runtime_config(&validated, bad_sock, &user, &pass),
                    Err(ConfigError::InvalidWorkSockPath(_))
                ),
                "expected InvalidWorkSockPath for `{bad_sock}`"
            );
        }
    }

    // -----------------------------------------------------------------------
    // 5. Multiplexed Binary Frame Codec (0x01..0x20, Bounds, OOM Defense)
    // -----------------------------------------------------------------------

    #[test]
    fn frame_kind_tags_align_100_percent_with_spec_and_reject_unknowns() {
        let known: &[(u8, FrameKind)] = &[
            (0x01, FrameKind::Hello),
            (0x02, FrameKind::HelloAck),
            (0x03, FrameKind::Heartbeat),
            (0x10, FrameKind::ApplyManagedConfigBytes),
            (0x11, FrameKind::StopManagedCore),
            (0x12, FrameKind::GetConfigs),
            (0x13, FrameKind::GetProxies),
            (0x14, FrameKind::ProxySelect),
            (0x15, FrameKind::DelayProbe),
            (0x16, FrameKind::Shutdown),
            (0x17, FrameKind::QueryAuditSample),
            (0x18, FrameKind::VerifyFirewallBaseline),
            (0x20, FrameKind::Response),
        ];
        for &(byte, expected) in known {
            assert_eq!(FrameKind::from_byte(byte), Ok(expected));
            assert_eq!(expected as u8, byte);
        }
        assert!(FrameKind::Heartbeat.is_high_priority());
        assert!(!FrameKind::Response.is_high_priority());
        assert!(FrameKind::Hello.is_helper_to_gateway());
        assert!(FrameKind::Heartbeat.is_helper_to_gateway());
        assert!(FrameKind::Response.is_helper_to_gateway());
        assert!(FrameKind::ApplyManagedConfigBytes.is_gateway_to_helper());

        for b in 0u8..=255 {
            let is_known = known.iter().any(|&(k, _)| k == b);
            if !is_known {
                assert_eq!(FrameKind::from_byte(b), Err(ConfigError::UnknownFrameKind(b)));
            }
        }
    }

    #[test]
    fn frame_codec_bounds_chunked_read_and_oom_preallocation_protection() {
        // Exact boundary for MAX_CMD_FRAME (8192 total = 1 kind + 8191 payload)
        let max_hb_payload = vec![b'x'; MAX_CMD_FRAME - 1];
        let enc_hb = encode_frame(FrameKind::Heartbeat, &max_hb_payload).unwrap();
        let dec_hb = decode_single_frame(&enc_hb).unwrap();
        assert_eq!(dec_hb.kind, FrameKind::Heartbeat);
        assert_eq!(dec_hb.payload.len(), MAX_CMD_FRAME - 1);

        // Over MAX_CMD_FRAME by 1 byte -> FrameTooLarge
        let over_hb = vec![b'x'; MAX_CMD_FRAME];
        assert_eq!(
            encode_frame(FrameKind::Heartbeat, &over_hb),
            Err(ConfigError::FrameTooLarge {
                len: MAX_CMD_FRAME + 1,
                max_len: MAX_CMD_FRAME,
            })
        );

        // Exact boundary for MAX_IPC_FRAME (1 MiB total = 1 kind + 1_048_575 payload)
        let max_ipc_payload = vec![b'y'; MAX_IPC_FRAME - 1];
        let enc_ipc = encode_frame(FrameKind::Response, &max_ipc_payload).unwrap();
        let mut cursor = Cursor::new(enc_ipc);
        let read_back = read_frame(&mut cursor).unwrap();
        assert_eq!(read_back.kind, FrameKind::Response);
        assert_eq!(read_back.payload.len(), MAX_IPC_FRAME - 1);

        // Over MAX_IPC_FRAME by 1 byte -> FrameTooLarge
        let over_ipc = vec![b'y'; MAX_IPC_FRAME];
        assert_eq!(
            encode_frame(FrameKind::Response, &over_ipc),
            Err(ConfigError::FrameTooLarge {
                len: MAX_IPC_FRAME + 1,
                max_len: MAX_IPC_FRAME,
            })
        );

        // Pre-allocation OOM defense: malicious peer declares len = 1 MiB (0x0010_0000)
        // for ApplyManagedConfigBytes, then disconnects after 5 bytes!
        let mut oom_attempt = Vec::new();
        oom_attempt.extend_from_slice(&(MAX_IPC_FRAME as u32).to_be_bytes());
        oom_attempt.push(FrameKind::ApplyManagedConfigBytes as u8);
        oom_attempt.extend_from_slice(b"tiny");
        let mut oom_cursor = Cursor::new(oom_attempt);
        assert_eq!(
            read_frame(&mut oom_cursor),
            Err(ConfigError::TruncatedPayload {
                expected: MAX_IPC_FRAME,
                actual: 5,
            })
        );

        // Malicious peer declares len = u32::MAX -> rejected before reading payload
        let huge_hdr = u32::MAX.to_be_bytes();
        let mut huge_cursor = Cursor::new(huge_hdr);
        assert_eq!(
            read_frame(&mut huge_cursor),
            Err(ConfigError::FrameTooLarge {
                len: u32::MAX as usize,
                max_len: MAX_IPC_FRAME,
            })
        );

        // Per-kind limit rejected BEFORE payload read (StopManagedCore declaring 16 KiB)
        let mut cmd_over = Vec::new();
        cmd_over.extend_from_slice(&(MAX_SMALL_RPC_FRAME as u32).to_be_bytes());
        cmd_over.push(FrameKind::StopManagedCore as u8);
        let mut cmd_cursor = Cursor::new(cmd_over);
        assert_eq!(
            read_frame(&mut cmd_cursor),
            Err(ConfigError::FrameTooLarge {
                len: MAX_SMALL_RPC_FRAME,
                max_len: MAX_CMD_FRAME,
            })
        );

        // Empty frames (len=0, len=1) and trailing bytes rejected
        assert_eq!(
            read_frame(&mut Cursor::new([0u8, 0, 0, 0])),
            Err(ConfigError::EmptyFrame)
        );
        assert_eq!(
            read_frame(&mut Cursor::new([0u8, 0, 0, 1, 0x03])),
            Err(ConfigError::EmptyFrame)
        );
        let mut with_trailing = encode_frame(FrameKind::Shutdown, br#"{"req_id":1}"#).unwrap();
        with_trailing.push(0xff);
        assert_eq!(
            decode_single_frame(&with_trailing),
            Err(ConfigError::TrailingBytes { extra: 1 })
        );
    }

    #[test]
    fn apply_managed_config_frame_end_to_end_and_tamper_rejection() {
        let stage1_val = sample_stage1_value();
        let (config_bytes, digest_v2) = serialize_and_digest(&stage1_val);
        let raw_sha = sha256_hex(&config_bytes);

        let meta = ApplyManagedConfigMeta {
            version: IPC_PROTOCOL_VERSION,
            expected_digest_v2: digest_v2.clone(),
            expected_mode: HelperMode::Managed,
            request_id: 42,
            expected_sha256: Some(raw_sha),
        };
        let wire = encode_apply_managed_config_frame(&meta, &config_bytes).unwrap();
        let mut cursor = Cursor::new(&wire);
        let raw_frame = read_frame(&mut cursor).unwrap();
        assert_eq!(raw_frame.kind, FrameKind::ApplyManagedConfigBytes);

        // Debug on RawFrame must redact config secrets
        let raw_dbg = format!("{raw_frame:?}");
        assert!(raw_dbg.contains("[REDACTED]"));
        assert!(!raw_dbg.contains("550e8400-e29b-41d4-a716-446655440000"));

        let decoded = HelperMessage::decode_raw_frame(&raw_frame).unwrap();
        match decoded {
            HelperMessage::ApplyManagedConfigBytes {
                meta: dec_meta,
                config,
            } => {
                assert_eq!(dec_meta.request_id, 42);
                assert_eq!(dec_meta.expected_digest_v2, digest_v2);
                assert_eq!(config.digest_v2(), digest_v2);
                assert_eq!(config.entry_group(), "ClaudeEntry");
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        // Tamper a single byte in the wire config payload -> DigestMismatch!
        let mut tampered_wire = wire.clone();
        let last_idx = tampered_wire.len() - 2;
        tampered_wire[last_idx] ^= 0x01;
        let tampered_frame = decode_single_frame(&tampered_wire).unwrap();
        assert!(matches!(
            HelperMessage::decode_raw_frame(&tampered_frame),
            Err(ConfigError::DigestMismatch | ConfigError::MalformedJson(_))
        ));

        // Duplicate key injected into metadata JSON -> DuplicateJsonKey!
        let dup_meta = format!(
            "{{\"version\":2,\"version\":2,\"expected_digest_v2\":\"{digest_v2}\",\"expected_mode\":\"managed\",\"request_id\":1}}"
        );
        let mut bad_payload = Vec::new();
        bad_payload.extend_from_slice(&(dup_meta.len() as u16).to_be_bytes());
        bad_payload.extend_from_slice(dup_meta.as_bytes());
        bad_payload.extend_from_slice(&config_bytes);
        assert_eq!(
            decode_apply_managed_config_payload(&bad_payload).unwrap_err(),
            ConfigError::DuplicateJsonKey("version".into())
        );

        // Unknown path field injected into metadata JSON -> rejected (deny_unknown_fields)!
        let path_meta = format!(
            "{{\"version\":2,\"expected_digest_v2\":\"{digest_v2}\",\"expected_mode\":\"managed\",\"request_id\":1,\"path\":\"/etc/passwd\"}}"
        );
        let mut path_payload = Vec::new();
        path_payload.extend_from_slice(&(path_meta.len() as u16).to_be_bytes());
        path_payload.extend_from_slice(path_meta.as_bytes());
        path_payload.extend_from_slice(&config_bytes);
        assert!(matches!(
            decode_apply_managed_config_payload(&path_payload),
            Err(ConfigError::MalformedJson(_))
        ));
    }

    #[tokio::test]
    async fn async_multiplexed_frames_roundtrip_over_duplex_stream() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);

        let hello = HelperMessage::Hello(HelloPayload {
            protocol: IPC_PROTOCOL_VERSION,
            helper_pid: 1234,
            mode: HelperMode::Managed,
            pf_baseline: ["a".repeat(64), "b".repeat(64)],
            mihomo_sha256: Some("c".repeat(64)),
        });
        let hb = HelperMessage::Heartbeat(HeartbeatPayload {
            seq: 7,
            checked_monotonic_ns: 1_234_567_890,
            ok: true,
            reason: None,
            pf_ok: true,
            process_count: 2,
            recheck_ps: false,
            santa: None,
            updates: None,
            mihomo: None,
        });
        let select_msg = HelperMessage::ProxySelect(ProxySelectPayload {
            req_id: 99,
            group: "ClaudeEntry".into(),
            member: "Tokyo-01".into(),
        });
        let resp = HelperMessage::Response(RpcResponsePayload {
            req_id: 99,
            ok: true,
            data: Some(serde_json::json!({"proxy_auth": "secret-should-be-redacted"})),
            error_code: None,
            message: None,
        });

        // Verify RpcResponsePayload Debug redacts data
        let resp_dbg = format!("{resp:?}");
        assert!(resp_dbg.contains("[REDACTED]"));
        assert!(!resp_dbg.contains("secret-should-be-redacted"));

        let writer = tokio::spawn(async move {
            for msg in [&hello, &hb, &select_msg, &resp] {
                let encoded = msg.encode_json_frame().unwrap();
                let raw = decode_single_frame(&encoded).unwrap();
                write_frame_async_timeout(&mut client, raw.kind, &raw.payload)
                    .await
                    .unwrap();
            }
            client.shutdown().await.unwrap();
        });

        let mut received_kinds = Vec::new();
        for _ in 0..4 {
            let frame = read_frame_async_timeout(&mut server).await.unwrap();
            let decoded = HelperMessage::decode_raw_frame(&frame).unwrap();
            received_kinds.push(decoded.frame_kind());
        }
        writer.await.unwrap();

        assert_eq!(
            received_kinds,
            vec![
                FrameKind::Hello,
                FrameKind::Heartbeat,
                FrameKind::ProxySelect,
                FrameKind::Response,
            ]
        );
    }

    #[test]
    fn delay_probe_and_proxy_select_validation_guards() {
        let stage1_val = sample_stage1_value();
        let (bytes, digest) = serialize_and_digest(&stage1_val);
        let validated = validate_stage1_config_bytes(&bytes, &digest).unwrap();

        let ok_probe = DelayProbePayload {
            req_id: 1,
            proxy: "Tokyo-01".into(),
            url: "https://www.gstatic.com/generate_204".into(),
            timeout_ms: 3500,
        };
        assert!(ok_probe.validate(validated.leaf_names()).is_ok());

        // Non-leaf group rejected
        let group_probe = DelayProbePayload {
            proxy: "ClaudeEntry".into(),
            ..ok_probe.clone()
        };
        assert!(group_probe.validate(validated.leaf_names()).is_err());

        // SSRF URL rejected
        let ssrf_probe = DelayProbePayload {
            url: "http://169.254.169.254/latest/meta-data".into(),
            ..ok_probe.clone()
        };
        assert!(ssrf_probe.validate(validated.leaf_names()).is_err());

        // Out-of-bounds timeout rejected
        let bad_timeout = DelayProbePayload {
            timeout_ms: 100,
            ..ok_probe.clone()
        };
        assert!(bad_timeout.validate(validated.leaf_names()).is_err());

        // ProxySelect with reserved GLOBAL rejected at decode level
        let bad_select_frame = RawFrame::new(
            FrameKind::ProxySelect,
            br#"{"req_id":1,"group":"GLOBAL","member":"DIRECT"}"#.to_vec(),
        )
        .unwrap();
        assert!(matches!(
            HelperMessage::decode_raw_frame(&bad_select_frame),
            Err(ConfigError::InvalidConfig(_))
        ));
    }

    #[test]
    fn golden_digest_v2_matches_gateway_digest_module_bit_for_bit() {
        // Exact Stage-1 IR emitted by `gateway-rs/src/digest.rs::sanitize_managed_config`
        // for the 2-node VLESS+Reality / Trojan+WS fixture.
        let stage1 = sample_stage1_value();
        let (bytes, digest) = serialize_and_digest(&stage1);
        // Verified byte-for-byte identical against `cfc_gateway::digest::managed_config_digest_v2`
        let validated = validate_stage1_config_bytes(&bytes, &digest).unwrap();
        assert_eq!(validated.digest_v2(), digest);

        // Permuting object keys inside nested `reality-opts`, `ws-opts`, and `dns`
        // keeps Digest V2 identical.
        let nested_reordered = serde_json::json!({
            "rules": [],
            "listeners": [{
                "udp": false,
                "proxy": "ClaudeEntry",
                "port": 17893,
                "listen": "127.0.0.1",
                "type": "mixed",
                "name": "protected-gateway"
            }],
            "proxy-groups": [
                {
                    "lazy": true,
                    "timeout": 3500,
                    "interval": 300,
                    "url": "https://www.gstatic.com/generate_204",
                    "proxies": ["Tokyo-01", "Singapore-02"],
                    "type": "fallback",
                    "name": "ClaudeAuto"
                },
                {
                    "proxies": ["ClaudeAuto", "Tokyo-01", "Singapore-02"],
                    "type": "select",
                    "name": "ClaudeEntry"
                }
            ],
            "proxies": [
                {
                    "ws-opts": {
                        "headers": { "Host": "sg.example.com" },
                        "path": "/ws"
                    },
                    "skip-cert-verify": false,
                    "udp": false,
                    "network": "ws",
                    "sni": "sg.example.com",
                    "password": "example-trojan-password-not-real",
                    "port": 443,
                    "server": "sg.example.com",
                    "type": "trojan",
                    "name": "Singapore-02"
                },
                {
                    "reality-opts": {
                        "short-id": "a1b2c3d4",
                        "public-key": "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
                    },
                    "skip-cert-verify": false,
                    "udp": false,
                    "client-fingerprint": "chrome",
                    "servername": "cdn.example.com",
                    "network": "tcp",
                    "flow": "xtls-rprx-vision",
                    "tls": true,
                    "uuid": "550e8400-e29b-41d4-a716-446655440000",
                    "port": 443,
                    "server": "93.184.216.34",
                    "type": "vless",
                    "name": "Tokyo-01"
                }
            ],
            "dns": {
                "default-nameserver": ["127.0.0.1:1"],
                "proxy-server-nameserver": [
                    "https://1.1.1.1/dns-query",
                    "https://1.0.0.1/dns-query"
                ],
                "nameserver": [
                    "https://1.1.1.1/dns-query#GLOBAL",
                    "https://1.0.0.1/dns-query#GLOBAL"
                ],
                "fallback-filter": { "geoip": false },
                "fallback": [],
                "respect-rules": false,
                "prefer-h3": false,
                "enhanced-mode": "redir-host",
                "use-system-hosts": false,
                "use-hosts": false,
                "ipv6": false,
                "enable": true
            },
            "tun": {
                "auto-detect-interface": false,
                "auto-route": false,
                "enable": false
            },
            "profile": {
                "store-fake-ip": false,
                "store-selected": false
            },
            "geodata-mode": false,
            "geo-auto-update": false,
            "unified-delay": true,
            "tcp-concurrent": false,
            "find-process-mode": "off",
            "ipv6": false,
            "log-level": "warning",
            "tproxy-port": 0,
            "redir-port": 0,
            "mixed-port": 0,
            "socks-port": 0,
            "port": 0,
            "bind-address": "127.0.0.1",
            "allow-lan": false,
            "mode": "global"
        });
        let reordered_bytes = serde_json::to_vec(&nested_reordered).unwrap();
        let validated2 = validate_stage1_config_bytes(&reordered_bytes, &digest).unwrap();
        assert_eq!(validated2.digest_v2(), digest);
    }

    #[test]
    fn closed_world_validation_edge_cases_nodes_groups_dns_and_baseline() {
        // Valid DoT and global IPv6 DoH bootstrap DNS must be ACCEPTED
        let (dot_bytes, dot_digest) = mutate_and_rehash(|m| {
            m["dns"]["proxy-server-nameserver"] = serde_json::json!([
                "tls://1.1.1.1:853",
                "https://[2606:4700:4700::1111]/dns-query"
            ]);
        });
        assert!(validate_stage1_config_bytes(&dot_bytes, &dot_digest).is_ok());

        // Valid diamond DAG at depth 4: Entry -> [SubA, SubB], both -> Auto -> Leaf
        let (diamond_ok_bytes, diamond_ok_digest) = mutate_and_rehash(|m| {
            m["proxy-groups"] = serde_json::json!([
                {"name": "ClaudeEntry", "type": "select", "proxies": ["SubA", "SubB"]},
                {"name": "SubA", "type": "select", "proxies": ["ClaudeAuto"]},
                {"name": "SubB", "type": "select", "proxies": ["ClaudeAuto"]},
                {
                    "name": "ClaudeAuto",
                    "type": "fallback",
                    "proxies": ["Tokyo-01", "Singapore-02"],
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": 300,
                    "timeout": 3500,
                    "lazy": true
                }
            ]);
        });
        assert!(validate_stage1_config_bytes(&diamond_ok_bytes, &diamond_ok_digest).is_ok());

        // Diamond DAG whose second branch exceeds depth 4 -> REJECTED!
        let (diamond_bad_bytes, diamond_bad_digest) = mutate_and_rehash(|m| {
            m["proxy-groups"] = serde_json::json!([
                {"name": "ClaudeEntry", "type": "select", "proxies": ["SubA", "Deep1"]},
                {"name": "SubA", "type": "select", "proxies": ["ClaudeAuto"]},
                {"name": "Deep1", "type": "select", "proxies": ["Deep2"]},
                {"name": "Deep2", "type": "select", "proxies": ["ClaudeAuto"]},
                {
                    "name": "ClaudeAuto",
                    "type": "fallback",
                    "proxies": ["Tokyo-01", "Singapore-02"],
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": 300,
                    "timeout": 3500,
                    "lazy": true
                }
            ]);
        });
        assert!(matches!(
            validate_stage1_config_bytes(&diamond_bad_bytes, &diamond_bad_digest),
            Err(ConfigError::InvalidConfig(msg)) if msg.contains("max depth 4")
        ));

        let invalid_cases: Vec<(&str, Box<dyn FnOnce(&mut Map<String, Value>)>)> = vec![
            (
                "mode=rule",
                Box::new(|m| {
                    m["mode"] = serde_json::json!("rule");
                }),
            ),
            (
                "bind-address=0.0.0.0",
                Box::new(|m| {
                    m["bind-address"] = serde_json::json!("0.0.0.0");
                }),
            ),
            (
                "mixed-port=7890",
                Box::new(|m| {
                    m["mixed-port"] = serde_json::json!(7890);
                }),
            ),
            (
                "geo-auto-update=true",
                Box::new(|m| {
                    m["geo-auto-update"] = Value::Bool(true);
                }),
            ),
            (
                "geodata-mode=true",
                Box::new(|m| {
                    m["geodata-mode"] = Value::Bool(true);
                }),
            ),
            (
                "find-process-mode=strict",
                Box::new(|m| {
                    m["find-process-mode"] = serde_json::json!("strict");
                }),
            ),
            (
                "profile.store-selected=true",
                Box::new(|m| {
                    m["profile"]["store-selected"] = Value::Bool(true);
                }),
            ),
            (
                "vless tls=false",
                Box::new(|m| {
                    m["proxies"][0]["tls"] = Value::Bool(false);
                }),
            ),
            (
                "vless dialer-proxy",
                Box::new(|m| {
                    m["proxies"][0]["dialer-proxy"] = serde_json::json!("Singapore-02");
                }),
            ),
            (
                "vless reality missing client-fingerprint",
                Box::new(|m| {
                    m["proxies"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("client-fingerprint");
                }),
            ),
            (
                "trojan IP server missing sni",
                Box::new(|m| {
                    m["proxies"][1]["server"] = serde_json::json!("93.184.216.35");
                    m["proxies"][1].as_object_mut().unwrap().remove("sni");
                }),
            ),
            (
                "ws-opts forbidden Authorization header",
                Box::new(|m| {
                    m["proxies"][1]["ws-opts"]["headers"]["Authorization"] =
                        serde_json::json!("Bearer x");
                }),
            ),
            (
                "ws-opts query in path",
                Box::new(|m| {
                    m["proxies"][1]["ws-opts"]["path"] = serde_json::json!("/ws?ed=2048");
                }),
            ),
            (
                "fallback group SSRF url",
                Box::new(|m| {
                    m["proxy-groups"][0]["url"] =
                        serde_json::json!("http://169.254.169.254/latest/meta-data");
                }),
            ),
            (
                "fallback group single member",
                Box::new(|m| {
                    m["proxy-groups"][0]["proxies"] = serde_json::json!(["Tokyo-01"]);
                }),
            ),
            (
                "unsupported url-test group",
                Box::new(|m| {
                    m["proxy-groups"][0]["type"] = serde_json::json!("url-test");
                }),
            ),
            (
                "listener pointing to fallback group instead of select",
                Box::new(|m| {
                    m["listeners"][0]["proxy"] = serde_json::json!("ClaudeAuto");
                }),
            ),
            (
                "listener udp=true",
                Box::new(|m| {
                    m["listeners"][0]["udp"] = Value::Bool(true);
                }),
            ),
            (
                "dns enhanced-mode fake-ip",
                Box::new(|m| {
                    m["dns"]["enhanced-mode"] = serde_json::json!("fake-ip");
                }),
            ),
            (
                "dns default-nameserver system",
                Box::new(|m| {
                    m["dns"]["default-nameserver"] = serde_json::json!(["system"]);
                }),
            ),
            (
                "dns duplicate canonical DoH",
                Box::new(|m| {
                    m["dns"]["proxy-server-nameserver"] = serde_json::json!([
                        "https://1.1.1.1/dns-query",
                        "https://1.1.1.1:443/dns-query"
                    ]);
                }),
            ),
            (
                "dns DoT missing explicit port",
                Box::new(|m| {
                    m["dns"]["proxy-server-nameserver"] = serde_json::json!(["tls://1.1.1.1"]);
                }),
            ),
            (
                "dns IPv6 loopback DoH",
                Box::new(|m| {
                    m["dns"]["proxy-server-nameserver"] =
                        serde_json::json!(["https://[::1]/dns-query"]);
                }),
            ),
            (
                "dns fallback-filter geoip=true",
                Box::new(|m| {
                    m["dns"]["fallback-filter"] = serde_json::json!({"geoip": true});
                }),
            ),
        ];

        for (label, mutate) in invalid_cases {
            let (bytes, digest) = mutate_and_rehash(mutate);
            let res = validate_stage1_config_bytes(&bytes, &digest);
            assert!(
                matches!(res, Err(ConfigError::InvalidConfig(_))),
                "expected InvalidConfig for `{label}`, got {res:?}"
            );
        }
    }

    #[test]
    fn all_13_multiplexed_frame_messages_roundtrip_and_enforce_strict_json() {
        let stage1 = sample_stage1_value();
        let (cfg_bytes, digest_v2) = serialize_and_digest(&stage1);

        let messages: Vec<Vec<u8>> = vec![
            HelperMessage::Hello(HelloPayload {
                protocol: IPC_PROTOCOL_VERSION,
                helper_pid: 1001,
                mode: HelperMode::Managed,
                pf_baseline: ["a".repeat(64), "b".repeat(64)],
                mihomo_sha256: Some("c".repeat(64)),
            })
            .encode_json_frame()
            .unwrap(),
            HelperMessage::HelloAck(HelloAckPayload {
                protocol: IPC_PROTOCOL_VERSION,
                gateway_pid: 2002,
                gateway_port: 51234,
                mode: HelperMode::Managed,
            })
            .encode_json_frame()
            .unwrap(),
            HelperMessage::Heartbeat(HeartbeatPayload {
                seq: 1,
                checked_monotonic_ns: 9_000_000_000,
                ok: true,
                reason: None,
                pf_ok: true,
                process_count: 1,
                recheck_ps: false,
                santa: None,
                updates: None,
                mihomo: Some(MihomoHeartbeatState {
                    active: true,
                    state: "ready".into(),
                    pid: Some(3003),
                    birth_us: Some(1_700_000_000_000_000),
                    listener_owned: true,
                    config_digest: Some(digest_v2.clone()),
                    route_epoch: Some("epoch-1".into()),
                    entry_group: Some("ClaudeEntry".into()),
                    active_chain: vec!["ClaudeEntry".into(), "Tokyo-01".into()],
                    tun_disabled: true,
                    mode_global: true,
                    restart_count: 0,
                }),
            })
            .encode_json_frame()
            .unwrap(),
            encode_apply_managed_config_frame(
                &ApplyManagedConfigMeta {
                    version: IPC_PROTOCOL_VERSION,
                    expected_digest_v2: digest_v2.clone(),
                    expected_mode: HelperMode::Managed,
                    request_id: 10,
                    expected_sha256: None,
                },
                &cfg_bytes,
            )
            .unwrap(),
            HelperMessage::StopManagedCore(StopManagedCorePayload {
                action: None,
                request_id: 11,
                reason: Some("mode_switch".into()),
            })
            .encode_json_frame()
            .unwrap(),
            HelperMessage::GetConfigs(GetConfigsPayload { req_id: 12 })
                .encode_json_frame()
                .unwrap(),
            HelperMessage::GetProxies(GetProxiesPayload { req_id: 13 })
                .encode_json_frame()
                .unwrap(),
            HelperMessage::ProxySelect(ProxySelectPayload {
                req_id: 14,
                group: "ClaudeEntry".into(),
                member: "Tokyo-01".into(),
            })
            .encode_json_frame()
            .unwrap(),
            HelperMessage::DelayProbe(DelayProbePayload {
                req_id: 15,
                proxy: "Tokyo-01".into(),
                url: "https://www.gstatic.com/generate_204".into(),
                timeout_ms: 3500,
            })
            .encode_json_frame()
            .unwrap(),
            HelperMessage::Shutdown(ShutdownPayload { req_id: 16 })
                .encode_json_frame()
                .unwrap(),
            HelperMessage::QueryAuditSample(QueryAuditSamplePayload {
                action: Some("query_audit_sample".into()),
                request_id: 17,
            })
            .encode_json_frame()
            .unwrap(),
            HelperMessage::VerifyFirewallBaseline(VerifyFirewallBaselinePayload {
                action: None,
                request_id: 18,
                app_port: Some(51234),
                expected_mode: Some(HelperMode::Managed),
                expected_parent_sha256: None,
                expected_anchor_sha256: None,
            })
            .encode_json_frame()
            .unwrap(),
            HelperMessage::Response(RpcResponsePayload {
                req_id: 18,
                ok: true,
                data: Some(serde_json::json!({"pf_ok": true})),
                error_code: None,
                message: None,
            })
            .encode_json_frame()
            .unwrap(),
        ];

        let mut stream_buf = Vec::new();
        for wire in &messages {
            stream_buf.extend_from_slice(wire);
        }
        let mut cursor = Cursor::new(stream_buf);
        let mut decoded_kinds = Vec::new();
        for _ in 0..messages.len() {
            let raw = read_frame(&mut cursor).unwrap();
            let msg = HelperMessage::decode_raw_frame(&raw).unwrap();
            decoded_kinds.push(msg.frame_kind());
        }
        assert_eq!(
            decoded_kinds,
            vec![
                FrameKind::Hello,
                FrameKind::HelloAck,
                FrameKind::Heartbeat,
                FrameKind::ApplyManagedConfigBytes,
                FrameKind::StopManagedCore,
                FrameKind::GetConfigs,
                FrameKind::GetProxies,
                FrameKind::ProxySelect,
                FrameKind::DelayProbe,
                FrameKind::Shutdown,
                FrameKind::QueryAuditSample,
                FrameKind::VerifyFirewallBaseline,
                FrameKind::Response,
            ]
        );

        // ApplyManagedConfigBytes rejects External mode (ERR_MODE_MISMATCH) and wrong version
        let ext_meta = ApplyManagedConfigMeta {
            version: IPC_PROTOCOL_VERSION,
            expected_digest_v2: digest_v2.clone(),
            expected_mode: HelperMode::External,
            request_id: 20,
            expected_sha256: None,
        };
        assert_eq!(
            encode_apply_managed_config_frame(&ext_meta, &cfg_bytes).unwrap_err().code(),
            "ERR_MODE_MISMATCH"
        );
        let bad_ver = ApplyManagedConfigMeta {
            version: 1,
            expected_digest_v2: digest_v2,
            expected_mode: HelperMode::Managed,
            request_id: 21,
            expected_sha256: None,
        };
        assert_eq!(
            encode_apply_managed_config_frame(&bad_ver, &cfg_bytes).unwrap_err(),
            ConfigError::UnsupportedProtocolVersion(1)
        );
    }

    #[tokio::test]
    async fn async_read_frame_enforces_oom_guard_and_2s_timeout() {
        // 1. Async truncated 1 MiB header -> TruncatedPayload without upfront 1 MiB alloc
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let mut hdr = Vec::new();
            hdr.extend_from_slice(&(MAX_IPC_FRAME as u32).to_be_bytes());
            hdr.push(FrameKind::ApplyManagedConfigBytes as u8);
            hdr.extend_from_slice(b"abc");
            tx.write_all(&hdr).await.unwrap();
            tx.shutdown().await.unwrap();
        });
        assert_eq!(
            read_frame_async(&mut rx).await,
            Err(ConfigError::TruncatedPayload {
                expected: MAX_IPC_FRAME,
                actual: 4,
            })
        );

        // 2. Stalled peer triggers read timeout cleanly
        let (_tx_hold, mut rx_stall) = tokio::io::duplex(64);
        let res = read_frame_async_with_timeout(&mut rx_stall, Duration::from_millis(25)).await;
        assert_eq!(res, Err(ConfigError::Timeout("frame read")));
        assert_eq!(FRAME_READ_TIMEOUT, Duration::from_secs(2));
        assert_eq!(FRAME_WRITE_TIMEOUT, Duration::from_secs(1));
    }

    #[test]
    fn default_nameserver_is_pinned_strictly_to_loopback_trap() {
        let base = sample_stage1_value();
        for bad_default_ns in [
            serde_json::json!(["tls://8.8.8.8:853"]),
            serde_json::json!(["https://1.1.1.1/dns-query"]),
            serde_json::json!(["127.0.0.1:1", "https://1.1.1.1/dns-query"]),
            serde_json::json!(["127.0.0.1:1", "127.0.0.1:1"]),
            serde_json::json!([]),
            serde_json::json!(["tcp://127.0.0.1:1"]),
        ] {
            let mut mutated = base.clone();
            mutated["dns"]["default-nameserver"] = bad_default_ns.clone();
            let raw = serde_json::to_vec(&mutated).unwrap();
            let digest = compute_managed_config_digest_v2(&mutated).unwrap();
            let err = validate_stage1_config_bytes(&raw, &digest).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidConfig(_)),
                "default-nameserver {bad_default_ns} must be rejected, got {err:?}"
            );
        }
    }

    #[test]
    fn strict_json_error_classification_has_no_sentinel_spoofing_or_amplification() {
        // 1. Duplicate key containing former sentinel substrings and " at line " must still
        //    classify strictly as DuplicateJsonKey (never misclassified as JsonDepthExceeded).
        let spoof = br#"{"__CM_JSON_DEPTH_EXCEEDED__:foo at line 1":1,"__CM_JSON_DEPTH_EXCEEDED__:foo at line 1":2}"#;
        let err = parse_strict_json_bytes(spoof).unwrap_err();
        assert!(
            matches!(err, ConfigError::DuplicateJsonKey(ref k) if k.contains("__CM_JSON_DEPTH_EXCEEDED__")),
            "expected DuplicateJsonKey, got {err:?}"
        );

        // 2. 200 KiB raw 0x7F (DEL) duplicate key must be bounded & sanitized so error framing
        //    stays tiny (well below MAX_IPC_FRAME).
        let big_del = "\x7f".repeat(200_000);
        let payload = format!("{{\"{big_del}\":1,\"{big_del}\":2}}");
        let err = parse_strict_json_bytes(payload.as_bytes()).unwrap_err();
        assert!(matches!(err, ConfigError::DuplicateJsonKey(_)));
        let msg = err.to_string();
        assert!(
            msg.len() < 200,
            "duplicate key error message must be tightly bounded, got {} bytes",
            msg.len()
        );
        let frame = HelperMessage::Response(RpcResponsePayload {
            req_id: 1,
            ok: false,
            data: None,
            error_code: Some(err.code().to_owned()),
            message: Some(msg),
        })
        .encode_json_frame()
        .expect("bounded error frame must always encode below MAX_IPC_FRAME");
        assert!(frame.len() < 512);

        // 3. Oversized unknown top-level key in Stage-1 validation also truncates cleanly.
        let mut base = sample_stage1_value();
        base.as_object_mut()
            .unwrap()
            .insert("k".repeat(20_000), serde_json::json!(1));
        let raw = serde_json::to_vec(&base).unwrap();
        let digest = compute_managed_config_digest_v2(&base).unwrap();
        let err = validate_stage1_config_bytes(&raw, &digest).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidConfig(_)));
        assert!(err.to_string().len() < 256);
    }
}

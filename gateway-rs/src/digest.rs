//! Config Digest V2 and strict minimal built-in Mihomo configuration sanitizer.
//!
//! Implements the Claude Monitor 0.7.0 M1 architectural contracts (Topics 55 & 56):
//! 1. **Config Digest V2** (`canonical_json_bytes`, `node_digest_v2`, `group_digest_v2`,
//!    plus `external_failover_digest_v2`, `managed_config_digest_v2`, and
//!    `parse_strict_json_bytes`):
//!    - Recursively sorts all JSON object keys by UTF-8 / Unicode scalar order at every
//!      nesting depth (eliminating the 0.6.2 Ruby `p.sort.to_h` shallow-key-only bug
//!      and staying immune to `serde_json/preserve_order` feature unification).
//!    - Strictly preserves array ordering so member failover priority, ALPN, DNS, and
//!      rule order changes always flip the digest.
//!    - Uses domain-separated SHA-256 (`hex_lower(SHA-256(domain || "\n" || canonical_bytes))`).
//!    - Fails closed on non-finite numbers (`NaN`, `+/-Inf`), nesting depth > 32,
//!      YAML merge keys (`<<`), embedded NUL bytes in keys, duplicate keys (when parsing
//!      raw JSON bytes), and excessive node/byte counts.
//! 2. **Strict Minimal Built-in Mihomo Sanitizer** (`sanitize_managed_config`):
//!    - Validates user-imported nodes/groups under a strict deny-unknown-fields whitelist
//!      supporting only `vless` (mandatory TLS, optional validated `reality-opts`,
//!      `ws-opts`, `grpc-opts`) and `trojan` (strict 13-field whitelist).
//!    - Hard-rejects `skip-cert-verify: true`, reserved built-in targets
//!      (`DIRECT`/`REJECT`/`REJECT-DROP`/`GLOBAL`/`PASS`/`COMPATIBLE`), group cycles,
//!      depth > 32, `proxy-providers`/`rule-providers`, `tun`, `allow-lan`, `script`,
//!      arbitrary listeners, and empty or system-fallback bootstrap DNS.
//!    - Emits a minimal safe `mode: "global"` Mihomo JSON configuration with
//!      `tun.enable = false`, `tun.auto-route = false`, `geo-auto-update = false`,
//!      `allow-lan = false`, `rules = ["MATCH,GLOBAL"]`, validated explicit
//!      `proxy-server-nameserver`, and a single `127.0.0.1:17893` mixed listener carrying
//!      per-session authentication placeholders to be replaced with ephemeral CSPRNG
//!      credentials by the root Protection Helper.

#![forbid(unsafe_code)]

use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// ---------------------------------------------------------------------------
// Limits, Domain Tags, and Policy Constants
// ---------------------------------------------------------------------------

/// Maximum allowed container nesting depth for canonical JSON serialization/parsing.
pub const MAX_DEPTH: usize = 32;

/// Maximum proxy-group resolution DAG depth (counting leaf proxy hop) for built-in Mihomo
/// (`docs/M-1-ARCHITECTURE-DECISIONS.md` §6.2; guarantees well under runtime 32-hop limit).
pub const MAX_GROUP_DAG_DEPTH: usize = 4;

/// Maximum accepted raw JSON input byte size (2 MiB, matching `managed_mihomo.py::MAX_JSON`).
pub const MAX_INPUT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum total value nodes allowed during strict parsing / canonicalization.
pub const MAX_CANONICAL_NODES: usize = 250_000;

/// Maximum cumulative string / canonical output bytes allowed (16 MiB).
pub const MAX_EXPANDED_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of imported proxy nodes accepted in built-in Mihomo mode.
pub const MAX_PROXIES: usize = 64;

/// Maximum number of imported proxy groups accepted in built-in Mihomo mode.
pub const MAX_GROUPS: usize = 16;

/// Maximum member count allowed in a `select` proxy group.
pub const MAX_SELECT_MEMBERS: usize = 64;

/// Minimum leaf member count required in a `fallback` proxy group (matches `failover.py`).
pub const MIN_FALLBACK_MEMBERS: usize = 2;

/// Maximum leaf member count allowed in a `fallback` proxy group (matches `failover.py`).
pub const MAX_FALLBACK_MEMBERS: usize = 8;

/// Maximum number of explicit bootstrap DNS servers in `proxy-server-nameserver`.
pub const MAX_BOOTSTRAP_NAMESERVERS: usize = 4;

/// Maximum allowed proxy/group identifier byte length.
pub const MAX_IDENTIFIER_LEN: usize = 128;

/// Dedicated loopback listen address for built-in Mihomo.
pub const MANAGED_LISTENER_ADDR: &str = "127.0.0.1";

/// Dedicated loopback port for built-in Mihomo (`17893`).
pub const MANAGED_LISTENER_PORT: u16 = crate::types::MANAGED_UPSTREAM_PORT;

/// Legacy external Verge listener port recognized only when identifying an imported entry group.
pub const EXTERNAL_LISTENER_PORT: u16 = crate::types::EXTERNAL_UPSTREAM_PORT;

/// Reserved internal sentinel prefix forbidden inside any untrusted user config field.
const SESSION_AUTH_PLACEHOLDER_PREFIX: &str = "__CFC_SESSION_";

/// Per-session listener username sentinel (forbidden in user fields; never emitted into
/// gateway->helper IR because the root Protection Helper injects CSPRNG credentials directly).
pub const SESSION_AUTH_USER_PLACEHOLDER: &str = "__CFC_SESSION_USER__";

/// Per-session listener password sentinel (forbidden in user fields; never emitted into
/// gateway->helper IR because the root Protection Helper injects CSPRNG credentials directly).
pub const SESSION_AUTH_PASS_PLACEHOLDER: &str = "__CFC_SESSION_PASS__";

/// Tier 1 fail-closed loopback trap for `proxy-server-nameserver` when all proxy nodes use IP literals.
pub const TIER1_IP_ONLY_BOOTSTRAP_NAMESERVER: &str = "tcp://127.0.0.1:1";

/// Domain tag for individual proxy node Digest V2 (`node_digest_v2`).
pub const DOMAIN_PROXY_DEF: &str = "cm-digest-v2:proxy-def";

/// Domain tag for external Clash Verge failover trust pin Digest V2.
pub const DOMAIN_EXTERNAL_FAILOVER: &str = "cm-digest-v2:external-failover";

/// Domain tag for managed proxy group / failover Digest V2 (`group_digest_v2`).
pub const DOMAIN_MANAGED_FAILOVER: &str = "cm-digest-v2:managed-failover";

/// Domain tag for full sanitized built-in Mihomo config Digest V2.
pub const DOMAIN_MANAGED_CONFIG: &str = "cm-digest-v2:managed-config";

/// Domain tag for external route snapshot Digest V2.
pub const DOMAIN_EXTERNAL_ROUTE: &str = "cm-digest-v2:external-route";

/// Allowlisted public connectivity test URLs for `fallback` groups (matches `failover.py::TEST_URLS`).
pub const TEST_URLS: &[&str] = &[
    "http://www.gstatic.com/generate_204",
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
];

/// Default explicit IP-literal DoH bootstrap servers when omitted from user input.
pub const DEFAULT_BOOTSTRAP_NAMESERVERS: &[&str] = &[
    "https://1.1.1.1/dns-query",
    "https://1.0.0.1/dns-query",
];

/// Proxy-side business DNS resolvers forced exclusively through `#GLOBAL`.
pub const PROXY_BUSINESS_NAMESERVERS: &[&str] = &[
    "https://1.1.1.1/dns-query#GLOBAL",
    "https://1.0.0.1/dns-query#GLOBAL",
];

/// Fail-closed loopback trap for `dns.default-nameserver` so Mihomo never falls back to system DNS.
pub const FAIL_CLOSED_DEFAULT_NAMESERVER: &str = "127.0.0.1:1";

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

const ALLOWED_ALPN: &[&str] = &["h2", "http/1.1"];

const ALLOWED_NETWORKS: &[&str] = &["tcp", "ws", "grpc"];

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
    "alpn",
    "packet-encoding",
    "reality-opts",
    "ws-opts",
    "grpc-opts",
    "skip-cert-verify",
];

const ALLOWED_TROJAN_FIELDS: &[&str] = &[
    "name",
    "type",
    "server",
    "port",
    "password",
    "sni",
    "udp",
    "network",
    "ws-opts",
    "grpc-opts",
    "client-fingerprint",
    "alpn",
    "skip-cert-verify",
];

const ALLOWED_REALITY_FIELDS: &[&str] = &["public-key", "short-id"];

const ALLOWED_WS_FIELDS: &[&str] = &[
    "path",
    "headers",
    "max-early-data",
    "early-data-header-name",
];

const ALLOWED_GRPC_FIELDS: &[&str] = &["grpc-service-name"];

const ALLOWED_SELECT_GROUP_FIELDS: &[&str] = &["name", "type", "proxies"];

const ALLOWED_FALLBACK_GROUP_FIELDS: &[&str] = &[
    "name",
    "type",
    "proxies",
    "url",
    "interval",
    "timeout",
    "lazy",
];

const ALLOWED_INPUT_LISTENER_FIELDS: &[&str] = &["name", "type", "listen", "port", "proxy", "udp"];

const ALLOWED_TOP_LEVEL_INPUT_FIELDS: &[&str] = &[
    "proxies",
    "proxy-groups",
    "proxy-server-nameserver",
    "dns",
    "entry-group",
    "listeners",
    "ipv6",
];

const EXPLICITLY_FORBIDDEN_TOP_LEVEL_FIELDS: &[&str] = &[
    "proxy-providers",
    "rule-providers",
    "tun",
    "allow-lan",
    "script",
    "external-controller",
    "external-controller-unix",
    "external-controller-tls",
    "external-ui",
    "external-ui-name",
    "external-ui-url",
    "geox-url",
    "geo-auto-update",
    "geodata-mode",
    "port",
    "socks-port",
    "mixed-port",
    "redir-port",
    "tproxy-port",
    "rules",
    "sub-rules",
    "rule-set",
    "hosts",
    "sniffer",
    "tunnels",
    "profile",
    "secret",
    "authentication",
    "skip-auth-prefixes",
    "mode",
    "bind-address",
];

const RESERVED_PROXY_NAMES: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "GLOBAL",
    "PASS",
    "COMPATIBLE",
];

// ---------------------------------------------------------------------------
// Error Type (Never Interpolates Secret Values)
// ---------------------------------------------------------------------------

/// Fail-closed error returned by Config Digest V2 and built-in Mihomo sanitization.
///
/// Error descriptions deliberately omit secret field values (`uuid`, `password`,
/// `public-key`, auth tokens) so callers can safely surface diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestError {
    InputTooLarge {
        limit: usize,
    },
    InvalidUtf8,
    ByteOrderMarkForbidden,
    TrailingJsonData,
    JsonSyntax(String),
    DuplicateKey {
        key: String,
    },
    DepthLimitExceeded {
        max_depth: usize,
    },
    NodeLimitExceeded {
        max_nodes: usize,
    },
    ExpandedSizeExceeded {
        max_bytes: usize,
    },
    NonFiniteNumber,
    UnsupportedKey {
        key: String,
        reason: &'static str,
    },
    InvalidStructure {
        context: &'static str,
        detail: String,
    },
    ForbiddenField {
        context: &'static str,
        field: String,
    },
    UnknownField {
        context: &'static str,
        field: String,
    },
    MissingField {
        context: &'static str,
        field: &'static str,
    },
    InvalidFieldValue {
        context: &'static str,
        field: &'static str,
        detail: String,
    },
    SkipCertVerifyForbidden {
        node: String,
    },
    ReservedNameForbidden {
        context: &'static str,
        name: String,
    },
    DuplicateName {
        context: &'static str,
        name: String,
    },
    UnknownMember {
        group: String,
        member: String,
    },
    GroupCycleDetected {
        group: String,
    },
    GroupDepthExceeded {
        group: String,
        max_depth: usize,
    },
    InvalidBootstrapNameserver {
        detail: String,
    },
}

impl fmt::Display for DigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge { limit } => {
                write!(f, "input exceeds maximum size of {limit} bytes")
            }
            Self::InvalidUtf8 => f.write_str("input is not valid UTF-8"),
            Self::ByteOrderMarkForbidden => {
                f.write_str("byte-order mark (BOM) is forbidden in strict config input")
            }
            Self::TrailingJsonData => {
                f.write_str("trailing non-whitespace data after JSON root value")
            }
            Self::JsonSyntax(msg) => write!(f, "invalid JSON syntax: {msg}"),
            Self::DuplicateKey { key } => write!(f, "duplicate JSON object key: {key:?}"),
            Self::DepthLimitExceeded { max_depth } => {
                write!(f, "nesting depth exceeds limit of {max_depth}")
            }
            Self::NodeLimitExceeded { max_nodes } => {
                write!(f, "JSON node count exceeds limit of {max_nodes}")
            }
            Self::ExpandedSizeExceeded { max_bytes } => {
                write!(f, "canonical output size exceeds limit of {max_bytes} bytes")
            }
            Self::NonFiniteNumber => {
                f.write_str("non-finite or unsupported numeric value (NaN/Infinity)")
            }
            Self::UnsupportedKey { key, reason } => {
                write!(f, "unsupported object key {key:?}: {reason}")
            }
            Self::InvalidStructure { context, detail } => {
                write!(f, "invalid structure in {context}: {detail}")
            }
            Self::ForbiddenField { context, field } => {
                write!(f, "forbidden field {field:?} in {context}")
            }
            Self::UnknownField { context, field } => {
                write!(f, "unknown field {field:?} in {context}")
            }
            Self::MissingField { context, field } => {
                write!(f, "missing required field {field:?} in {context}")
            }
            Self::InvalidFieldValue {
                context,
                field,
                detail,
            } => write!(f, "invalid value for {context}.{field}: {detail}"),
            Self::SkipCertVerifyForbidden { node } => {
                write!(f, "skip-cert-verify: true is forbidden on node {node:?}")
            }
            Self::ReservedNameForbidden { context, name } => {
                write!(f, "reserved proxy name {name:?} is forbidden in {context}")
            }
            Self::DuplicateName { context, name } => {
                write!(f, "duplicate name {name:?} in {context}")
            }
            Self::UnknownMember { group, member } => {
                write!(f, "proxy group {group:?} references unknown member {member:?}")
            }
            Self::GroupCycleDetected { group } => {
                write!(f, "cycle detected involving proxy group {group:?}")
            }
            Self::GroupDepthExceeded { group, max_depth } => {
                write!(
                    f,
                    "proxy group {group:?} exceeds maximum resolution depth of {max_depth}"
                )
            }
            Self::InvalidBootstrapNameserver { detail } => {
                write!(f, "invalid proxy-server-nameserver: {detail}")
            }
        }
    }
}

impl std::error::Error for DigestError {}

// ---------------------------------------------------------------------------
// CanonicalValue & Strict Canonical JSON Serialization (Config Digest V2)
// ---------------------------------------------------------------------------

/// Canonical JSON data model with recursively UTF-8-sorted object keys and
/// strictly preserved array ordering.
///
/// Matches the Topic 55 specification:
/// - `Object` uses `BTreeMap<String, CanonicalValue>` (UTF-8 / Unicode scalar order).
/// - `Array` preserves exact insertion/priority order.
/// - `Int` and `Uint` serialize identically in `0..=i64::MAX` as base-10 ASCII.
/// - `Float` accepts finite `f64` only and normalizes `-0.0` to `0.0`.
#[derive(Debug, Clone)]
pub enum CanonicalValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Array(Vec<CanonicalValue>),
    Object(BTreeMap<String, CanonicalValue>),
}

impl PartialEq for CanonicalValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Uint(a), Self::Uint(b)) => a == b,
            (Self::Int(i), Self::Uint(u)) | (Self::Uint(u), Self::Int(i)) => {
                *i >= 0 && (*i as u64) == *u
            }
            (Self::Float(a), Self::Float(b)) => a == b,
            (Self::String(a), Self::String(b)) => a == b,
            (Self::Array(a), Self::Array(b)) => a == b,
            (Self::Object(a), Self::Object(b)) => a == b,
            _ => false,
        }
    }
}

struct Budget {
    nodes: usize,
    bytes: usize,
}

impl Budget {
    const fn new() -> Self {
        Self { nodes: 0, bytes: 0 }
    }

    fn charge_node(&mut self) -> Result<(), DigestError> {
        self.nodes += 1;
        if self.nodes > MAX_CANONICAL_NODES {
            return Err(DigestError::NodeLimitExceeded {
                max_nodes: MAX_CANONICAL_NODES,
            });
        }
        Ok(())
    }

    fn charge_bytes(&mut self, len: usize) -> Result<(), DigestError> {
        self.bytes = self.bytes.saturating_add(len);
        if self.bytes > MAX_EXPANDED_BYTES {
            return Err(DigestError::ExpandedSizeExceeded {
                max_bytes: MAX_EXPANDED_BYTES,
            });
        }
        Ok(())
    }
}

fn validate_object_key(key: &str) -> Result<(), DigestError> {
    if key == "<<" {
        return Err(DigestError::UnsupportedKey {
            key: key.to_string(),
            reason: "YAML merge key '<<' is forbidden",
        });
    }
    if key.as_bytes().contains(&0) {
        return Err(DigestError::UnsupportedKey {
            key: key.to_string(),
            reason: "embedded NUL byte is forbidden in object keys",
        });
    }
    Ok(())
}

fn normalize_finite_f64(v: f64) -> Result<f64, DigestError> {
    if !v.is_finite() {
        return Err(DigestError::NonFiniteNumber);
    }
    Ok(if v == 0.0 { 0.0 } else { v })
}

/// Format a finite `f64` using Python `json.dumps` / CPython `dtoa` rules so Rust
/// and Python canonical JSON bytes match byte-for-byte:
/// - `-0.0` normalizes to `"0.0"`
/// - `1e-4 <= |x| < 1e16` uses fixed-point decimal (with trailing `.0` if integral)
/// - `|x| < 1e-4` or `|x| >= 1e16` uses scientific notation with explicit `e+` / `e-`
///   and minimum 2-digit exponent (e.g. `1e+16`, `1e-05`, `1e-06`).
fn write_python_canonical_f64(out: &mut Vec<u8>, value: f64) -> Result<(), DigestError> {
    let normalized = normalize_finite_f64(value)?;
    if normalized == 0.0 {
        out.extend_from_slice(b"0.0");
        return Ok(());
    }
    let negative = normalized.is_sign_negative();
    let abs_val = normalized.abs();
    // Use serde_json (ryu) to obtain the exact shortest round-trip decimal digits.
    let raw = serde_json::to_string(&abs_val).map_err(|_| DigestError::NonFiniteNumber)?;
    let (mantissa_str, raw_exp): (&str, i32) = match raw.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().map_err(|_| DigestError::NonFiniteNumber)?),
        None => (raw.as_str(), 0),
    };

    // Extract significant digits and compute scientific exponent `exp` where
    // `abs_val = d0.d1d2... * 10^exp` and `d0 != '0'`.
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
    let trimmed = &digits[leading_zeros..];
    let trimmed = trimmed.trim_end_matches('0');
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
        use std::io::Write;
        if abs_exp < 10 {
            let _ = write!(out, "0{abs_exp}");
        } else {
            let _ = write!(out, "{abs_exp}");
        }
    }
    Ok(())
}

impl CanonicalValue {
    /// Construct a validated `CanonicalValue::Float`, normalizing `-0.0` to `0.0`
    /// and rejecting `NaN` / `+/-Inf`.
    pub fn from_f64(value: f64) -> Result<Self, DigestError> {
        Ok(Self::Float(normalize_finite_f64(value)?))
    }

    /// Convert a [`serde_json::Value`] into a validated [`CanonicalValue`] with
    /// recursively sorted object keys and bounded nesting depth.
    pub fn from_json_value(value: &Value) -> Result<Self, DigestError> {
        let mut budget = Budget::new();
        Self::from_json_inner(value, 0, &mut budget)
    }

    fn from_json_inner(
        value: &Value,
        depth: usize,
        budget: &mut Budget,
    ) -> Result<Self, DigestError> {
        budget.charge_node()?;
        match value {
            Value::Null => Ok(Self::Null),
            Value::Bool(b) => Ok(Self::Bool(*b)),
            Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    Ok(Self::Uint(u))
                } else if let Some(i) = n.as_i64() {
                    Ok(Self::Int(i))
                } else if let Some(f) = n.as_f64() {
                    Self::from_f64(f)
                } else {
                    Err(DigestError::NonFiniteNumber)
                }
            }
            Value::String(s) => {
                budget.charge_bytes(s.len())?;
                Ok(Self::String(s.clone()))
            }
            Value::Array(items) => {
                let next_depth = depth + 1;
                if next_depth > MAX_DEPTH {
                    return Err(DigestError::DepthLimitExceeded {
                        max_depth: MAX_DEPTH,
                    });
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::from_json_inner(item, next_depth, budget)?);
                }
                Ok(Self::Array(out))
            }
            Value::Object(map) => {
                let next_depth = depth + 1;
                if next_depth > MAX_DEPTH {
                    return Err(DigestError::DepthLimitExceeded {
                        max_depth: MAX_DEPTH,
                    });
                }
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    validate_object_key(k)?;
                    budget.charge_bytes(k.len())?;
                    let canonical = Self::from_json_inner(v, next_depth, budget)?;
                    if out.insert(k.clone(), canonical).is_some() {
                        return Err(DigestError::DuplicateKey { key: k.clone() });
                    }
                }
                Ok(Self::Object(out))
            }
        }
    }

    /// Convert this [`CanonicalValue`] back into a [`serde_json::Value`].
    pub fn to_json_value(&self) -> Result<Value, DigestError> {
        self.to_json_inner(0)
    }

    fn to_json_inner(&self, depth: usize) -> Result<Value, DigestError> {
        match self {
            Self::Null => Ok(Value::Null),
            Self::Bool(b) => Ok(Value::Bool(*b)),
            Self::Int(i) => Ok(Value::Number(Number::from(*i))),
            Self::Uint(u) => Ok(Value::Number(Number::from(*u))),
            Self::Float(f) => {
                let normalized = normalize_finite_f64(*f)?;
                let n = Number::from_f64(normalized).ok_or(DigestError::NonFiniteNumber)?;
                Ok(Value::Number(n))
            }
            Self::String(s) => Ok(Value::String(s.clone())),
            Self::Array(items) => {
                let next_depth = depth + 1;
                if next_depth > MAX_DEPTH {
                    return Err(DigestError::DepthLimitExceeded {
                        max_depth: MAX_DEPTH,
                    });
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.to_json_inner(next_depth)?);
                }
                Ok(Value::Array(out))
            }
            Self::Object(map) => {
                let next_depth = depth + 1;
                if next_depth > MAX_DEPTH {
                    return Err(DigestError::DepthLimitExceeded {
                        max_depth: MAX_DEPTH,
                    });
                }
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    validate_object_key(k)?;
                    out.insert(k.clone(), v.to_json_inner(next_depth)?);
                }
                Ok(Value::Object(out))
            }
        }
    }

    /// Serialize this [`CanonicalValue`] into compact RFC 8259 canonical JSON bytes
    /// with recursively sorted keys and preserved array order.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, DigestError> {
        let mut out = Vec::new();
        let mut nodes = 0usize;
        self.write_canonical(&mut out, 0, &mut nodes)?;
        Ok(out)
    }

    fn write_canonical(
        &self,
        out: &mut Vec<u8>,
        depth: usize,
        nodes: &mut usize,
    ) -> Result<(), DigestError> {
        *nodes += 1;
        if *nodes > MAX_CANONICAL_NODES {
            return Err(DigestError::NodeLimitExceeded {
                max_nodes: MAX_CANONICAL_NODES,
            });
        }
        match self {
            Self::Null => out.extend_from_slice(b"null"),
            Self::Bool(true) => out.extend_from_slice(b"true"),
            Self::Bool(false) => out.extend_from_slice(b"false"),
            Self::Int(i) => {
                use std::io::Write;
                let _ = write!(out, "{i}");
            }
            Self::Uint(u) => {
                use std::io::Write;
                let _ = write!(out, "{u}");
            }
            Self::Float(f) => {
                write_python_canonical_f64(out, *f)?;
            }
            Self::String(s) => {
                serde_json::to_writer(&mut *out, s)
                    .map_err(|e| DigestError::JsonSyntax(e.to_string()))?;
            }
            Self::Array(items) => {
                let next_depth = depth + 1;
                if next_depth > MAX_DEPTH {
                    return Err(DigestError::DepthLimitExceeded {
                        max_depth: MAX_DEPTH,
                    });
                }
                out.push(b'[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(b',');
                    }
                    item.write_canonical(out, next_depth, nodes)?;
                }
                out.push(b']');
            }
            Self::Object(map) => {
                let next_depth = depth + 1;
                if next_depth > MAX_DEPTH {
                    return Err(DigestError::DepthLimitExceeded {
                        max_depth: MAX_DEPTH,
                    });
                }
                out.push(b'{');
                for (idx, (k, v)) in map.iter().enumerate() {
                    validate_object_key(k)?;
                    if idx > 0 {
                        out.push(b',');
                    }
                    serde_json::to_writer(&mut *out, k)
                        .map_err(|e| DigestError::JsonSyntax(e.to_string()))?;
                    out.push(b':');
                    v.write_canonical(out, next_depth, nodes)?;
                }
                out.push(b'}');
            }
        }
        if out.len() > MAX_EXPANDED_BYTES {
            return Err(DigestError::ExpandedSizeExceeded {
                max_bytes: MAX_EXPANDED_BYTES,
            });
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Strict RFC 8259 JSON Parser (Exact Integer Bounds, -0 -> 0, Duplicate Keys,
// Depth <= 32, BOMs, DoS Budgets)
// ---------------------------------------------------------------------------

struct StrictJsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
    expanded_bytes: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            nodes: 0,
            expanded_bytes: 0,
        }
    }

    fn charge_node(&mut self) -> Result<(), DigestError> {
        self.nodes += 1;
        if self.nodes > MAX_CANONICAL_NODES {
            return Err(DigestError::NodeLimitExceeded {
                max_nodes: MAX_CANONICAL_NODES,
            });
        }
        Ok(())
    }

    fn charge_bytes(&mut self, len: usize) -> Result<(), DigestError> {
        self.expanded_bytes = self.expanded_bytes.saturating_add(len);
        if self.expanded_bytes > MAX_EXPANDED_BYTES {
            return Err(DigestError::ExpandedSizeExceeded {
                max_bytes: MAX_EXPANDED_BYTES,
            });
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root(mut self) -> Result<CanonicalValue, DigestError> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(DigestError::TrailingJsonData);
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<CanonicalValue, DigestError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(DigestError::JsonSyntax("unexpected end of JSON input".into()));
        };
        match b {
            b'n' => {
                self.charge_node()?;
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(CanonicalValue::Null)
                } else {
                    Err(DigestError::JsonSyntax("invalid literal".into()))
                }
            }
            b't' => {
                self.charge_node()?;
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(CanonicalValue::Bool(true))
                } else {
                    Err(DigestError::JsonSyntax("invalid literal".into()))
                }
            }
            b'f' => {
                self.charge_node()?;
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(CanonicalValue::Bool(false))
                } else {
                    Err(DigestError::JsonSyntax("invalid literal".into()))
                }
            }
            b'"' => {
                self.charge_node()?;
                let s = self.parse_string()?;
                self.charge_bytes(s.len())?;
                Ok(CanonicalValue::String(s))
            }
            b'-' | b'0'..=b'9' => {
                self.charge_node()?;
                self.parse_number()
            }
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            _ => Err(DigestError::JsonSyntax(format!(
                "unexpected byte 0x{b:02x} at offset {}",
                self.pos
            ))),
        }
    }

    fn parse_string(&mut self) -> Result<String, DigestError> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(DigestError::JsonSyntax("expected '\"'".into()));
        }
        self.pos += 1;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'\\' {
                self.pos += 2;
                if self.pos > self.bytes.len() {
                    return Err(DigestError::JsonSyntax("unterminated escape sequence".into()));
                }
                continue;
            }
            if b == b'"' {
                self.pos += 1;
                let slice = &self.src[start..self.pos];
                return serde_json::from_str::<String>(slice)
                    .map_err(|e| DigestError::JsonSyntax(e.to_string()));
            }
            if b < 0x20 {
                return Err(DigestError::JsonSyntax(
                    "unescaped control character in JSON string".into(),
                ));
            }
            self.pos += 1;
        }
        Err(DigestError::JsonSyntax("unterminated JSON string".into()))
    }

    fn parse_number(&mut self) -> Result<CanonicalValue, DigestError> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(DigestError::JsonSyntax("leading zero in JSON number".into()));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(DigestError::JsonSyntax("invalid JSON number".into()));
            }
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(DigestError::JsonSyntax(
                    "expected digit after decimal point".into(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(DigestError::JsonSyntax("expected digit in exponent".into()));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let token = &self.src[start..self.pos];
        if !is_float {
            // Exact RFC 8259 integer literal: normalize `-0` to integer `0` (matching Python
            // `json.loads("-0") == 0`), and reject out-of-range integers instead of silently
            // coercing to lossy `f64` (prevents SHA-256 digest collisions on >64-bit ints).
            if token == "-0" || token == "0" {
                return Ok(CanonicalValue::Uint(0));
            }
            if negative {
                let i = token.parse::<i64>().map_err(|_| DigestError::NonFiniteNumber)?;
                Ok(CanonicalValue::Int(i))
            } else {
                let u = token.parse::<u64>().map_err(|_| DigestError::NonFiniteNumber)?;
                Ok(CanonicalValue::Uint(u))
            }
        } else {
            let f = token
                .parse::<f64>()
                .map_err(|_| DigestError::NonFiniteNumber)?;
            CanonicalValue::from_f64(f)
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<CanonicalValue, DigestError> {
        self.charge_node()?;
        let next_depth = depth + 1;
        if next_depth > MAX_DEPTH {
            return Err(DigestError::DepthLimitExceeded {
                max_depth: MAX_DEPTH,
            });
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(CanonicalValue::Array(items));
        }
        loop {
            items.push(self.parse_value(next_depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(CanonicalValue::Array(items));
                }
                _ => {
                    return Err(DigestError::JsonSyntax(
                        "expected ',' or ']' in JSON array".into(),
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<CanonicalValue, DigestError> {
        self.charge_node()?;
        let next_depth = depth + 1;
        if next_depth > MAX_DEPTH {
            return Err(DigestError::DepthLimitExceeded {
                max_depth: MAX_DEPTH,
            });
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(CanonicalValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            validate_object_key(&key)?;
            self.charge_bytes(key.len())?;
            if entries.contains_key(&key) {
                return Err(DigestError::DuplicateKey { key });
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(DigestError::JsonSyntax("expected ':' after object key".into()));
            }
            self.pos += 1;
            let val = self.parse_value(next_depth)?;
            entries.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(CanonicalValue::Object(entries));
                }
                _ => {
                    return Err(DigestError::JsonSyntax(
                        "expected ',' or '}' in JSON object".into(),
                    ));
                }
            }
        }
    }
}

/// Strictly parse raw JSON bytes into a [`CanonicalValue`].
///
/// Enforces:
/// - Size `<= MAX_INPUT_BYTES` (2 MiB)
/// - Strict UTF-8 with no UTF-8 / UTF-16 / UTF-32 BOM
/// - Zero duplicate object keys at any nesting depth
/// - Exact `i64`/`u64` integer bounds (rejects >64-bit integer literals instead of lossy `f64` coercion)
/// - Normalizes JSON integer `-0` to `0` (`b"0"`) and float `-0.0` to `0.0` (`b"0.0"`)
/// - Nesting depth `<= MAX_DEPTH` (32), node budget, expanded byte budget
/// - Rejection of YAML merge keys (`<<`), embedded NUL in keys, non-finite numbers,
///   and trailing tokens.
pub fn parse_strict_json_bytes(bytes: &[u8]) -> Result<CanonicalValue, DigestError> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(DigestError::InputTooLarge {
            limit: MAX_INPUT_BYTES,
        });
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF])
        || bytes.starts_with(&[0xFF, 0xFE])
        || bytes.starts_with(&[0xFE, 0xFF])
        || bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
    {
        return Err(DigestError::ByteOrderMarkForbidden);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| DigestError::InvalidUtf8)?;
    parse_strict_json_str(text)
}

/// Strictly parse a JSON string into a [`CanonicalValue`], rejecting duplicate keys,
/// BOMs, depth > 32, out-of-range integer literals, merge keys, NUL keys, and trailing tokens.
pub fn parse_strict_json_str(text: &str) -> Result<CanonicalValue, DigestError> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(DigestError::InputTooLarge {
            limit: MAX_INPUT_BYTES,
        });
    }
    if text.starts_with('\u{FEFF}') {
        return Err(DigestError::ByteOrderMarkForbidden);
    }
    StrictJsonParser::new(text).parse_root()
}

// ---------------------------------------------------------------------------
// Public Config Digest V2 API
// ---------------------------------------------------------------------------

/// Compute compact canonical JSON bytes for any [`serde_json::Value`].
///
/// - Recursively sorts ALL JSON object keys at every nesting depth by UTF-8 / Unicode
///   scalar order (independent of `serde_json`'s `preserve_order` feature).
/// - Strictly preserves array element order.
/// - Normalizes `-0.0` to `0.0`.
/// - Rejects non-finite numbers, nesting depth > 32, YAML merge keys (`<<`), embedded
///   NUL bytes in object keys, and excessive node/byte counts.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, DigestError> {
    CanonicalValue::from_json_value(value)?.to_canonical_json_bytes()
}

/// Compute lowercase hexadecimal SHA-256 over arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in digest {
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 0x0f) as usize] as char);
    }
    hex
}

/// Compute a domain-separated Digest V2 (`hex_lower(SHA-256(domain || "\n" || canonical_json_bytes))`).
pub fn domain_digest_v2(domain: &str, value: &Value) -> Result<String, DigestError> {
    if domain.is_empty() || domain.contains('\n') || domain.as_bytes().contains(&0) {
        return Err(DigestError::InvalidFieldValue {
            context: "domain_digest_v2",
            field: "domain",
            detail: "domain tag must be non-empty and free of newlines or NUL bytes".into(),
        });
    }
    let canonical = canonical_json_bytes(value)?;
    Ok(domain_digest_from_bytes(domain, &canonical))
}

fn domain_digest_from_bytes(domain: &str, canonical_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\n");
    hasher.update(canonical_bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in digest {
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 0x0f) as usize] as char);
    }
    hex
}

/// Compute Config Digest V2 for a single proxy node definition (`cm-digest-v2:proxy-def`).
///
/// Validates that `node` is a JSON object carrying non-empty string `"name"` and `"type"`
/// fields (without embedded NUL bytes) and hashes its recursively key-sorted canonical JSON.
pub fn node_digest_v2(node: &Value) -> Result<String, DigestError> {
    let obj = node.as_object().ok_or_else(|| DigestError::InvalidStructure {
        context: "proxy node",
        detail: "expected JSON object".into(),
    })?;
    let name = require_non_empty_str(obj, "proxy node", "name")?;
    let kind = require_non_empty_str(obj, "proxy node", "type")?;
    if name.as_bytes().contains(&0) {
        return Err(DigestError::InvalidFieldValue {
            context: "proxy node",
            field: "name",
            detail: "embedded NUL byte is forbidden".into(),
        });
    }
    if kind.as_bytes().contains(&0) {
        return Err(DigestError::InvalidFieldValue {
            context: "proxy node",
            field: "type",
            detail: "embedded NUL byte is forbidden".into(),
        });
    }
    domain_digest_v2(DOMAIN_PROXY_DEF, node)
}

/// Compute Config Digest V2 for a proxy group together with its ordered member node definitions
/// (`cm-digest-v2:managed-failover`).
///
/// - Recursively sorts keys inside both `group` and every resolved member node (so top-level
///   and nested key reordering, as well as declaration ordering in `proxies`, produce the exact
///   same digest).
/// - Preserves `group["proxies"]` array order so member priority swaps always produce a
///   different digest.
/// - Rejects reserved built-in members (`DIRECT`, `REJECT`, `GLOBAL`, `PASS`, `COMPATIBLE`),
///   duplicate member names, duplicate proxy names in `proxies`, and missing member references.
pub fn group_digest_v2(group: &Value, proxies: &[Value]) -> Result<String, DigestError> {
    let group_obj = group
        .as_object()
        .ok_or_else(|| DigestError::InvalidStructure {
            context: "proxy group",
            detail: "expected JSON object".into(),
        })?;
    let group_name = require_non_empty_str(group_obj, "proxy group", "name")?;
    validate_digest_name(group_name, "proxy group")?;
    let group_type = require_non_empty_str(group_obj, "proxy group", "type")?;
    if group_type.as_bytes().contains(&0) {
        return Err(DigestError::InvalidFieldValue {
            context: "proxy group",
            field: "type",
            detail: "embedded NUL byte is forbidden".into(),
        });
    }

    let members_arr = group_obj
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or(DigestError::MissingField {
            context: "proxy group",
            field: "proxies",
        })?;
    if members_arr.is_empty() {
        return Err(DigestError::InvalidFieldValue {
            context: "proxy group",
            field: "proxies",
            detail: "member list must not be empty".into(),
        });
    }

    // Index proxy definitions by unique name so unrelated proxy ordering never affects the digest.
    let mut proxy_index: BTreeMap<&str, (&str, &Value)> = BTreeMap::new();
    for proxy in proxies {
        let pobj = proxy
            .as_object()
            .ok_or_else(|| DigestError::InvalidStructure {
                context: "proxies",
                detail: "each proxy definition must be a JSON object".into(),
            })?;
        let pname = require_non_empty_str(pobj, "proxy node", "name")?;
        let ptype = require_non_empty_str(pobj, "proxy node", "type")?;
        if proxy_index.insert(pname, (ptype, proxy)).is_some() {
            return Err(DigestError::DuplicateName {
                context: "proxies",
                name: pname.to_string(),
            });
        }
    }

    let mut seen_members = BTreeSet::new();
    let mut resolved_members = Vec::with_capacity(members_arr.len());
    for entry in members_arr {
        let member = entry
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DigestError::InvalidFieldValue {
                context: "proxy group",
                field: "proxies",
                detail: "every member name must be a non-empty string".into(),
            })?;
        validate_digest_name(member, "proxy group member")?;
        if !seen_members.insert(member) {
            return Err(DigestError::DuplicateName {
                context: "proxy group members",
                name: member.to_string(),
            });
        }
        let (member_type, member_node) =
            proxy_index
                .get(member)
                .ok_or_else(|| DigestError::UnknownMember {
                    group: group_name.to_string(),
                    member: member.to_string(),
                })?;
        let def_sha256 = node_digest_v2(member_node)?;
        let mut rec = Map::new();
        rec.insert("name".into(), Value::String(member.to_string()));
        rec.insert(
            "type".into(),
            Value::String(member_type.to_ascii_lowercase()),
        );
        rec.insert("def_sha256".into(), Value::String(def_sha256));
        resolved_members.push(Value::Object(rec));
    }

    let mut payload = Map::new();
    payload.insert("v".into(), Value::Number(Number::from(2u64)));
    payload.insert("kind".into(), Value::String("managed-failover".into()));
    payload.insert("group".into(), group.clone());
    payload.insert("members".into(), Value::Array(resolved_members));

    domain_digest_v2(DOMAIN_MANAGED_FAILOVER, &Value::Object(payload))
}

/// Compute Config Digest V2 for an external Clash Verge failover trust pin
/// (`cm-digest-v2:external-failover`), preserving exact member priority order.
pub fn external_failover_digest_v2(
    entry_group: &str,
    fallback_group: &str,
    test_url: &str,
    ordered_members: &[Value],
) -> Result<String, DigestError> {
    validate_digest_name(entry_group, "external failover entry group")?;
    validate_digest_name(fallback_group, "external failover fallback group")?;
    if test_url.as_bytes().contains(&0) {
        return Err(DigestError::InvalidFieldValue {
            context: "external failover",
            field: "test_url",
            detail: "embedded NUL byte is forbidden".into(),
        });
    }
    if !(MIN_FALLBACK_MEMBERS..=MAX_FALLBACK_MEMBERS).contains(&ordered_members.len()) {
        return Err(DigestError::InvalidFieldValue {
            context: "external failover",
            field: "members",
            detail: format!(
                "expected {MIN_FALLBACK_MEMBERS}..={MAX_FALLBACK_MEMBERS} members, got {}",
                ordered_members.len()
            ),
        });
    }

    let mut seen = BTreeSet::new();
    let mut members = Vec::with_capacity(ordered_members.len());
    for node in ordered_members {
        let obj = node
            .as_object()
            .ok_or_else(|| DigestError::InvalidStructure {
                context: "external failover member",
                detail: "expected JSON object".into(),
            })?;
        let name = require_non_empty_str(obj, "external failover member", "name")?;
        validate_digest_name(name, "external failover member")?;
        if !seen.insert(name) {
            return Err(DigestError::DuplicateName {
                context: "external failover members",
                name: name.to_string(),
            });
        }
        let kind = require_non_empty_str(obj, "external failover member", "type")?;
        let def_sha256 = node_digest_v2(node)?;
        let mut rec = Map::new();
        rec.insert("name".into(), Value::String(name.to_string()));
        rec.insert("type".into(), Value::String(kind.to_ascii_lowercase()));
        rec.insert("def_sha256".into(), Value::String(def_sha256));
        members.push(Value::Object(rec));
    }

    let mut payload = Map::new();
    payload.insert("v".into(), Value::Number(Number::from(2u64)));
    payload.insert("kind".into(), Value::String("external-failover".into()));
    payload.insert("group".into(), Value::String(entry_group.to_string()));
    payload.insert("fallback".into(), Value::String(fallback_group.to_string()));
    payload.insert("test_url".into(), Value::String(test_url.to_string()));
    payload.insert("members".into(), Value::Array(members));

    domain_digest_v2(DOMAIN_EXTERNAL_FAILOVER, &Value::Object(payload))
}

/// Compute Config Digest V2 over a sanitized built-in Mihomo configuration
/// (`cm-digest-v2:managed-config`).
///
/// Indexes `proxies` by unique node name (so permuting unrelated proxy declarations
/// preserves the digest) while strictly preserving array ordering for `proxy-groups`,
/// `rules`, `listeners`, and DNS lists.
pub fn managed_config_digest_v2(sanitized_config: &Value) -> Result<String, DigestError> {
    let obj = sanitized_config
        .as_object()
        .ok_or_else(|| DigestError::InvalidStructure {
            context: "managed config",
            detail: "expected JSON object".into(),
        })?;
    let proxies = obj
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or(DigestError::MissingField {
            context: "managed config",
            field: "proxies",
        })?;

    let mut proxies_by_name = Map::new();
    for node in proxies {
        let nobj = node
            .as_object()
            .ok_or_else(|| DigestError::InvalidStructure {
                context: "managed config proxies",
                detail: "expected JSON object".into(),
            })?;
        let name = require_non_empty_str(nobj, "managed config proxy", "name")?;
        if proxies_by_name.insert(name.to_string(), node.clone()).is_some() {
            return Err(DigestError::DuplicateName {
                context: "managed config proxies",
                name: name.to_string(),
            });
        }
    }

    let mut payload = obj.clone();
    payload.insert("proxies".into(), Value::Object(proxies_by_name));
    payload.insert("v".into(), Value::Number(Number::from(2u64)));
    payload.insert("kind".into(), Value::String("managed-config".into()));

    domain_digest_v2(DOMAIN_MANAGED_CONFIG, &Value::Object(payload))
}

fn validate_digest_name(name: &str, context: &'static str) -> Result<(), DigestError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name == "<<"
        || name.trim() != name
        || name.as_bytes().contains(&0)
    {
        return Err(DigestError::InvalidFieldValue {
            context,
            field: "name",
            detail: "name must be non-empty, trimmed, not '.'/'..'/'<<', and free of NUL bytes"
                .into(),
        });
    }
    if is_reserved_proxy_name(name) {
        return Err(DigestError::ReservedNameForbidden {
            context,
            name: name.to_string(),
        });
    }
    Ok(())
}

/// Strictly parse raw JSON bytes (rejecting duplicate keys, BOMs, and out-of-range
/// integers before schema inspection) and sanitize into a minimal safe `mode: "global"`
/// built-in Mihomo configuration compatible with `ipc::validate_helper_config_payload`.
pub fn sanitize_managed_config_bytes(bytes: &[u8]) -> Result<Value, DigestError> {
    let canonical = parse_strict_json_bytes(bytes)?;
    let value = canonical.to_json_value()?;
    sanitize_managed_config(&value)
}

// ---------------------------------------------------------------------------
// Strict Minimal Built-in Mihomo Sanitizer
// ---------------------------------------------------------------------------

/// Validate and sanitize user-imported proxy nodes and groups into a minimal safe
/// `mode: "global"` built-in Mihomo JSON configuration.
///
/// Accepted top-level keys in `input`:
/// - `proxies` (required): non-empty array of `vless` or `trojan` node objects.
/// - `proxy-groups` (required): non-empty array of `select` or `fallback` group objects.
/// - `proxy-server-nameserver` (optional) or `dns: { proxy-server-nameserver: [...] }`
///   (optional, mutually exclusive): non-empty list of validated global IP literals or
///   IP-literal DoH (`https://`) / DoT (`tls://`) endpoints. Defaults to explicit IP-literal
///   DoH (`1.1.1.1`, `1.0.0.1`) when omitted; never allows empty or system DNS fallback.
/// - `entry-group` (optional): explicit root `select` group name.
/// - `listeners` (optional): at most one dedicated `127.0.0.1` (`7893` or `17893`) mixed
///   listener used strictly to identify the entry group; any other listener is hard-rejected.
/// - `ipv6` (optional bool, default `false`).
///
/// Hard-rejects:
/// - `skip-cert-verify: true`
/// - `DIRECT`/`REJECT`/`REJECT-DROP`/`GLOBAL`/`PASS`/`COMPATIBLE` in proxy groups or names
/// - Cycles or nesting/graph depth > 32
/// - `proxy-providers`, `rule-providers`, `tun`, `allow-lan`, `script`, arbitrary listeners
/// - Any unknown top-level or nested field.
pub fn sanitize_managed_config(input: &Value) -> Result<Value, DigestError> {
    // 1. Pre-validate structural canonical safety (depth <= 32, finite numbers, no `<<` or NUL keys).
    let _ = CanonicalValue::from_json_value(input)?;

    let root = input
        .as_object()
        .ok_or_else(|| DigestError::InvalidStructure {
            context: "managed config input",
            detail: "top-level value must be a JSON object".into(),
        })?;

    // 2. Enforce strict top-level key whitelist with explicit rejection of dangerous keys.
    for key in root.keys() {
        if EXPLICITLY_FORBIDDEN_TOP_LEVEL_FIELDS.contains(&key.as_str()) {
            return Err(DigestError::ForbiddenField {
                context: "managed config input",
                field: key.clone(),
            });
        }
        if !ALLOWED_TOP_LEVEL_INPUT_FIELDS.contains(&key.as_str()) {
            return Err(DigestError::UnknownField {
                context: "managed config input",
                field: key.clone(),
            });
        }
    }

    // 3. Validate optional `ipv6` boolean.
    let ipv6 = match root.get("ipv6") {
        None => false,
        Some(v) => v.as_bool().ok_or_else(|| DigestError::InvalidFieldValue {
            context: "managed config input",
            field: "ipv6",
            detail: "expected boolean".into(),
        })?,
    };

    // 4. Validate optional `entry-group` and `listeners` (rejecting any arbitrary listener).
    let explicit_entry = match root.get("entry-group") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| DigestError::InvalidFieldValue {
                context: "managed config input",
                field: "entry-group",
                detail: "expected string".into(),
            })?;
            validate_identifier(s, "entry-group")?;
            Some(s.to_string())
        }
    };
    let listener_entry = match root.get("listeners") {
        None => None,
        Some(v) => Some(validate_input_listeners(v)?),
    };
    if let (Some(a), Some(b)) = (&explicit_entry, &listener_entry) {
        if a != b {
            return Err(DigestError::InvalidFieldValue {
                context: "managed config input",
                field: "entry-group",
                detail: "entry-group conflicts with listeners[0].proxy".into(),
            });
        }
    }
    let declared_entry = explicit_entry.or(listener_entry);

    // 5. Validate all proxy nodes strictly against VLESS / Trojan whitelists.
    let raw_proxies = root
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or(DigestError::MissingField {
            context: "managed config input",
            field: "proxies",
        })?;
    if raw_proxies.is_empty() {
        return Err(DigestError::InvalidFieldValue {
            context: "managed config input",
            field: "proxies",
            detail: "at least one proxy node is required".into(),
        });
    }
    if raw_proxies.len() > MAX_PROXIES {
        return Err(DigestError::InvalidFieldValue {
            context: "managed config input",
            field: "proxies",
            detail: format!("proxy count exceeds maximum of {MAX_PROXIES}"),
        });
    }

    let mut proxy_names = BTreeSet::new();
    let mut sanitized_proxies = Vec::with_capacity(raw_proxies.len());
    let mut all_servers_are_ip = true;
    for raw_node in raw_proxies {
        let obj = raw_node
            .as_object()
            .ok_or_else(|| DigestError::InvalidStructure {
                context: "proxies",
                detail: "each proxy entry must be a JSON object".into(),
            })?;
        let node_type = require_non_empty_str(obj, "proxy node", "type")?;
        let (name, server_is_ip, sanitized) = match node_type {
            "vless" => sanitize_vless_node(obj)?,
            "trojan" => sanitize_trojan_node(obj)?,
            other => {
                return Err(DigestError::InvalidFieldValue {
                    context: "proxy node",
                    field: "type",
                    detail: format!(
                        "unsupported proxy type {other:?}; only 'vless' and 'trojan' are permitted"
                    ),
                });
            }
        };
        if !server_is_ip {
            all_servers_are_ip = false;
        }
        if !proxy_names.insert(name.clone()) {
            return Err(DigestError::DuplicateName {
                context: "proxies",
                name,
            });
        }
        sanitized_proxies.push(sanitized);
    }

    // 6. Validate optional bootstrap DNS (`proxy-server-nameserver` or `dns.proxy-server-nameserver`).
    // Tier 1 (`ip_only_zero_bootstrap_dns`): defaults to `["tcp://127.0.0.1:1"]` when all proxy
    // servers are IP literals. Tier 2 (`explicit_bootstrap_dns`): requires IP-literal DoH/DoT only.
    let bootstrap_nameservers = extract_bootstrap_nameservers(root, all_servers_are_ip)?;

    // 7. Validate all proxy-groups, names, membership, DAG acyclicity, and bounded depth.
    let raw_groups = root
        .get("proxy-groups")
        .and_then(Value::as_array)
        .ok_or(DigestError::MissingField {
            context: "managed config input",
            field: "proxy-groups",
        })?;
    if raw_groups.is_empty() {
        return Err(DigestError::InvalidFieldValue {
            context: "managed config input",
            field: "proxy-groups",
            detail: "at least one proxy group is required".into(),
        });
    }
    if raw_groups.len() > MAX_GROUPS {
        return Err(DigestError::InvalidFieldValue {
            context: "managed config input",
            field: "proxy-groups",
            detail: format!("proxy-group count exceeds maximum of {MAX_GROUPS}"),
        });
    }

    // First pass: collect unique group names and ensure zero collision with proxy names.
    let mut group_names = BTreeSet::new();
    for raw_group in raw_groups {
        let obj = raw_group
            .as_object()
            .ok_or_else(|| DigestError::InvalidStructure {
                context: "proxy-groups",
                detail: "each proxy group must be a JSON object".into(),
            })?;
        let name = require_non_empty_str(obj, "proxy group", "name")?;
        validate_identifier(name, "proxy group")?;
        if proxy_names.contains(name) || !group_names.insert(name.to_string()) {
            return Err(DigestError::DuplicateName {
                context: "proxy-groups",
                name: name.to_string(),
            });
        }
    }

    // Second pass: strictly validate every group against its type whitelist and references.
    let mut group_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut group_types: BTreeMap<String, String> = BTreeMap::new();
    let mut referenced_groups = BTreeSet::new();
    let mut sanitized_groups = Vec::with_capacity(raw_groups.len() + 1);

    for raw_group in raw_groups {
        let obj = raw_group.as_object().expect("validated in first pass");
        let (gname, gtype, members, sanitized_group) =
            sanitize_proxy_group(obj, &proxy_names, &group_names)?;
        for member in &members {
            if group_names.contains(member) {
                referenced_groups.insert(member.clone());
            }
        }
        group_edges.insert(gname.clone(), members);
        group_types.insert(gname, gtype);
        sanitized_groups.push(sanitized_group);
    }

    // Check cycle freedom and resolution depth <= MAX_GROUP_DAG_DEPTH (counting leaf hop).
    check_group_dag(&group_edges, &proxy_names)?;

    // 8. Resolve the single root `select` entry group.
    // Note: The root Protection Helper synthesizes the locked `GLOBAL -> [entry_group]`
    // selector, `external-controller: ""`, `external-controller-unix`, `authentication`,
    // `skip-auth-prefixes: []`, and `listeners[0].users` directly from CSPRNG credentials
    // when materializing `/private/var/run/clash-monitor-<uid>/cfg/config.json`.
    let entry_group = resolve_entry_group(declared_entry, &group_types, &referenced_groups)?;

    // 9. Assemble the minimal safe `mode: global` gateway->helper IR JSON configuration.
    let mut profile = Map::new();
    profile.insert("store-selected".into(), Value::Bool(false));
    profile.insert("store-fake-ip".into(), Value::Bool(false));

    let mut tun = Map::new();
    tun.insert("enable".into(), Value::Bool(false));
    tun.insert("auto-route".into(), Value::Bool(false));
    tun.insert("auto-detect-interface".into(), Value::Bool(false));

    let mut fallback_filter = Map::new();
    fallback_filter.insert("geoip".into(), Value::Bool(false));

    let mut dns = Map::new();
    dns.insert("enable".into(), Value::Bool(true));
    dns.insert("ipv6".into(), Value::Bool(ipv6));
    dns.insert("use-hosts".into(), Value::Bool(false));
    dns.insert("use-system-hosts".into(), Value::Bool(false));
    dns.insert("enhanced-mode".into(), Value::String("redir-host".into()));
    dns.insert("prefer-h3".into(), Value::Bool(false));
    dns.insert("respect-rules".into(), Value::Bool(false));
    dns.insert("fallback".into(), Value::Array(Vec::new()));
    dns.insert("fallback-filter".into(), Value::Object(fallback_filter));
    dns.insert(
        "default-nameserver".into(),
        Value::Array(vec![Value::String(FAIL_CLOSED_DEFAULT_NAMESERVER.into())]),
    );
    dns.insert(
        "nameserver".into(),
        Value::Array(
            PROXY_BUSINESS_NAMESERVERS
                .iter()
                .map(|s| Value::String((*s).into()))
                .collect(),
        ),
    );
    dns.insert(
        "proxy-server-nameserver".into(),
        Value::Array(bootstrap_nameservers.into_iter().map(Value::String).collect()),
    );

    let mut listener = Map::new();
    listener.insert("name".into(), Value::String("protected-gateway".into()));
    listener.insert("type".into(), Value::String("mixed".into()));
    listener.insert("listen".into(), Value::String(MANAGED_LISTENER_ADDR.into()));
    listener.insert(
        "port".into(),
        Value::Number(Number::from(MANAGED_LISTENER_PORT)),
    );
    listener.insert("proxy".into(), Value::String(entry_group));
    listener.insert("udp".into(), Value::Bool(false));

    let mut out = Map::new();
    out.insert("mode".into(), Value::String("global".into()));
    out.insert("allow-lan".into(), Value::Bool(false));
    out.insert(
        "bind-address".into(),
        Value::String(MANAGED_LISTENER_ADDR.into()),
    );
    out.insert("mixed-port".into(), Value::Number(Number::from(0u64)));
    out.insert("port".into(), Value::Number(Number::from(0u64)));
    out.insert("socks-port".into(), Value::Number(Number::from(0u64)));
    out.insert("redir-port".into(), Value::Number(Number::from(0u64)));
    out.insert("tproxy-port".into(), Value::Number(Number::from(0u64)));
    out.insert("log-level".into(), Value::String("warning".into()));
    out.insert("ipv6".into(), Value::Bool(ipv6));
    out.insert("find-process-mode".into(), Value::String("off".into()));
    out.insert("tcp-concurrent".into(), Value::Bool(false));
    out.insert("unified-delay".into(), Value::Bool(true));
    out.insert("geo-auto-update".into(), Value::Bool(false));
    out.insert("geodata-mode".into(), Value::Bool(false));
    out.insert("profile".into(), Value::Object(profile));
    out.insert("tun".into(), Value::Object(tun));
    out.insert("dns".into(), Value::Object(dns));
    out.insert("proxies".into(), Value::Array(sanitized_proxies));
    out.insert("proxy-groups".into(), Value::Array(sanitized_groups));
    out.insert("rules".into(), Value::Array(Vec::new()));
    out.insert("listeners".into(), Value::Array(vec![Value::Object(listener)]));

    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// Sanitizer Helpers: Nodes, Transports, Groups, DNS, Listeners
// ---------------------------------------------------------------------------

fn check_allowed_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    context: &'static str,
) -> Result<(), DigestError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(DigestError::UnknownField {
                context,
                field: key.clone(),
            });
        }
    }
    Ok(())
}

fn require_non_empty_str<'a>(
    obj: &'a Map<String, Value>,
    context: &'static str,
    field: &'static str,
) -> Result<&'a str, DigestError> {
    let val = obj
        .get(field)
        .ok_or(DigestError::MissingField { context, field })?;
    let s = val.as_str().ok_or_else(|| DigestError::InvalidFieldValue {
        context,
        field,
        detail: "expected string".into(),
    })?;
    if s.is_empty() {
        return Err(DigestError::InvalidFieldValue {
            context,
            field,
            detail: "must not be empty".into(),
        });
    }
    Ok(s)
}

fn require_port(
    obj: &Map<String, Value>,
    context: &'static str,
    field: &'static str,
) -> Result<u16, DigestError> {
    let val = obj
        .get(field)
        .ok_or(DigestError::MissingField { context, field })?;
    let port = val.as_u64().ok_or_else(|| DigestError::InvalidFieldValue {
        context,
        field,
        detail: "expected integer port in 1..=65535".into(),
    })?;
    if !(1..=65535).contains(&port) {
        return Err(DigestError::InvalidFieldValue {
            context,
            field,
            detail: "port out of range 1..=65535".into(),
        });
    }
    Ok(port as u16)
}

fn validate_skip_cert_verify(
    obj: &Map<String, Value>,
    node_name: &str,
    context: &'static str,
) -> Result<(), DigestError> {
    if let Some(val) = obj.get("skip-cert-verify") {
        match val.as_bool() {
            Some(false) => Ok(()),
            Some(true) => Err(DigestError::SkipCertVerifyForbidden {
                node: node_name.to_string(),
            }),
            None => Err(DigestError::InvalidFieldValue {
                context,
                field: "skip-cert-verify",
                detail: "expected boolean false".into(),
            }),
        }
    } else {
        Ok(())
    }
}

fn validate_optional_udp(obj: &Map<String, Value>, context: &'static str) -> Result<bool, DigestError> {
    match obj.get("udp") {
        None => Ok(false),
        Some(v) => match v.as_bool() {
            Some(false) => Ok(false),
            Some(true) => Err(DigestError::InvalidFieldValue {
                context,
                field: "udp",
                detail: "udp: true is forbidden in built-in managed Mihomo nodes".into(),
            }),
            None => Err(DigestError::InvalidFieldValue {
                context,
                field: "udp",
                detail: "expected boolean false".into(),
            }),
        },
    }
}

fn reject_session_placeholder(
    value: &str,
    context: &'static str,
    field: &'static str,
) -> Result<(), DigestError> {
    if value.contains(SESSION_AUTH_PLACEHOLDER_PREFIX) {
        return Err(DigestError::InvalidFieldValue {
            context,
            field,
            detail: "reserved internal session placeholder sentinel is forbidden".into(),
        });
    }
    Ok(())
}

fn validate_optional_network<'a>(
    obj: &'a Map<String, Value>,
    context: &'static str,
) -> Result<&'a str, DigestError> {
    match obj.get("network") {
        None => Ok("tcp"),
        Some(v) => {
            let s = v.as_str().ok_or_else(|| DigestError::InvalidFieldValue {
                context,
                field: "network",
                detail: "expected string".into(),
            })?;
            if !ALLOWED_NETWORKS.contains(&s) {
                return Err(DigestError::InvalidFieldValue {
                    context,
                    field: "network",
                    detail: format!("unsupported network {s:?}; allowed: tcp, ws, grpc"),
                });
            }
            Ok(s)
        }
    }
}

fn validate_optional_fingerprint<'a>(
    obj: &'a Map<String, Value>,
    context: &'static str,
) -> Result<Option<&'a str>, DigestError> {
    match obj.get("client-fingerprint") {
        None => Ok(None),
        Some(v) => {
            let s = v.as_str().ok_or_else(|| DigestError::InvalidFieldValue {
                context,
                field: "client-fingerprint",
                detail: "expected string".into(),
            })?;
            if !ALLOWED_UTLS_FINGERPRINTS.contains(&s) {
                return Err(DigestError::InvalidFieldValue {
                    context,
                    field: "client-fingerprint",
                    detail: format!("unsupported uTLS fingerprint {s:?}"),
                });
            }
            Ok(Some(s))
        }
    }
}

fn validate_optional_alpn(
    obj: &Map<String, Value>,
    context: &'static str,
) -> Result<Option<Vec<Value>>, DigestError> {
    let Some(val) = obj.get("alpn") else {
        return Ok(None);
    };
    let arr = val.as_array().ok_or_else(|| DigestError::InvalidFieldValue {
        context,
        field: "alpn",
        detail: "expected non-empty array of strings".into(),
    })?;
    if arr.is_empty() || arr.len() > ALLOWED_ALPN.len() {
        return Err(DigestError::InvalidFieldValue {
            context,
            field: "alpn",
            detail: "alpn must contain 1..=2 entries".into(),
        });
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let s = entry
            .as_str()
            .ok_or_else(|| DigestError::InvalidFieldValue {
                context,
                field: "alpn",
                detail: "alpn entries must be strings".into(),
            })?;
        if !ALLOWED_ALPN.contains(&s) {
            return Err(DigestError::InvalidFieldValue {
                context,
                field: "alpn",
                detail: format!("unsupported alpn entry {s:?}"),
            });
        }
        if !seen.insert(s) {
            return Err(DigestError::InvalidFieldValue {
                context,
                field: "alpn",
                detail: format!("duplicate alpn entry {s:?}"),
            });
        }
        out.push(Value::String(s.to_string()));
    }
    Ok(Some(out))
}

fn sanitize_vless_node(obj: &Map<String, Value>) -> Result<(String, bool, Value), DigestError> {
    check_allowed_keys(obj, ALLOWED_VLESS_FIELDS, "vless node")?;

    let name = require_non_empty_str(obj, "vless node", "name")?;
    validate_identifier(name, "vless node")?;

    let server = require_non_empty_str(obj, "vless node", "server")?;
    let server_is_ip = validate_server_host(server, "vless node")?;

    let port = require_port(obj, "vless node", "port")?;

    let uuid = require_non_empty_str(obj, "vless node", "uuid")?;
    validate_uuid_rfc4122(uuid)?;

    // Mandatory TLS for built-in VLESS nodes.
    let tls = obj
        .get("tls")
        .and_then(Value::as_bool)
        .ok_or(DigestError::InvalidFieldValue {
            context: "vless node",
            field: "tls",
            detail: "tls must be explicitly set to boolean true".into(),
        })?;
    if !tls {
        return Err(DigestError::InvalidFieldValue {
            context: "vless node",
            field: "tls",
            detail: "plaintext VLESS (tls: false) is forbidden".into(),
        });
    }

    validate_skip_cert_verify(obj, name, "vless node")?;
    let udp = validate_optional_udp(obj, "vless node")?;
    let network = validate_optional_network(obj, "vless node")?;
    let fingerprint = validate_optional_fingerprint(obj, "vless node")?;
    let alpn = validate_optional_alpn(obj, "vless node")?;

    let servername = match obj.get("servername") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| DigestError::InvalidFieldValue {
                context: "vless node",
                field: "servername",
                detail: "expected RFC 1123 hostname string".into(),
            })?;
            validate_sni_hostname(s, "vless node", "servername")?;
            Some(s)
        }
    };

    let flow = match obj.get("flow") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| DigestError::InvalidFieldValue {
                context: "vless node",
                field: "flow",
                detail: "expected string".into(),
            })?;
            if s != "" && s != "xtls-rprx-vision" {
                return Err(DigestError::InvalidFieldValue {
                    context: "vless node",
                    field: "flow",
                    detail: "only '' or 'xtls-rprx-vision' is permitted".into(),
                });
            }
            if !s.is_empty() && network != "tcp" {
                return Err(DigestError::InvalidFieldValue {
                    context: "vless node",
                    field: "flow",
                    detail: "xtls-rprx-vision flow is only valid with network 'tcp'".into(),
                });
            }
            Some(s)
        }
    };

    let packet_encoding = match obj.get("packet-encoding") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| DigestError::InvalidFieldValue {
                context: "vless node",
                field: "packet-encoding",
                detail: "expected string".into(),
            })?;
            if !matches!(s, "" | "xudp" | "packetaddr") {
                return Err(DigestError::InvalidFieldValue {
                    context: "vless node",
                    field: "packet-encoding",
                    detail: "allowed values: '', 'xudp', 'packetaddr'".into(),
                });
            }
            Some(s)
        }
    };

    let reality_opts = match obj.get("reality-opts") {
        None => None,
        Some(v) => {
            if network == "ws" {
                return Err(DigestError::InvalidFieldValue {
                    context: "vless node",
                    field: "reality-opts",
                    detail: "reality-opts is only permitted for 'tcp' or 'grpc' networks".into(),
                });
            }
            if servername.is_none() {
                return Err(DigestError::MissingField {
                    context: "vless node",
                    field: "servername",
                });
            }
            if fingerprint.is_none() {
                return Err(DigestError::MissingField {
                    context: "vless node",
                    field: "client-fingerprint",
                });
            }
            let rmap = v.as_object().ok_or_else(|| DigestError::InvalidFieldValue {
                context: "vless node",
                field: "reality-opts",
                detail: "expected JSON object".into(),
            })?;
            Some(sanitize_reality_opts(rmap)?)
        }
    };

    if server_is_ip && servername.is_none() {
        return Err(DigestError::MissingField {
            context: "vless node",
            field: "servername",
        });
    }

    let ws_opts = sanitize_optional_ws_opts(obj, network, "vless node")?;
    let grpc_opts = sanitize_optional_grpc_opts(obj, network, "vless node")?;

    let mut out = Map::new();
    out.insert("name".into(), Value::String(name.to_string()));
    out.insert("type".into(), Value::String("vless".into()));
    out.insert("server".into(), Value::String(server.to_string()));
    out.insert("port".into(), Value::Number(Number::from(port)));
    out.insert("uuid".into(), Value::String(uuid.to_string()));
    out.insert("tls".into(), Value::Bool(true));
    out.insert("network".into(), Value::String(network.to_string()));
    out.insert("udp".into(), Value::Bool(udp));
    out.insert("skip-cert-verify".into(), Value::Bool(false));
    if let Some(s) = servername {
        out.insert("servername".into(), Value::String(s.to_string()));
    }
    if let Some(s) = flow {
        out.insert("flow".into(), Value::String(s.to_string()));
    }
    if let Some(s) = fingerprint {
        out.insert("client-fingerprint".into(), Value::String(s.to_string()));
    }
    if let Some(list) = alpn {
        out.insert("alpn".into(), Value::Array(list));
    }
    if let Some(s) = packet_encoding {
        out.insert("packet-encoding".into(), Value::String(s.to_string()));
    }
    if let Some(opts) = reality_opts {
        out.insert("reality-opts".into(), opts);
    }
    if let Some(opts) = ws_opts {
        out.insert("ws-opts".into(), opts);
    }
    if let Some(opts) = grpc_opts {
        out.insert("grpc-opts".into(), opts);
    }

    Ok((name.to_string(), server_is_ip, Value::Object(out)))
}

fn sanitize_trojan_node(obj: &Map<String, Value>) -> Result<(String, bool, Value), DigestError> {
    check_allowed_keys(obj, ALLOWED_TROJAN_FIELDS, "trojan node")?;

    let name = require_non_empty_str(obj, "trojan node", "name")?;
    validate_identifier(name, "trojan node")?;

    let server = require_non_empty_str(obj, "trojan node", "server")?;
    let server_is_ip = validate_server_host(server, "trojan node")?;

    let port = require_port(obj, "trojan node", "port")?;

    let password = require_non_empty_str(obj, "trojan node", "password")?;
    if password.len() > 256 || password.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DigestError::InvalidFieldValue {
            context: "trojan node",
            field: "password",
            detail: "password must be 1..=256 bytes with no CR/LF/NUL/control characters".into(),
        });
    }
    reject_session_placeholder(password, "trojan node", "password")?;

    validate_skip_cert_verify(obj, name, "trojan node")?;
    let udp = validate_optional_udp(obj, "trojan node")?;
    let network = validate_optional_network(obj, "trojan node")?;
    let fingerprint = validate_optional_fingerprint(obj, "trojan node")?;
    let alpn = validate_optional_alpn(obj, "trojan node")?;

    let sni = match obj.get("sni") {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| DigestError::InvalidFieldValue {
                context: "trojan node",
                field: "sni",
                detail: "expected RFC 1123 hostname string".into(),
            })?;
            validate_sni_hostname(s, "trojan node", "sni")?;
            Some(s)
        }
    };
    if server_is_ip && sni.is_none() {
        return Err(DigestError::MissingField {
            context: "trojan node",
            field: "sni",
        });
    }

    let ws_opts = sanitize_optional_ws_opts(obj, network, "trojan node")?;
    let grpc_opts = sanitize_optional_grpc_opts(obj, network, "trojan node")?;

    let mut out = Map::new();
    out.insert("name".into(), Value::String(name.to_string()));
    out.insert("type".into(), Value::String("trojan".into()));
    out.insert("server".into(), Value::String(server.to_string()));
    out.insert("port".into(), Value::Number(Number::from(port)));
    out.insert("password".into(), Value::String(password.to_string()));
    out.insert("network".into(), Value::String(network.to_string()));
    out.insert("udp".into(), Value::Bool(udp));
    out.insert("skip-cert-verify".into(), Value::Bool(false));
    if let Some(s) = sni {
        out.insert("sni".into(), Value::String(s.to_string()));
    }
    if let Some(s) = fingerprint {
        out.insert("client-fingerprint".into(), Value::String(s.to_string()));
    }
    if let Some(list) = alpn {
        out.insert("alpn".into(), Value::Array(list));
    }
    if let Some(opts) = ws_opts {
        out.insert("ws-opts".into(), opts);
    }
    if let Some(opts) = grpc_opts {
        out.insert("grpc-opts".into(), opts);
    }

    Ok((name.to_string(), server_is_ip, Value::Object(out)))
}

fn sanitize_reality_opts(obj: &Map<String, Value>) -> Result<Value, DigestError> {
    check_allowed_keys(obj, ALLOWED_REALITY_FIELDS, "reality-opts")?;
    let pubkey = require_non_empty_str(obj, "reality-opts", "public-key")?;
    if pubkey.len() != 43
        || !pubkey
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DigestError::InvalidFieldValue {
            context: "reality-opts",
            field: "public-key",
            detail: "expected 43-character raw base64url X25519 public key".into(),
        });
    }

    let mut out = Map::new();
    out.insert("public-key".into(), Value::String(pubkey.to_string()));

    if let Some(sid_val) = obj.get("short-id") {
        let sid = sid_val.as_str().ok_or_else(|| DigestError::InvalidFieldValue {
            context: "reality-opts",
            field: "short-id",
            detail: "expected hex string".into(),
        })?;
        if sid.len() > 16 || sid.len() % 2 != 0 || !sid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DigestError::InvalidFieldValue {
                context: "reality-opts",
                field: "short-id",
                detail: "short-id must be even-length 0..=16 ASCII hex characters".into(),
            });
        }
        out.insert("short-id".into(), Value::String(sid.to_string()));
    }

    Ok(Value::Object(out))
}

fn sanitize_optional_ws_opts(
    node: &Map<String, Value>,
    network: &str,
    node_context: &'static str,
) -> Result<Option<Value>, DigestError> {
    let Some(val) = node.get("ws-opts") else {
        return Ok(None);
    };
    if network != "ws" {
        return Err(DigestError::InvalidFieldValue {
            context: node_context,
            field: "ws-opts",
            detail: "ws-opts is only permitted when network is 'ws'".into(),
        });
    }
    let obj = val.as_object().ok_or_else(|| DigestError::InvalidFieldValue {
        context: node_context,
        field: "ws-opts",
        detail: "expected JSON object".into(),
    })?;
    check_allowed_keys(obj, ALLOWED_WS_FIELDS, "ws-opts")?;

    let path = require_non_empty_str(obj, "ws-opts", "path")?;
    if !path.starts_with('/')
        || path.len() > 512
        || path
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'?' | b'#' | b'='))
    {
        return Err(DigestError::InvalidFieldValue {
            context: "ws-opts",
            field: "path",
            detail: "path must start with '/', be <= 512 bytes, printable non-whitespace ASCII, and free of '?', '#', '='".into(),
        });
    }
    reject_session_placeholder(path, "ws-opts", "path")?;

    let mut out = Map::new();
    out.insert("path".into(), Value::String(path.to_string()));

    if let Some(headers_val) = obj.get("headers") {
        let hmap = headers_val
            .as_object()
            .ok_or_else(|| DigestError::InvalidFieldValue {
                context: "ws-opts",
                field: "headers",
                detail: "expected JSON object".into(),
            })?;
        check_allowed_keys(hmap, &["Host"], "ws-opts.headers")?;
        let mut sanitized_headers = Map::new();
        if let Some(host_val) = hmap.get("Host") {
            let host = host_val
                .as_str()
                .ok_or_else(|| DigestError::InvalidFieldValue {
                    context: "ws-opts.headers",
                    field: "Host",
                    detail: "expected RFC 1123 hostname string".into(),
                })?;
            validate_sni_hostname(host, "ws-opts.headers", "Host")?;
            sanitized_headers.insert("Host".into(), Value::String(host.to_string()));
        }
        out.insert("headers".into(), Value::Object(sanitized_headers));
    }

    if let Some(ed_val) = obj.get("max-early-data") {
        let n = ed_val
            .as_u64()
            .ok_or_else(|| DigestError::InvalidFieldValue {
                context: "ws-opts",
                field: "max-early-data",
                detail: "expected integer in 0..=4096".into(),
            })?;
        if n > 4096 {
            return Err(DigestError::InvalidFieldValue {
                context: "ws-opts",
                field: "max-early-data",
                detail: "max-early-data exceeds 4096".into(),
            });
        }
        out.insert("max-early-data".into(), Value::Number(Number::from(n)));
    }

    if let Some(hdr_val) = obj.get("early-data-header-name") {
        let s = hdr_val
            .as_str()
            .ok_or_else(|| DigestError::InvalidFieldValue {
                context: "ws-opts",
                field: "early-data-header-name",
                detail: "expected string".into(),
            })?;
        if s != "Sec-WebSocket-Protocol" {
            return Err(DigestError::InvalidFieldValue {
                context: "ws-opts",
                field: "early-data-header-name",
                detail: "only 'Sec-WebSocket-Protocol' is permitted".into(),
            });
        }
        out.insert(
            "early-data-header-name".into(),
            Value::String(s.to_string()),
        );
    }

    Ok(Some(Value::Object(out)))
}

fn sanitize_optional_grpc_opts(
    node: &Map<String, Value>,
    network: &str,
    node_context: &'static str,
) -> Result<Option<Value>, DigestError> {
    let Some(val) = node.get("grpc-opts") else {
        return Ok(None);
    };
    if network != "grpc" {
        return Err(DigestError::InvalidFieldValue {
            context: node_context,
            field: "grpc-opts",
            detail: "grpc-opts is only permitted when network is 'grpc'".into(),
        });
    }
    let obj = val.as_object().ok_or_else(|| DigestError::InvalidFieldValue {
        context: node_context,
        field: "grpc-opts",
        detail: "expected JSON object".into(),
    })?;
    check_allowed_keys(obj, ALLOWED_GRPC_FIELDS, "grpc-opts")?;

    let svc = require_non_empty_str(obj, "grpc-opts", "grpc-service-name")?;
    if svc.len() > 128 || svc.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(DigestError::InvalidFieldValue {
            context: "grpc-opts",
            field: "grpc-service-name",
            detail: "must be 1..=128 printable non-whitespace ASCII bytes".into(),
        });
    }
    reject_session_placeholder(svc, "grpc-opts", "grpc-service-name")?;

    let mut out = Map::new();
    out.insert("grpc-service-name".into(), Value::String(svc.to_string()));
    Ok(Some(Value::Object(out)))
}

fn sanitize_proxy_group(
    obj: &Map<String, Value>,
    proxy_names: &BTreeSet<String>,
    group_names: &BTreeSet<String>,
) -> Result<(String, String, Vec<String>, Value), DigestError> {
    let name = require_non_empty_str(obj, "proxy group", "name")?;
    validate_identifier(name, "proxy group")?;
    let gtype = require_non_empty_str(obj, "proxy group", "type")?;

    match gtype {
        "select" => check_allowed_keys(obj, ALLOWED_SELECT_GROUP_FIELDS, "select proxy group")?,
        "fallback" => {
            check_allowed_keys(obj, ALLOWED_FALLBACK_GROUP_FIELDS, "fallback proxy group")?
        }
        other => {
            return Err(DigestError::InvalidFieldValue {
                context: "proxy group",
                field: "type",
                detail: format!(
                    "unsupported group type {other:?}; only 'select' and 'fallback' are permitted"
                ),
            });
        }
    }

    let members_val = obj
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or(DigestError::MissingField {
            context: "proxy group",
            field: "proxies",
        })?;
    if members_val.is_empty() {
        return Err(DigestError::InvalidFieldValue {
            context: "proxy group",
            field: "proxies",
            detail: "proxy group must list at least one member".into(),
        });
    }

    let mut seen = BTreeSet::new();
    let mut members = Vec::with_capacity(members_val.len());
    for entry in members_val {
        let member = entry
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DigestError::InvalidFieldValue {
                context: "proxy group",
                field: "proxies",
                detail: "every member name must be a non-empty string".into(),
            })?;
        if is_reserved_proxy_name(member) {
            return Err(DigestError::ReservedNameForbidden {
                context: "proxy group members",
                name: member.to_string(),
            });
        }
        validate_identifier(member, "proxy group member")?;
        if !seen.insert(member.to_string()) {
            return Err(DigestError::DuplicateName {
                context: "proxy group members",
                name: member.to_string(),
            });
        }
        if !proxy_names.contains(member) && !group_names.contains(member) {
            return Err(DigestError::UnknownMember {
                group: name.to_string(),
                member: member.to_string(),
            });
        }
        if gtype == "fallback" && !proxy_names.contains(member) {
            return Err(DigestError::InvalidFieldValue {
                context: "fallback proxy group",
                field: "proxies",
                detail: format!("fallback member {member:?} must be a leaf proxy node"),
            });
        }
        members.push(member.to_string());
    }

    let mut out = Map::new();
    out.insert("name".into(), Value::String(name.to_string()));
    out.insert("type".into(), Value::String(gtype.to_string()));
    out.insert(
        "proxies".into(),
        Value::Array(members.iter().cloned().map(Value::String).collect()),
    );

    if gtype == "select" {
        if members.len() > MAX_SELECT_MEMBERS {
            return Err(DigestError::InvalidFieldValue {
                context: "select proxy group",
                field: "proxies",
                detail: format!("member count exceeds maximum of {MAX_SELECT_MEMBERS}"),
            });
        }
    } else {
        if !(MIN_FALLBACK_MEMBERS..=MAX_FALLBACK_MEMBERS).contains(&members.len()) {
            return Err(DigestError::InvalidFieldValue {
                context: "fallback proxy group",
                field: "proxies",
                detail: format!(
                    "fallback group must contain {MIN_FALLBACK_MEMBERS}..={MAX_FALLBACK_MEMBERS} leaf members"
                ),
            });
        }

        let url = match obj.get("url") {
            None => "https://www.gstatic.com/generate_204",
            Some(v) => {
                let s = v.as_str().ok_or_else(|| DigestError::InvalidFieldValue {
                    context: "fallback proxy group",
                    field: "url",
                    detail: "expected string".into(),
                })?;
                if !TEST_URLS.contains(&s) {
                    return Err(DigestError::InvalidFieldValue {
                        context: "fallback proxy group",
                        field: "url",
                        detail: "fallback test URL must be in the allowlisted generate_204 set"
                            .into(),
                    });
                }
                s
            }
        };

        let interval = match obj.get("interval") {
            None => 300u64,
            Some(v) => {
                let n = v.as_u64().ok_or_else(|| DigestError::InvalidFieldValue {
                    context: "fallback proxy group",
                    field: "interval",
                    detail: "expected integer in 60..=3600".into(),
                })?;
                if !(60..=3600).contains(&n) {
                    return Err(DigestError::InvalidFieldValue {
                        context: "fallback proxy group",
                        field: "interval",
                        detail: "interval out of range 60..=3600".into(),
                    });
                }
                n
            }
        };

        let timeout = match obj.get("timeout") {
            None => 3500u64,
            Some(v) => {
                let n = v.as_u64().ok_or_else(|| DigestError::InvalidFieldValue {
                    context: "fallback proxy group",
                    field: "timeout",
                    detail: "expected integer in 1000..=5000".into(),
                })?;
                if !(1000..=5000).contains(&n) {
                    return Err(DigestError::InvalidFieldValue {
                        context: "fallback proxy group",
                        field: "timeout",
                        detail: "timeout out of range 1000..=5000".into(),
                    });
                }
                n
            }
        };

        let lazy = match obj.get("lazy") {
            None => true,
            Some(v) => v.as_bool().ok_or_else(|| DigestError::InvalidFieldValue {
                context: "fallback proxy group",
                field: "lazy",
                detail: "expected boolean".into(),
            })?,
        };

        out.insert("url".into(), Value::String(url.to_string()));
        out.insert("interval".into(), Value::Number(Number::from(interval)));
        out.insert("timeout".into(), Value::Number(Number::from(timeout)));
        out.insert("lazy".into(), Value::Bool(lazy));
    }

    Ok((
        name.to_string(),
        gtype.to_string(),
        members,
        Value::Object(out),
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitState {
    Visiting,
    Visited(usize),
}

fn check_group_dag(
    edges: &BTreeMap<String, Vec<String>>,
    proxy_names: &BTreeSet<String>,
) -> Result<(), DigestError> {
    let mut state: BTreeMap<&str, VisitState> = BTreeMap::new();
    for group in edges.keys() {
        let depth = dfs_group_depth(group.as_str(), edges, proxy_names, &mut state, 1)?;
        if depth > MAX_GROUP_DAG_DEPTH {
            return Err(DigestError::GroupDepthExceeded {
                group: group.clone(),
                max_depth: MAX_GROUP_DAG_DEPTH,
            });
        }
    }
    Ok(())
}

fn dfs_group_depth<'a>(
    group: &'a str,
    edges: &'a BTreeMap<String, Vec<String>>,
    proxy_names: &BTreeSet<String>,
    state: &mut BTreeMap<&'a str, VisitState>,
    current_depth: usize,
) -> Result<usize, DigestError> {
    if current_depth > MAX_GROUP_DAG_DEPTH {
        return Err(DigestError::GroupDepthExceeded {
            group: group.to_string(),
            max_depth: MAX_GROUP_DAG_DEPTH,
        });
    }
    if let Some(existing) = state.get(group) {
        return match *existing {
            VisitState::Visiting => Err(DigestError::GroupCycleDetected {
                group: group.to_string(),
            }),
            VisitState::Visited(subtree_depth) => {
                if current_depth.saturating_add(subtree_depth.saturating_sub(1))
                    > MAX_GROUP_DAG_DEPTH
                {
                    Err(DigestError::GroupDepthExceeded {
                        group: group.to_string(),
                        max_depth: MAX_GROUP_DAG_DEPTH,
                    })
                } else {
                    Ok(subtree_depth)
                }
            }
        };
    }

    state.insert(group, VisitState::Visiting);
    let mut max_child_depth = 0usize;
    if let Some(members) = edges.get(group) {
        for member in members {
            let child_depth = if proxy_names.contains(member) {
                // Count leaf proxy hop explicitly so total path length matches runtime
                // verifiers (`checks-rs/src/net.rs` and `managed_mihomo.py`).
                1
            } else {
                dfs_group_depth(member.as_str(), edges, proxy_names, state, current_depth + 1)?
            };
            if child_depth > max_child_depth {
                max_child_depth = child_depth;
            }
        }
    }
    let subtree_depth = 1 + max_child_depth;
    if subtree_depth > MAX_GROUP_DAG_DEPTH
        || current_depth.saturating_add(subtree_depth.saturating_sub(1)) > MAX_GROUP_DAG_DEPTH
    {
        return Err(DigestError::GroupDepthExceeded {
            group: group.to_string(),
            max_depth: MAX_GROUP_DAG_DEPTH,
        });
    }
    state.insert(group, VisitState::Visited(subtree_depth));
    Ok(subtree_depth)
}

fn resolve_entry_group(
    declared: Option<String>,
    group_types: &BTreeMap<String, String>,
    referenced_groups: &BTreeSet<String>,
) -> Result<String, DigestError> {
    if let Some(name) = declared {
        match group_types.get(&name).map(String::as_str) {
            Some("select") => return Ok(name),
            Some(_) => {
                return Err(DigestError::InvalidFieldValue {
                    context: "managed config input",
                    field: "entry-group",
                    detail: "entry group must have type 'select'".into(),
                });
            }
            None => {
                return Err(DigestError::UnknownMember {
                    group: "listeners[0]".into(),
                    member: name,
                });
            }
        }
    }

    let roots: Vec<&String> = group_types
        .keys()
        .filter(|g| !referenced_groups.contains(*g))
        .collect();
    if roots.len() == 1 {
        let candidate = roots[0];
        if group_types.get(candidate).map(String::as_str) == Some("select") {
            return Ok(candidate.clone());
        }
        return Err(DigestError::InvalidStructure {
            context: "proxy-groups",
            detail: "root entry group must have type 'select'".into(),
        });
    }

    Err(DigestError::InvalidStructure {
        context: "proxy-groups",
        detail: "ambiguous entry group: specify a single root 'select' group or set 'entry-group'"
            .into(),
    })
}

fn validate_input_listeners(val: &Value) -> Result<String, DigestError> {
    let arr = val.as_array().ok_or_else(|| DigestError::InvalidFieldValue {
        context: "managed config input",
        field: "listeners",
        detail: "expected single-element array for dedicated loopback listener".into(),
    })?;
    if arr.len() != 1 {
        return Err(DigestError::ForbiddenField {
            context: "managed config input",
            field: "listeners".into(),
        });
    }
    let obj = arr[0]
        .as_object()
        .ok_or_else(|| DigestError::InvalidStructure {
            context: "listeners[0]",
            detail: "expected JSON object".into(),
        })?;
    check_allowed_keys(obj, ALLOWED_INPUT_LISTENER_FIELDS, "listeners[0]")?;

    let listen = require_non_empty_str(obj, "listeners[0]", "listen")?;
    if listen != MANAGED_LISTENER_ADDR {
        return Err(DigestError::InvalidFieldValue {
            context: "listeners[0]",
            field: "listen",
            detail: "only loopback 127.0.0.1 is permitted".into(),
        });
    }
    let port = require_port(obj, "listeners[0]", "port")?;
    if port != MANAGED_LISTENER_PORT && port != EXTERNAL_LISTENER_PORT {
        return Err(DigestError::InvalidFieldValue {
            context: "listeners[0]",
            field: "port",
            detail: "arbitrary listener port is forbidden (only 17893 or 7893 permitted)".into(),
        });
    }
    if let Some(t) = obj.get("type") {
        if t.as_str() != Some("mixed") {
            return Err(DigestError::InvalidFieldValue {
                context: "listeners[0]",
                field: "type",
                detail: "only 'mixed' listener type is permitted".into(),
            });
        }
    }
    if let Some(udp) = obj.get("udp") {
        if udp.as_bool() != Some(false) {
            return Err(DigestError::InvalidFieldValue {
                context: "listeners[0]",
                field: "udp",
                detail: "listener udp must be false".into(),
            });
        }
    }
    if let Some(name) = obj.get("name") {
        let s = name
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DigestError::InvalidFieldValue {
                context: "listeners[0]",
                field: "name",
                detail: "expected non-empty string".into(),
            })?;
        validate_identifier(s, "listeners[0]")?;
    }
    let proxy = require_non_empty_str(obj, "listeners[0]", "proxy")?;
    validate_identifier(proxy, "listeners[0]")?;
    Ok(proxy.to_string())
}

fn extract_bootstrap_nameservers(
    root: &Map<String, Value>,
    all_servers_are_ip: bool,
) -> Result<Vec<String>, DigestError> {
    let top_level = root.get("proxy-server-nameserver");
    let nested = match root.get("dns") {
        None => None,
        Some(dns_val) => {
            let dns_obj = dns_val
                .as_object()
                .ok_or_else(|| DigestError::InvalidFieldValue {
                    context: "managed config input",
                    field: "dns",
                    detail: "expected JSON object".into(),
                })?;
            check_allowed_keys(dns_obj, &["proxy-server-nameserver"], "dns")?;
            let psn = dns_obj.get("proxy-server-nameserver").ok_or(
                DigestError::MissingField {
                    context: "dns",
                    field: "proxy-server-nameserver",
                },
            )?;
            Some(psn)
        }
    };

    if top_level.is_some() && nested.is_some() {
        return Err(DigestError::InvalidFieldValue {
            context: "managed config input",
            field: "proxy-server-nameserver",
            detail: "cannot specify both top-level and dns.proxy-server-nameserver".into(),
        });
    }

    let Some(raw_list) = top_level.or(nested) else {
        if all_servers_are_ip {
            // Tier 1 default (`ip_only_zero_bootstrap_dns`): fail-closed loopback trap.
            return Ok(vec![TIER1_IP_ONLY_BOOTSTRAP_NAMESERVER.to_string()]);
        }
        return Ok(DEFAULT_BOOTSTRAP_NAMESERVERS
            .iter()
            .map(|s| (*s).to_string())
            .collect());
    };

    let arr = raw_list
        .as_array()
        .ok_or_else(|| DigestError::InvalidBootstrapNameserver {
            detail: "expected non-empty array of IP-literal DoH/DoT URLs (or Tier 1 loopback trap for IP-only configs)".into(),
        })?;
    if arr.is_empty() {
        return Err(DigestError::InvalidBootstrapNameserver {
            detail: "proxy-server-nameserver must not be empty (silent system DNS fallback is forbidden)"
                .into(),
        });
    }
    if arr.len() > MAX_BOOTSTRAP_NAMESERVERS {
        return Err(DigestError::InvalidBootstrapNameserver {
            detail: format!("at most {MAX_BOOTSTRAP_NAMESERVERS} bootstrap servers are permitted"),
        });
    }

    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let s = entry
            .as_str()
            .ok_or_else(|| DigestError::InvalidBootstrapNameserver {
                detail: "every entry must be a string".into(),
            })?;
        let canonical_key = validate_bootstrap_nameserver_with_tier(s, all_servers_are_ip)?;
        if !seen.insert(canonical_key) {
            return Err(DigestError::InvalidBootstrapNameserver {
                detail: format!("duplicate bootstrap nameserver {s:?}"),
            });
        }
        out.push(s.to_string());
    }
    Ok(out)
}

/// Validate a single Tier 2 `proxy-server-nameserver` entry.
///
/// Accepts ONLY encrypted IP-literal endpoints:
/// - IP-literal DoH URL (`https://<global-ip>(:<port>)?/dns-query`, e.g. `https://1.1.1.1/dns-query`)
/// - IP-literal DoT URL (`tls://<global-ip>:<port>`, e.g. `tls://1.1.1.1:853`)
///
/// Rejects bare IP literals (which Mihomo treats as plaintext UDP:53), `system`,
/// `dhcp://`, plaintext `http://`, `udp://`, domain-based DoH/DoT URLs, non-global/
/// loopback/private IPs, `#proxy` fragments, queries, and userinfo.
pub fn validate_bootstrap_nameserver(entry: &str) -> Result<(), DigestError> {
    validate_bootstrap_nameserver_with_tier(entry, false).map(|_| ())
}

fn validate_bootstrap_nameserver_with_tier(
    entry: &str,
    allow_tier1_trap: bool,
) -> Result<String, DigestError> {
    if entry.is_empty()
        || entry.len() > 256
        || entry.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || entry.contains('#')
        || entry.contains('?')
        || entry.contains('@')
    {
        return Err(DigestError::InvalidBootstrapNameserver {
            detail: "contains whitespace, control characters, query, fragment, or userinfo".into(),
        });
    }

    if entry == TIER1_IP_ONLY_BOOTSTRAP_NAMESERVER {
        if allow_tier1_trap {
            return Ok(entry.to_string());
        }
        return Err(DigestError::InvalidBootstrapNameserver {
            detail: "tcp://127.0.0.1:1 Tier 1 trap is only permitted when all proxy servers are IP literals".into(),
        });
    }

    if let Some(rest) = entry.strip_prefix("https://") {
        let (authority, path_tail) = rest
            .split_once('/')
            .ok_or_else(|| DigestError::InvalidBootstrapNameserver {
                detail: "DoH URL must include explicit path /dns-query".into(),
            })?;
        if path_tail != "dns-query" {
            return Err(DigestError::InvalidBootstrapNameserver {
                detail: "DoH URL path must be exactly /dns-query".into(),
            });
        }
        let (ip, port) = parse_ip_authority(authority, false)?;
        if !is_global_unicast_ip(ip) {
            return Err(DigestError::InvalidBootstrapNameserver {
                detail: "DoH server IP must be a global unicast address".into(),
            });
        }
        return Ok(format!("https://{ip}:{}/dns-query", port.unwrap_or(443)));
    }

    if let Some(rest) = entry.strip_prefix("tls://") {
        if rest.contains('/') {
            return Err(DigestError::InvalidBootstrapNameserver {
                detail: "DoT URL must not contain a path".into(),
            });
        }
        let (ip, port) = parse_ip_authority(rest, true)?;
        if !is_global_unicast_ip(ip) {
            return Err(DigestError::InvalidBootstrapNameserver {
                detail: "DoT server IP must be a global unicast address".into(),
            });
        }
        return Ok(format!("tls://{ip}:{}", port.unwrap_or(853)));
    }

    Err(DigestError::InvalidBootstrapNameserver {
        detail: "only encrypted IP-literal https://<ip>/dns-query (DoH) or tls://<ip>:<port> (DoT) are permitted (bare IPs and plaintext UDP/53 are forbidden)".into(),
    })
}

fn parse_ip_authority(authority: &str, require_port: bool) -> Result<(IpAddr, Option<u16>), DigestError> {
    if authority.is_empty() {
        return Err(DigestError::InvalidBootstrapNameserver {
            detail: "empty URL authority".into(),
        });
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip_str, after) = rest
            .split_once(']')
            .ok_or_else(|| DigestError::InvalidBootstrapNameserver {
                detail: "unclosed IPv6 bracket in URL authority".into(),
            })?;
        let ip: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| DigestError::InvalidBootstrapNameserver {
                detail: "invalid IPv6 literal in URL authority".into(),
            })?;
        if after.is_empty() {
            if require_port {
                return Err(DigestError::InvalidBootstrapNameserver {
                    detail: "explicit port is required for DoT URL".into(),
                });
            }
            return Ok((IpAddr::V6(ip), None));
        }
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| DigestError::InvalidBootstrapNameserver {
                detail: "invalid trailing characters after IPv6 authority".into(),
            })?;
        let port = parse_valid_port_str(port_str)?;
        return Ok((IpAddr::V6(ip), Some(port)));
    }

    if let Some((ip_str, port_str)) = authority.split_once(':') {
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| DigestError::InvalidBootstrapNameserver {
                detail: "URL authority must use an IP literal (domain names are forbidden)".into(),
            })?;
        let port = parse_valid_port_str(port_str)?;
        return Ok((IpAddr::V4(ip), Some(port)));
    }

    if require_port {
        return Err(DigestError::InvalidBootstrapNameserver {
            detail: "explicit port is required for DoT URL".into(),
        });
    }
    let ip: Ipv4Addr = authority
        .parse()
        .map_err(|_| DigestError::InvalidBootstrapNameserver {
            detail: "URL authority must use an IP literal (domain names are forbidden)".into(),
        })?;
    Ok((IpAddr::V4(ip), None))
}

fn parse_valid_port_str(port_str: &str) -> Result<u16, DigestError> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(DigestError::InvalidBootstrapNameserver {
            detail: "invalid numeric port in bootstrap URL".into(),
        });
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| DigestError::InvalidBootstrapNameserver {
            detail: "port out of range 1..=65535".into(),
        })?;
    if port == 0 {
        return Err(DigestError::InvalidBootstrapNameserver {
            detail: "port must be in 1..=65535".into(),
        });
    }
    Ok(port)
}

// ---------------------------------------------------------------------------
// Identifier, Hostname, IP, and UUID Validators
// ---------------------------------------------------------------------------

/// Returns `true` if `name` matches any reserved Clash/Mihomo built-in target
/// (`DIRECT`, `REJECT`, `REJECT-DROP`, `GLOBAL`, `PASS`, `COMPATIBLE`, case-insensitive).
pub fn is_reserved_proxy_name(name: &str) -> bool {
    RESERVED_PROXY_NAMES
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

fn validate_identifier(name: &str, context: &'static str) -> Result<(), DigestError> {
    if name.is_empty() || name.len() > MAX_IDENTIFIER_LEN {
        return Err(DigestError::InvalidFieldValue {
            context,
            field: "name",
            detail: format!("identifier length must be 1..={MAX_IDENTIFIER_LEN} bytes"),
        });
    }
    if name == "." || name == ".." || name == "<<" {
        return Err(DigestError::InvalidFieldValue {
            context,
            field: "name",
            detail: "'.', '..', and '<<' are forbidden names".into(),
        });
    }
    if name.trim() != name {
        return Err(DigestError::InvalidFieldValue {
            context,
            field: "name",
            detail: "leading or trailing whitespace is forbidden in identifiers".into(),
        });
    }
    reject_session_placeholder(name, context, "name")?;
    if is_reserved_proxy_name(name) {
        return Err(DigestError::ReservedNameForbidden {
            context,
            name: name.to_string(),
        });
    }
    if name.bytes().any(|b| {
        b < 0x20
            || b == 0x7f
            || matches!(b, b'/' | b'\\' | b'%' | b'?' | b'#' | b',')
    }) {
        return Err(DigestError::InvalidFieldValue {
            context,
            field: "name",
            detail: "identifier contains forbidden control characters or '/', '\\', '%', '?', '#', ','".into(),
        });
    }
    Ok(())
}

fn validate_server_host(server: &str, context: &'static str) -> Result<bool, DigestError> {
    if let Ok(ip) = server.parse::<IpAddr>() {
        if !is_global_unicast_ip(ip) {
            return Err(DigestError::InvalidFieldValue {
                context,
                field: "server",
                detail: "non-global, loopback, private, link-local, or Fake-IP server address is forbidden".into(),
            });
        }
        return Ok(true);
    }
    if is_valid_rfc1123_hostname(server) {
        return Ok(false);
    }
    Err(DigestError::InvalidFieldValue {
        context,
        field: "server",
        detail: "server must be a global unicast IP literal or valid RFC 1123 hostname".into(),
    })
}

fn validate_sni_hostname(
    host: &str,
    context: &'static str,
    field: &'static str,
) -> Result<(), DigestError> {
    if host.parse::<IpAddr>().is_ok() || !is_valid_rfc1123_hostname(host) {
        return Err(DigestError::InvalidFieldValue {
            context,
            field,
            detail: "expected valid RFC 1123 DNS hostname (IP literals forbidden)".into(),
        });
    }
    Ok(())
}

fn is_global_unicast_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 ("this network" / unspecified)
    if o[0] == 0 {
        return false;
    }
    // 10.0.0.0/8 (RFC 1918 private)
    if o[0] == 10 {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return false;
    }
    // 127.0.0.0/8 (loopback)
    if o[0] == 127 {
        return false;
    }
    // 169.254.0.0/16 (link-local)
    if o[0] == 169 && o[1] == 254 {
        return false;
    }
    // 172.16.0.0/12 (RFC 1918 private)
    if o[0] == 172 && (o[1] & 0xf0) == 16 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments) & 192.88.99.0/24 (6to4 relay)
    if (o[0] == 192 && o[1] == 0 && o[2] == 0) || (o[0] == 192 && o[1] == 88 && o[2] == 99) {
        return false;
    }
    // 192.168.0.0/16 (RFC 1918 private)
    if o[0] == 192 && o[1] == 168 {
        return false;
    }
    // 198.18.0.0/15 (RFC 2544 benchmarking / Mihomo Fake-IP default range)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast)
    if o[0] >= 224 {
        return false;
    }
    true
}

fn is_global_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_unicast_ipv4(v4),
        IpAddr::V6(v6) => {
            // IANA Global Unicast IPv6 space is strictly 2000::/3, minus special-purpose
            // blocks (Teredo/IETF 2001::/23, documentation 2001:db8::/32 & 3fff::/20,
            // 6to4 2002::/16). Automatically rejects ::, ::1, ::/96, ::ffff:0:0/96,
            // 64:ff9b::/96, fc00::/7, fe80::/10, ff00::/8.
            let s = v6.segments();
            if (s[0] & 0xe000) != 0x2000 {
                return false;
            }
            // 2001::/23 (covers Teredo 2001::/32, BMWG 2001:2::/48, ORCHID 2001:10::/28, 2001:20::/28)
            if s[0] == 0x2001 && (s[1] & 0xfe00) == 0x0000 {
                return false;
            }
            // 2001:db8::/32 (documentation)
            if s[0] == 0x2001 && s[1] == 0x0db8 {
                return false;
            }
            // 2002::/16 (6to4 — can embed 127.0.0.1 as 2002:7f00:0001::1)
            if s[0] == 0x2002 {
                return false;
            }
            // 3fff::/20 (RFC 9637 documentation)
            if s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000 {
                return false;
            }
            true
        }
    }
}

fn is_valid_rfc1123_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') {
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
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    let tld = labels[labels.len() - 1];
    // Per RFC 3696 §2: TLD must be all-alphabetic (>=2 chars) or punycode (`xn--...`).
    // Blocks BSD inet_aton hex/octal IPv4 shorthands like `127.0.0.0x1`, `0177.0.0.0x1`, `0x7f.0x1`.
    let valid_tld = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || (tld.len() > 4 && tld.to_ascii_lowercase().starts_with("xn--"));
    if !valid_tld {
        return false;
    }
    if tld.eq_ignore_ascii_case("localhost")
        || tld.eq_ignore_ascii_case("local")
        || tld.eq_ignore_ascii_case("internal")
        || tld.eq_ignore_ascii_case("arpa")
    {
        return false;
    }
    true
}

fn validate_uuid_rfc4122(uuid: &str) -> Result<(), DigestError> {
    let bytes = uuid.as_bytes();
    if bytes.len() != 36 {
        return Err(DigestError::InvalidFieldValue {
            context: "vless node",
            field: "uuid",
            detail: "uuid must be 36-character RFC 4122 format".into(),
        });
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return Err(DigestError::InvalidFieldValue {
                    context: "vless node",
                    field: "uuid",
                    detail: "uuid missing RFC 4122 hyphen separator".into(),
                });
            }
        } else if !b.is_ascii_hexdigit() {
            return Err(DigestError::InvalidFieldValue {
                context: "vless node",
                field: "uuid",
                detail: "uuid contains non-hexadecimal character".into(),
            });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SAMPLE_UUID_A: &str = "550e8400-e29b-41d4-a716-446655440000";
    const SAMPLE_UUID_B: &str = "660e8400-e29b-41d4-a716-446655440111";
    const SAMPLE_REALITY_KEY_A: &str = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
    const SAMPLE_REALITY_KEY_B: &str = "ZYXWVUTSRQPONMLKJIHGFEDCBA9876543210abcdefg";

    fn sample_vless_reality(name: &str) -> Value {
        json!({
            "name": name,
            "type": "vless",
            "server": "203.0.113.10",
            "port": 443,
            "uuid": SAMPLE_UUID_A,
            "tls": true,
            "flow": "xtls-rprx-vision",
            "network": "tcp",
            "servername": "edge.example.com",
            "client-fingerprint": "chrome",
            "udp": false,
            "skip-cert-verify": false,
            "reality-opts": {
                "public-key": SAMPLE_REALITY_KEY_A,
                "short-id": "a1b2c3d4"
            }
        })
    }

    fn sample_vless_ws(name: &str) -> Value {
        json!({
            "name": name,
            "type": "vless",
            "server": "ws.example.com",
            "port": 8443,
            "uuid": SAMPLE_UUID_B,
            "tls": true,
            "network": "ws",
            "servername": "ws.example.com",
            "client-fingerprint": "safari",
            "alpn": ["h2", "http/1.1"],
            "ws-opts": {
                "path": "/tunnel/v2",
                "headers": {
                    "Host": "ws.example.com"
                },
                "max-early-data": 2048,
                "early-data-header-name": "Sec-WebSocket-Protocol"
            }
        })
    }

    fn sample_trojan_grpc(name: &str) -> Value {
        json!({
            "name": name,
            "type": "trojan",
            "server": "198.51.100.20",
            "port": 443,
            "password": "fixture-trojan-secret",
            "sni": "grpc.example.com",
            "network": "grpc",
            "udp": false,
            "client-fingerprint": "firefox",
            "alpn": ["h2"],
            "skip-cert-verify": false,
            "grpc-opts": {
                "grpc-service-name": "tunService"
            }
        })
    }

    fn sample_valid_managed_input() -> Value {
        json!({
            "proxies": [
                sample_vless_reality("node-a"),
                sample_trojan_grpc("node-b")
            ],
            "proxy-groups": [
                {
                    "name": "Protected",
                    "type": "select",
                    "proxies": ["AutoPool", "node-a", "node-b"]
                },
                {
                    "name": "AutoPool",
                    "type": "fallback",
                    "proxies": ["node-a", "node-b"],
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": 300,
                    "timeout": 3500,
                    "lazy": true
                }
            ]
        })
    }

    // --- 1. Canonicalization & Digest V2 Key-Order Invariance ---

    #[test]
    fn canonical_json_and_digest_v2_invariant_to_top_level_and_nested_key_order() {
        // Construct two raw JSON inputs with intentionally scrambled key order at
        // depth 1 (top-level), depth 2 (reality-opts / ws-opts), and depth 3 (ws-opts.headers).
        let raw_a = r#"{
            "type": "vless",
            "name": "node-ws",
            "port": 443,
            "server": "ws.example.com",
            "uuid": "550e8400-e29b-41d4-a716-446655440000",
            "tls": true,
            "network": "ws",
            "reality-opts": {"short-id": "deadbeef", "public-key": "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"},
            "ws-opts": {
                "max-early-data": 2048,
                "headers": {"X-Beta": "2", "Host": "ws.example.com", "A-Alpha": "1"},
                "path": "/ws"
            }
        }"#;

        let raw_b = r#"{
            "ws-opts": {
                "path": "/ws",
                "headers": {"A-Alpha": "1", "Host": "ws.example.com", "X-Beta": "2"},
                "max-early-data": 2048
            },
            "reality-opts": {"public-key": "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", "short-id": "deadbeef"},
            "network": "ws",
            "tls": true,
            "uuid": "550e8400-e29b-41d4-a716-446655440000",
            "server": "ws.example.com",
            "port": 443,
            "name": "node-ws",
            "type": "vless"
        }"#;

        let val_a: Value = serde_json::from_str(raw_a).unwrap();
        let val_b: Value = serde_json::from_str(raw_b).unwrap();

        let bytes_a = canonical_json_bytes(&val_a).unwrap();
        let bytes_b = canonical_json_bytes(&val_b).unwrap();
        assert_eq!(bytes_a, bytes_b);

        // Verify nested keys are explicitly sorted in the canonical byte representation.
        let canonical_str = std::str::from_utf8(&bytes_a).unwrap();
        assert!(canonical_str.contains(
            r#""reality-opts":{"public-key":"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG","short-id":"deadbeef"}"#
        ));
        assert!(canonical_str.contains(
            r#""headers":{"A-Alpha":"1","Host":"ws.example.com","X-Beta":"2"}"#
        ));

        let digest_a = node_digest_v2(&val_a).unwrap();
        let digest_b = node_digest_v2(&val_b).unwrap();
        assert_eq!(digest_a, digest_b);
        assert_eq!(digest_a.len(), 64);
        assert!(digest_a.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        // Also prove group_digest_v2 is invariant to group key order, nested member key order,
        // AND the declaration order of `proxies` slice (while preserving member priority order).
        let group_a: Value = serde_json::from_str(
            r#"{"url":"https://www.gstatic.com/generate_204","proxies":["node-ws","node-tr"],"type":"fallback","name":"Auto","interval":300}"#,
        )
        .unwrap();
        let group_b: Value = serde_json::from_str(
            r#"{"name":"Auto","interval":300,"type":"fallback","proxies":["node-ws","node-tr"],"url":"https://www.gstatic.com/generate_204"}"#,
        )
        .unwrap();
        let tr_a = sample_trojan_grpc("node-tr");
        let tr_b: Value = serde_json::from_str(
            r#"{"grpc-opts":{"grpc-service-name":"tunService"},"skip-cert-verify":false,"alpn":["h2"],"client-fingerprint":"firefox","udp":false,"network":"grpc","sni":"grpc.example.com","password":"fixture-trojan-secret","port":443,"server":"198.51.100.20","type":"trojan","name":"node-tr"}"#,
        )
        .unwrap();

        let g_digest_1 = group_digest_v2(&group_a, &[val_a, tr_a]).unwrap();
        let g_digest_2 = group_digest_v2(&group_b, &[tr_b, val_b]).unwrap();
        assert_eq!(g_digest_1, g_digest_2);
    }

    #[test]
    fn canonical_json_handles_unicode_cjk_emoji_and_negative_zero_and_int_uint() {
        let mut obj1 = Map::new();
        obj1.insert("节点-🚀".into(), json!({"z": 1, "a": 2}));
        obj1.insert("alpha".into(), json!(true));
        obj1.insert("中文".into(), json!("测试"));
        let bytes1 = canonical_json_bytes(&Value::Object(obj1)).unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes1).unwrap(),
            r#"{"alpha":true,"中文":"测试","节点-🚀":{"a":2,"z":1}}"#
        );

        // -0.0 normalizes to 0.0
        let neg_zero = Value::Number(Number::from_f64(-0.0).unwrap());
        let pos_zero = Value::Number(Number::from_f64(0.0).unwrap());
        assert_eq!(
            canonical_json_bytes(&neg_zero).unwrap(),
            canonical_json_bytes(&pos_zero).unwrap()
        );
        assert_eq!(canonical_json_bytes(&neg_zero).unwrap(), b"0.0");

        // Int(42) and Uint(42) are equal and serialize identically as base-10 ASCII.
        assert_eq!(CanonicalValue::Int(42), CanonicalValue::Uint(42));
        assert_eq!(
            CanonicalValue::Int(42).to_canonical_json_bytes().unwrap(),
            CanonicalValue::Uint(42).to_canonical_json_bytes().unwrap()
        );
        assert_eq!(
            CanonicalValue::Int(42).to_canonical_json_bytes().unwrap(),
            b"42"
        );

        // Strict RFC 8259 parser: JSON integer `-0` normalizes to `0` (`b"0"`), matching Python json.loads("-0").
        assert_eq!(
            parse_strict_json_str("-0")
                .unwrap()
                .to_canonical_json_bytes()
                .unwrap(),
            b"0"
        );
        assert_eq!(
            parse_strict_json_str("-0.0")
                .unwrap()
                .to_canonical_json_bytes()
                .unwrap(),
            b"0.0"
        );

        // Out-of-range integer literals (> u64::MAX or < i64::MIN) are rejected instead of
        // silently coercing to lossy f64 (prevents SHA-256 collisions).
        for overflow_json in [
            r#"{"x":18446744073709551616}"#,
            r#"{"x":18446744073709551617}"#,
            r#"{"x":-9223372036854775809}"#,
            r#"{"x":-9223372036854775810}"#,
        ] {
            assert_eq!(
                parse_strict_json_str(overflow_json),
                Err(DigestError::NonFiniteNumber),
                "overflow integer literal {overflow_json} must fail closed"
            );
        }

        // Exact Python json.dumps float formatting parity.
        for (val, expected) in [
            (0.0_f64, "0.0"),
            (-0.0_f64, "0.0"),
            (1e-4_f64, "0.0001"),
            (1e-5_f64, "1e-05"),
            (1e-6_f64, "1e-06"),
            (1e15_f64, "1000000000000000.0"),
            (1e16_f64, "1e+16"),
            (1.5e16_f64, "1.5e+16"),
            (1e100_f64, "1e+100"),
            (1e-100_f64, "1e-100"),
            (443.0_f64, "443.0"),
            (-1e-5_f64, "-1e-05"),
            (-1e16_f64, "-1e+16"),
        ] {
            let bytes = CanonicalValue::Float(val)
                .to_canonical_json_bytes()
                .unwrap();
            assert_eq!(
                std::str::from_utf8(&bytes).unwrap(),
                expected,
                "float parity mismatch for {val}"
            );
        }
    }

    // --- 2. Security-Sensitive Mutations Flip Digest V2 ---

    #[test]
    fn changing_security_fields_or_member_priority_order_flips_digest_v2() {
        let base_vless = sample_vless_reality("node-a");
        let base_vless_digest = node_digest_v2(&base_vless).unwrap();

        // Changing server flips digest
        let mut m = base_vless.clone();
        m["server"] = json!("203.0.113.11");
        assert_ne!(node_digest_v2(&m).unwrap(), base_vless_digest);

        // Changing port flips digest
        let mut m = base_vless.clone();
        m["port"] = json!(8443);
        assert_ne!(node_digest_v2(&m).unwrap(), base_vless_digest);

        // Type distinction: port 443 vs "443" flips digest
        let mut m = base_vless.clone();
        m["port"] = json!("443");
        assert_ne!(node_digest_v2(&m).unwrap(), base_vless_digest);

        // Type distinction: tls true vs "true" flips digest
        let mut m = base_vless.clone();
        m["tls"] = json!("true");
        assert_ne!(node_digest_v2(&m).unwrap(), base_vless_digest);

        // Changing uuid flips digest
        let mut m = base_vless.clone();
        m["uuid"] = json!(SAMPLE_UUID_B);
        assert_ne!(node_digest_v2(&m).unwrap(), base_vless_digest);

        // Changing reality-opts public-key flips digest
        let mut m = base_vless.clone();
        m["reality-opts"]["public-key"] = json!(SAMPLE_REALITY_KEY_B);
        assert_ne!(node_digest_v2(&m).unwrap(), base_vless_digest);

        // Changing reality-opts short-id flips digest
        let mut m = base_vless.clone();
        m["reality-opts"]["short-id"] = json!("00000000");
        assert_ne!(node_digest_v2(&m).unwrap(), base_vless_digest);

        // Changing skip-cert-verify flips digest
        let mut m = base_vless.clone();
        m["skip-cert-verify"] = json!(true);
        assert_ne!(node_digest_v2(&m).unwrap(), base_vless_digest);

        // Changing Trojan password flips digest
        let base_trojan = sample_trojan_grpc("node-b");
        let base_trojan_digest = node_digest_v2(&base_trojan).unwrap();
        let mut mt = base_trojan.clone();
        mt["password"] = json!("different-secret");
        assert_ne!(node_digest_v2(&mt).unwrap(), base_trojan_digest);

        // Changing ALPN array order flips digest
        let ws = sample_vless_ws("node-ws");
        let mut ws_reordered_alpn = ws.clone();
        ws_reordered_alpn["alpn"] = json!(["http/1.1", "h2"]);
        assert_ne!(
            node_digest_v2(&ws).unwrap(),
            node_digest_v2(&ws_reordered_alpn).unwrap()
        );

        // Changing member priority order flips group_digest_v2 and external_failover_digest_v2
        let group_ab = json!({
            "name": "AutoPool",
            "type": "fallback",
            "proxies": ["node-a", "node-b"],
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300
        });
        let group_ba = json!({
            "name": "AutoPool",
            "type": "fallback",
            "proxies": ["node-b", "node-a"],
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300
        });
        let proxies = vec![base_vless.clone(), base_trojan.clone()];
        let g_ab = group_digest_v2(&group_ab, &proxies).unwrap();
        let g_ba = group_digest_v2(&group_ba, &proxies).unwrap();
        assert_ne!(g_ab, g_ba);

        // Changing a member node field inside `proxies` also flips group_digest_v2
        let mut proxies_changed = proxies.clone();
        proxies_changed[1]["password"] = json!("rotated-password");
        assert_ne!(group_digest_v2(&group_ab, &proxies_changed).unwrap(), g_ab);

        // External failover digest also flips on priority swap and preserves domain separation
        let ext_ab = external_failover_digest_v2(
            "Protected",
            "AutoPool",
            "https://www.gstatic.com/generate_204",
            &[base_vless.clone(), base_trojan.clone()],
        )
        .unwrap();
        let ext_ba = external_failover_digest_v2(
            "Protected",
            "AutoPool",
            "https://www.gstatic.com/generate_204",
            &[base_trojan, base_vless],
        )
        .unwrap();
        assert_ne!(ext_ab, ext_ba);
        assert_ne!(ext_ab, g_ab);
    }

    // --- 3. Rejecting NaN, Infinity, Depth > 32, Duplicate Keys, Merge Keys, BOMs ---

    #[test]
    fn rejects_non_finite_numbers_depth_limit_duplicate_keys_merge_keys_and_boms() {
        // Non-finite floats fail closed
        assert_eq!(
            CanonicalValue::from_f64(f64::NAN),
            Err(DigestError::NonFiniteNumber)
        );
        assert_eq!(
            CanonicalValue::from_f64(f64::INFINITY),
            Err(DigestError::NonFiniteNumber)
        );
        assert_eq!(
            CanonicalValue::from_f64(f64::NEG_INFINITY),
            Err(DigestError::NonFiniteNumber)
        );
        assert_eq!(
            CanonicalValue::Float(f64::NAN).to_canonical_json_bytes(),
            Err(DigestError::NonFiniteNumber)
        );
        assert_eq!(
            CanonicalValue::Float(f64::INFINITY).to_canonical_json_bytes(),
            Err(DigestError::NonFiniteNumber)
        );

        // YAML merge key "<<" and embedded NUL in keys are rejected
        assert!(matches!(
            canonical_json_bytes(&json!({"<<": {"a": 1}})),
            Err(DigestError::UnsupportedKey { .. })
        ));
        let mut nul_map = Map::new();
        nul_map.insert("bad\0key".into(), json!(1));
        assert!(matches!(
            canonical_json_bytes(&Value::Object(nul_map)),
            Err(DigestError::UnsupportedKey { .. })
        ));

        // Exact depth boundary: 32 succeeds, 33 fails closed
        let mut ok_32 = json!(1);
        for _ in 0..32 {
            ok_32 = json!({"a": ok_32});
        }
        assert!(canonical_json_bytes(&ok_32).is_ok());

        let too_deep_33 = json!({"a": ok_32});
        assert_eq!(
            canonical_json_bytes(&too_deep_33),
            Err(DigestError::DepthLimitExceeded { max_depth: 32 })
        );

        // Strict JSON byte parser rejects duplicate keys at root and nested depths
        assert_eq!(
            parse_strict_json_str(r#"{"a":1,"a":2}"#),
            Err(DigestError::DuplicateKey { key: "a".into() })
        );
        assert_eq!(
            parse_strict_json_str(r#"{"outer":{"public-key":"a","public-key":"b"}}"#),
            Err(DigestError::DuplicateKey {
                key: "public-key".into()
            })
        );

        // Strict JSON parser rejects BOMs, invalid UTF-8, and trailing garbage
        assert_eq!(
            parse_strict_json_bytes(&[0xEF, 0xBB, 0xBF, b'{', b'}']),
            Err(DigestError::ByteOrderMarkForbidden)
        );
        assert_eq!(
            parse_strict_json_bytes(&[0xFF, 0xFE, b'{', 0, b'}', 0]),
            Err(DigestError::ByteOrderMarkForbidden)
        );
        assert_eq!(
            parse_strict_json_bytes(&[0xFE, 0xFF, 0, b'{', 0, b'}']),
            Err(DigestError::ByteOrderMarkForbidden)
        );
        assert_eq!(
            parse_strict_json_bytes(&[0xFF, 0x80, 0x80]),
            Err(DigestError::InvalidUtf8)
        );
        assert_eq!(
            parse_strict_json_str(r#"{} {"extra":1}"#),
            Err(DigestError::TrailingJsonData)
        );

        // Group digest rejects DIRECT and missing/duplicate members
        let bad_group = json!({"name": "Auto", "type": "fallback", "proxies": ["node-a", "DIRECT"]});
        assert!(matches!(
            group_digest_v2(&bad_group, &[sample_vless_reality("node-a")]),
            Err(DigestError::ReservedNameForbidden { .. })
        ));
    }

    // --- 4. Strict Minimal Built-in Mihomo Sanitizer ---

    #[test]
    fn sanitize_managed_config_emits_safe_minimal_global_config_for_vless_and_trojan() {
        let mut input = sample_valid_managed_input();
        input["proxies"]
            .as_array_mut()
            .unwrap()
            .push(sample_vless_ws("node-c"));
        input["proxy-groups"][0]["proxies"]
            .as_array_mut()
            .unwrap()
            .push(json!("node-c"));
        input["proxy-server-nameserver"] =
            json!(["https://223.5.5.5/dns-query", "https://1.1.1.1/dns-query", "tls://9.9.9.9:853"]);

        let sanitized = sanitize_managed_config(&input).unwrap();

        assert_eq!(sanitized["mode"], "global");
        assert_eq!(sanitized["allow-lan"], false);
        assert_eq!(sanitized["bind-address"], "127.0.0.1");
        assert_eq!(sanitized["mixed-port"], 0);
        assert_eq!(sanitized["port"], 0);
        assert_eq!(sanitized["socks-port"], 0);
        assert_eq!(sanitized["geo-auto-update"], false);
        assert_eq!(sanitized["geodata-mode"], false);
        assert_eq!(sanitized["tun"]["enable"], false);
        assert_eq!(sanitized["tun"]["auto-route"], false);
        assert_eq!(sanitized["tun"]["auto-detect-interface"], false);
        assert_eq!(sanitized["profile"]["store-selected"], false);
        assert_eq!(sanitized["profile"]["store-fake-ip"], false);
        assert_eq!(sanitized["rules"], json!([]));
        assert!(sanitized.get("skip-auth-prefixes").is_none());

        // DNS invariants
        assert_eq!(sanitized["dns"]["enable"], true);
        assert_eq!(sanitized["dns"]["use-hosts"], false);
        assert_eq!(sanitized["dns"]["use-system-hosts"], false);
        assert_eq!(sanitized["dns"]["fallback"], json!([]));
        assert_eq!(sanitized["dns"]["fallback-filter"]["geoip"], false);
        assert_eq!(sanitized["dns"]["default-nameserver"], json!(["127.0.0.1:1"]));
        assert_eq!(
            sanitized["dns"]["nameserver"],
            json!([
                "https://1.1.1.1/dns-query#GLOBAL",
                "https://1.0.0.1/dns-query#GLOBAL"
            ])
        );
        assert_eq!(
            sanitized["dns"]["proxy-server-nameserver"],
            json!(["https://223.5.5.5/dns-query", "https://1.1.1.1/dns-query", "tls://9.9.9.9:853"])
        );

        // Dedicated 127.0.0.1:17893 listener without placeholder users (Helper injects CSPRNG auth)
        let listeners = sanitized["listeners"].as_array().unwrap();
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0]["listen"], "127.0.0.1");
        assert_eq!(listeners[0]["port"], 17893);
        assert_eq!(listeners[0]["type"], "mixed");
        assert_eq!(listeners[0]["proxy"], "Protected");
        assert_eq!(listeners[0]["udp"], false);
        assert!(listeners[0].get("users").is_none());

        // GLOBAL selector is NOT emitted in gateway->helper IR (Helper synthesizes GLOBAL -> [entry_group])
        let groups = sanitized["proxy-groups"].as_array().unwrap();
        assert!(groups.iter().all(|g| g["name"] != "GLOBAL"));

        // Default proxy-server-nameserver when ALL proxy servers are IP literals is Tier 1 trap
        let default_ip_sanitized = sanitize_managed_config(&sample_valid_managed_input()).unwrap();
        assert_eq!(
            default_ip_sanitized["dns"]["proxy-server-nameserver"],
            json!([TIER1_IP_ONLY_BOOTSTRAP_NAMESERVER])
        );

        // Default proxy-server-nameserver when ANY proxy server is a domain is explicit Tier 2 DoH
        let mut domain_input = sample_valid_managed_input();
        domain_input["proxies"]
            .as_array_mut()
            .unwrap()
            .push(sample_vless_ws("node-ws"));
        domain_input["proxy-groups"][0]["proxies"]
            .as_array_mut()
            .unwrap()
            .push(json!("node-ws"));
        let default_domain_sanitized = sanitize_managed_config(&domain_input).unwrap();
        assert_eq!(
            default_domain_sanitized["dns"]["proxy-server-nameserver"],
            json!([
                "https://1.1.1.1/dns-query",
                "https://1.0.0.1/dns-query"
            ])
        );

        // Managed config digest is invariant to proxy declaration order but sensitive to group order
        let d1 = managed_config_digest_v2(&default_ip_sanitized).unwrap();
        let mut reversed_proxies_input = sample_valid_managed_input();
        reversed_proxies_input["proxies"].as_array_mut().unwrap().reverse();
        let d2 = managed_config_digest_v2(
            &sanitize_managed_config(&reversed_proxies_input).unwrap(),
        )
        .unwrap();
        assert_eq!(d1, d2);

        let mut swapped_priority_input = sample_valid_managed_input();
        swapped_priority_input["proxy-groups"][1]["proxies"] = json!(["node-b", "node-a"]);
        let d3 = managed_config_digest_v2(
            &sanitize_managed_config(&swapped_priority_input).unwrap(),
        )
        .unwrap();
        assert_ne!(d1, d3);

        // Sanitized output passes ipc::validate_helper_config_payload end-to-end!
        for cfg in [&sanitized, &default_ip_sanitized, &default_domain_sanitized] {
            let bytes = serde_json::to_vec(cfg).unwrap();
            crate::ipc::validate_helper_config_payload(&bytes)
                .expect("sanitized config must always pass helper validation");
        }
    }

    #[test]
    fn sanitize_rejects_skip_cert_verify_true_on_vless_and_trojan() {
        let mut vless_bad = sample_valid_managed_input();
        vless_bad["proxies"][0]["skip-cert-verify"] = json!(true);
        assert!(matches!(
            sanitize_managed_config(&vless_bad),
            Err(DigestError::SkipCertVerifyForbidden { .. })
        ));

        let mut trojan_bad = sample_valid_managed_input();
        trojan_bad["proxies"][1]["skip-cert-verify"] = json!(true);
        assert!(matches!(
            sanitize_managed_config(&trojan_bad),
            Err(DigestError::SkipCertVerifyForbidden { .. })
        ));
    }

    #[test]
    fn sanitize_rejects_reserved_builtin_names_in_groups_and_nodes() {
        for reserved in [
            "DIRECT",
            "direct",
            "REJECT",
            "REJECT-DROP",
            "GLOBAL",
            "global",
            "PASS",
            "COMPATIBLE",
        ] {
            let mut input = sample_valid_managed_input();
            input["proxy-groups"][0]["proxies"]
                .as_array_mut()
                .unwrap()
                .push(json!(reserved));
            assert!(
                matches!(
                    sanitize_managed_config(&input),
                    Err(DigestError::ReservedNameForbidden { .. })
                ),
                "expected {reserved} in proxy-groups to be rejected"
            );

            let mut bad_node = sample_valid_managed_input();
            bad_node["proxies"][0]["name"] = json!(reserved);
            assert!(
                matches!(
                    sanitize_managed_config(&bad_node),
                    Err(DigestError::ReservedNameForbidden { .. })
                ),
                "expected {reserved} as node name to be rejected"
            );
        }
    }

    #[test]
    fn sanitize_rejects_group_cycles_and_excessive_depth() {
        // Direct self-cycle: A -> A
        let self_cycle = json!({
            "proxies": [sample_vless_reality("node-a")],
            "proxy-groups": [
                {"name": "A", "type": "select", "proxies": ["A", "node-a"]}
            ]
        });
        assert!(matches!(
            sanitize_managed_config(&self_cycle),
            Err(DigestError::GroupCycleDetected { .. })
        ));

        // 2-node cycle: A -> B -> A
        let two_cycle = json!({
            "proxies": [sample_vless_reality("node-a")],
            "proxy-groups": [
                {"name": "A", "type": "select", "proxies": ["B"]},
                {"name": "B", "type": "select", "proxies": ["A", "node-a"]}
            ]
        });
        assert!(matches!(
            sanitize_managed_config(&two_cycle),
            Err(DigestError::GroupCycleDetected { .. })
        ));

        // 3-node cycle: A -> B -> C -> A
        let three_cycle = json!({
            "proxies": [sample_vless_reality("node-a")],
            "proxy-groups": [
                {"name": "A", "type": "select", "proxies": ["B"]},
                {"name": "B", "type": "select", "proxies": ["C"]},
                {"name": "C", "type": "select", "proxies": ["A", "node-a"]}
            ]
        });
        assert!(matches!(
            sanitize_managed_config(&three_cycle),
            Err(DigestError::GroupCycleDetected { .. })
        ));

        // Acyclic group chain of 4 groups + leaf = 5 hops exceeds MAX_GROUP_DAG_DEPTH (4)
        let mut groups = Vec::new();
        for i in 0..4 {
            let target = if i == 3 {
                "node-a".to_string()
            } else {
                format!("g{}", i + 1)
            };
            groups.push(json!({
                "name": format!("g{i}"),
                "type": "select",
                "proxies": [target]
            }));
        }
        let deep_groups = json!({
            "proxies": [sample_vless_reality("node-a")],
            "proxy-groups": groups
        });
        assert!(matches!(
            sanitize_managed_config(&deep_groups),
            Err(DigestError::GroupDepthExceeded {
                max_depth: MAX_GROUP_DAG_DEPTH,
                ..
            })
        ));
    }

    #[test]
    fn sanitize_rejects_forbidden_top_level_fields_and_arbitrary_listeners() {
        for (field, val) in [
            ("proxy-providers", json!({"remote": {"type": "http"}})),
            ("rule-providers", json!({"geo": {"type": "http"}})),
            ("tun", json!({"enable": true})),
            ("tun", json!({"enable": false})),
            ("allow-lan", json!(true)),
            ("allow-lan", json!(false)),
            ("script", json!({"code": "def main(ctx, meta): return 'DIRECT'"})),
            ("external-controller", json!("0.0.0.0:9090")),
            ("external-ui", json!("/tmp/ui")),
            ("geox-url", json!({"geoip": "https://example.com/geoip.dat"})),
            ("rules", json!(["MATCH,DIRECT"])),
            ("mixed-port", json!(7890)),
            ("hosts", json!({"claude.ai": "127.0.0.1"})),
        ] {
            let mut input = sample_valid_managed_input();
            input[field] = val;
            assert!(
                matches!(
                    sanitize_managed_config(&input),
                    Err(DigestError::ForbiddenField { .. })
                ),
                "expected top-level {field} to be rejected"
            );
        }

        // Arbitrary listeners are rejected
        for bad_listeners in [
            json!([{"name": "lan", "type": "mixed", "listen": "0.0.0.0", "port": 17893, "proxy": "Protected"}]),
            json!([{"name": "alt", "type": "mixed", "listen": "127.0.0.1", "port": 8080, "proxy": "Protected"}]),
            json!([{"name": "http", "type": "http", "listen": "127.0.0.1", "port": 17893, "proxy": "Protected"}]),
            json!([{"name": "udp", "type": "mixed", "listen": "127.0.0.1", "port": 17893, "proxy": "Protected", "udp": true}]),
            json!([
                {"type": "mixed", "listen": "127.0.0.1", "port": 17893, "proxy": "Protected"},
                {"type": "mixed", "listen": "127.0.0.1", "port": 7893, "proxy": "Protected"}
            ]),
            json!([]),
        ] {
            let mut input = sample_valid_managed_input();
            input["listeners"] = bad_listeners;
            assert!(sanitize_managed_config(&input).is_err());
        }

        // Valid single dedicated loopback listener (127.0.0.1:7893 or 17893) is accepted to identify entry group
        let mut with_verge_listener = sample_valid_managed_input();
        with_verge_listener["listeners"] = json!([{
            "name": "verge-entry",
            "type": "mixed",
            "listen": "127.0.0.1",
            "port": 7893,
            "proxy": "Protected",
            "udp": false
        }]);
        let sanitized = sanitize_managed_config(&with_verge_listener).unwrap();
        assert_eq!(sanitized["listeners"][0]["port"], 17893);
        assert_eq!(sanitized["listeners"][0]["proxy"], "Protected");
    }

    #[test]
    fn sanitize_rejects_unknown_fields_at_every_level_and_protocol_violations() {
        // Unknown top-level field
        let mut m = sample_valid_managed_input();
        m["unexpected-top"] = json!(true);
        assert!(matches!(
            sanitize_managed_config(&m),
            Err(DigestError::UnknownField { .. })
        ));

        // Unknown field on VLESS node (e.g. dialer-proxy)
        let mut m = sample_valid_managed_input();
        m["proxies"][0]["dialer-proxy"] = json!("node-b");
        assert!(matches!(
            sanitize_managed_config(&m),
            Err(DigestError::UnknownField { .. })
        ));

        // Unknown field inside reality-opts
        let mut m = sample_valid_managed_input();
        m["proxies"][0]["reality-opts"]["spider-x"] = json!("/");
        assert!(matches!(
            sanitize_managed_config(&m),
            Err(DigestError::UnknownField { .. })
        ));

        // Unknown field on Trojan node (e.g. reality-opts, ss-opts, tls)
        for bad_trojan_field in ["reality-opts", "ss-opts", "dialer-proxy", "tls", "unknown-x"] {
            let mut m = sample_valid_managed_input();
            m["proxies"][1][bad_trojan_field] = json!(true);
            assert!(
                matches!(
                    sanitize_managed_config(&m),
                    Err(DigestError::UnknownField { .. })
                ),
                "expected trojan field {bad_trojan_field} to be rejected"
            );
        }

        // Unknown field inside grpc-opts
        let mut m = sample_valid_managed_input();
        m["proxies"][1]["grpc-opts"]["extra-grpc"] = json!("bad");
        assert!(matches!(
            sanitize_managed_config(&m),
            Err(DigestError::UnknownField { .. })
        ));

        // Unknown field inside ws-opts and ws-opts.headers
        let mut m = sample_valid_managed_input();
        let mut ws = sample_vless_ws("node-a");
        ws["ws-opts"]["headers"]["X-Evil"] = json!("1");
        m["proxies"][0] = ws;
        assert!(matches!(
            sanitize_managed_config(&m),
            Err(DigestError::UnknownField { .. })
        ));

        // Unknown field on proxy group
        let mut m = sample_valid_managed_input();
        m["proxy-groups"][0]["include-all"] = json!(true);
        assert!(matches!(
            sanitize_managed_config(&m),
            Err(DigestError::UnknownField { .. })
        ));

        // Unknown field inside dns object (e.g. listen)
        let mut m = sample_valid_managed_input();
        m["dns"] = json!({
            "proxy-server-nameserver": ["https://1.1.1.1/dns-query"],
            "listen": "0.0.0.0:53"
        });
        assert!(matches!(
            sanitize_managed_config(&m),
            Err(DigestError::UnknownField { .. })
        ));

        // VLESS tls: false rejected
        let mut m = sample_valid_managed_input();
        m["proxies"][0]["tls"] = json!(false);
        assert!(sanitize_managed_config(&m).is_err());

        // VLESS IP server without servername rejected
        let mut m = sample_valid_managed_input();
        m["proxies"][0].as_object_mut().unwrap().remove("servername");
        m["proxies"][0].as_object_mut().unwrap().remove("reality-opts");
        assert!(sanitize_managed_config(&m).is_err());

        // Trojan IP server without sni rejected
        let mut m = sample_valid_managed_input();
        m["proxies"][1].as_object_mut().unwrap().remove("sni");
        assert!(sanitize_managed_config(&m).is_err());

        // Loopback / private / Fake-IP servers rejected
        for bad_ip in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "198.18.0.1", "::1", "0.0.0.0"] {
            let mut m = sample_valid_managed_input();
            m["proxies"][0]["server"] = json!(bad_ip);
            assert!(
                sanitize_managed_config(&m).is_err(),
                "expected non-global server {bad_ip} to be rejected"
            );
        }

        // Untrusted fallback test URL rejected
        let mut m = sample_valid_managed_input();
        m["proxy-groups"][1]["url"] = json!("http://127.0.0.1/private");
        assert!(sanitize_managed_config(&m).is_err());

        // Non-global IPv6 literals rejected (loopback, link-local, ULA, IPv4-mapped, NAT64)
        for bad_v6 in [
            "::1",
            "::",
            "fe80::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "64:ff9b::127.0.0.1",
        ] {
            let mut m = sample_valid_managed_input();
            m["proxies"][0]["server"] = json!(bad_v6);
            assert!(
                sanitize_managed_config(&m).is_err(),
                "expected non-global IPv6 server {bad_v6} to be rejected"
            );
        }

        // Cross-field transport & protocol invariants
        // 1. ws-opts with network: tcp rejected
        let mut m = sample_valid_managed_input();
        m["proxies"][0]["ws-opts"] = json!({"path": "/ws"});
        assert!(sanitize_managed_config(&m).is_err());

        // 2. grpc-opts with network: tcp rejected
        let mut m = sample_valid_managed_input();
        m["proxies"][0]["grpc-opts"] = json!({"grpc-service-name": "svc"});
        assert!(sanitize_managed_config(&m).is_err());

        // 3. reality-opts on network: ws rejected
        let mut m = sample_valid_managed_input();
        let mut ws = sample_vless_ws("node-a");
        ws["reality-opts"] = json!({"public-key": SAMPLE_REALITY_KEY_A});
        m["proxies"][0] = ws;
        assert!(sanitize_managed_config(&m).is_err());

        // 4. reality-opts missing client-fingerprint rejected
        let mut m = sample_valid_managed_input();
        m["proxies"][0]
            .as_object_mut()
            .unwrap()
            .remove("client-fingerprint");
        assert!(sanitize_managed_config(&m).is_err());

        // 5. flow on network: ws rejected
        let mut m = sample_valid_managed_input();
        let mut ws = sample_vless_ws("node-a");
        ws["flow"] = json!("xtls-rprx-vision");
        m["proxies"][0] = ws;
        assert!(sanitize_managed_config(&m).is_err());

        // 6. short-id as integer (type confusion) rejected
        let mut m = sample_valid_managed_input();
        m["proxies"][0]["reality-opts"]["short-id"] = json!(1234);
        assert!(sanitize_managed_config(&m).is_err());

        // 7. Unsupported proxy type (ss / vmess) and group type (url-test / load-balance) rejected
        let mut m = sample_valid_managed_input();
        m["proxies"][0]["type"] = json!("vmess");
        assert!(sanitize_managed_config(&m).is_err());

        let mut m = sample_valid_managed_input();
        m["proxy-groups"][1]["type"] = json!("url-test");
        assert!(sanitize_managed_config(&m).is_err());

        // 8. Fallback group with 1 member or nested group member rejected
        let mut m = sample_valid_managed_input();
        m["proxy-groups"][1]["proxies"] = json!(["node-a"]);
        assert!(sanitize_managed_config(&m).is_err());

        let mut m = sample_valid_managed_input();
        m["proxy-groups"][1]["proxies"] = json!(["node-a", "Protected"]);
        assert!(sanitize_managed_config(&m).is_err());

        // 9. Error messages never leak secret credentials (uuid / password / reality public-key)
        let mut m = sample_valid_managed_input();
        m["proxies"][0]["uuid"] = json!("not-a-valid-secret-uuid-9999");
        let err = sanitize_managed_config(&m).unwrap_err().to_string();
        assert!(!err.contains("not-a-valid-secret-uuid-9999"));

        let mut m = sample_valid_managed_input();
        m["proxies"][1]["password"] = json!("super-secret-pass\r\n");
        let err = sanitize_managed_config(&m).unwrap_err().to_string();
        assert!(!err.contains("super-secret-pass"));

        // 10. Regression tests for Review [7] P1 findings:
        // (a) ws-opts.path `?ed=` smuggling rejected
        for bad_path in ["/ws?ed=10000000", "/ws#frag", "/ws=1", "/__CFC_SESSION_PASS__"] {
            let mut m = sample_valid_managed_input();
            let mut ws = sample_vless_ws("node-a");
            ws["ws-opts"]["path"] = json!(bad_path);
            m["proxies"][0] = ws;
            assert!(
                sanitize_managed_config(&m).is_err(),
                "expected bad ws path {bad_path} to be rejected"
            );
        }

        // (b) Session placeholder injection in Trojan password, gRPC service name, and node names rejected
        let mut m = sample_valid_managed_input();
        m["proxies"][1]["password"] = json!(SESSION_AUTH_PASS_PLACEHOLDER);
        assert!(sanitize_managed_config(&m).is_err());

        let mut m = sample_valid_managed_input();
        m["proxies"][1]["grpc-opts"]["grpc-service-name"] = json!(SESSION_AUTH_USER_PLACEHOLDER);
        assert!(sanitize_managed_config(&m).is_err());

        // (c) Identifier injection (`<<`, `?`, `#`, `,`, leading/trailing spaces, placeholder) rejected
        for bad_name in ["<<", "a?b", "a#b", "a,DIRECT", " leading", "trailing ", SESSION_AUTH_USER_PLACEHOLDER] {
            let mut m = sample_valid_managed_input();
            m["proxies"][0]["name"] = json!(bad_name);
            m["proxy-groups"][0]["proxies"] = json!(["AutoPool", bad_name, "node-b"]);
            m["proxy-groups"][1]["proxies"] = json!([bad_name, "node-b"]);
            assert!(
                sanitize_managed_config(&m).is_err(),
                "expected bad identifier {bad_name:?} to be rejected"
            );
        }

        // (d) BSD inet_aton hex/octal IPv4 shorthands and special IPv6 blocks rejected
        for bad_server in [
            "127.0.0.0x1",
            "127.0x1",
            "0x7f.0x1",
            "0177.0.0.0x1",
            "10.0.0.0x1",
            "169.254.169.0xfe",
            "2002:7f00:0001::1",
            "2001::1",
            "2001:db8::1",
            "3fff::1",
            "192.0.0.1",
            "192.88.99.1",
        ] {
            let mut m = sample_valid_managed_input();
            m["proxies"][0]["server"] = json!(bad_server);
            assert!(
                sanitize_managed_config(&m).is_err(),
                "expected bad server {bad_server} to be rejected"
            );
        }

        // (e) Odd-length hex short-id rejected
        let mut m = sample_valid_managed_input();
        m["proxies"][0]["reality-opts"]["short-id"] = json!("abc");
        assert!(sanitize_managed_config(&m).is_err());

        // (f) udp: true rejected on VLESS and Trojan nodes
        let mut m = sample_valid_managed_input();
        m["proxies"][0]["udp"] = json!(true);
        assert!(sanitize_managed_config(&m).is_err());
        let mut m = sample_valid_managed_input();
        m["proxies"][1]["udp"] = json!(true);
        assert!(sanitize_managed_config(&m).is_err());

        // (g) sanitize_managed_config_bytes rejects duplicate-key smuggling
        let dup_raw = br#"{"proxies":[{"name":"a","type":"vless","server":"203.0.113.10","port":443,"uuid":"550e8400-e29b-41d4-a716-446655440000","tls":true,"servername":"edge.example.com","skip-cert-verify":true,"skip-cert-verify":false}],"proxy-groups":[{"name":"G","type":"select","proxies":["a"]}]}"#;
        assert!(matches!(
            sanitize_managed_config_bytes(dup_raw),
            Err(DigestError::DuplicateKey { .. })
        ));
    }

    #[test]
    fn sanitize_accepts_trojan_ws_and_vless_grpc_and_validates_deep_json_limit() {
        let input = json!({
            "proxies": [
                {
                    "name": "vless-grpc",
                    "type": "vless",
                    "server": "2606:4700:4700::1111",
                    "port": 443,
                    "uuid": SAMPLE_UUID_A,
                    "tls": true,
                    "network": "grpc",
                    "servername": "grpc.example.com",
                    "client-fingerprint": "chrome",
                    "alpn": ["h2"],
                    "grpc-opts": {
                        "grpc-service-name": "vlessGrpcSvc"
                    }
                },
                {
                    "name": "trojan-ws",
                    "type": "trojan",
                    "server": "trojan.example.com",
                    "port": 443,
                    "password": "trojan-ws-fixture-password",
                    "sni": "trojan.example.com",
                    "udp": false,
                    "network": "ws",
                    "client-fingerprint": "edge",
                    "alpn": ["http/1.1"],
                    "skip-cert-verify": false,
                    "ws-opts": {
                        "path": "/trojan-ws",
                        "headers": { "Host": "trojan.example.com" }
                    }
                }
            ],
            "proxy-groups": [
                {
                    "name": "Main",
                    "type": "select",
                    "proxies": ["Pool", "vless-grpc", "trojan-ws"]
                },
                {
                    "name": "Pool",
                    "type": "fallback",
                    "proxies": ["vless-grpc", "trojan-ws"]
                }
            ]
        });

        let sanitized = sanitize_managed_config(&input).unwrap();
        assert_eq!(sanitized["proxies"].as_array().unwrap().len(), 2);
        assert_eq!(sanitized["listeners"][0]["proxy"], "Main");
        assert_eq!(sanitized["listeners"][0]["udp"], false);
        assert_eq!(sanitized["proxies"][1]["udp"], false);
        assert_eq!(sanitized["proxies"][1]["skip-cert-verify"], false);

        // Deeply nested JSON (> 32) passed into sanitize_managed_config fails closed before schema walk
        let mut deep = json!(1);
        for _ in 0..33 {
            deep = json!({"nested": deep});
        }
        assert_eq!(
            sanitize_managed_config(&deep),
            Err(DigestError::DepthLimitExceeded { max_depth: 32 })
        );
    }

    #[test]
    fn sanitize_validates_explicit_bootstrap_nameserver_and_rejects_system_fallback() {
        // Valid Tier 1 trap (IP-only config), IP-literal DoH, IPv6 DoH, and DoT accepted
        for valid in [
            json!(["tcp://127.0.0.1:1"]),
            json!(["https://1.1.1.1/dns-query", "https://223.5.5.5/dns-query"]),
            json!(["https://[2606:4700:4700::1111]/dns-query"]),
            json!(["tls://1.1.1.1:853", "tls://[2606:4700:4700::1111]:853"]),
        ] {
            let mut m = sample_valid_managed_input();
            m["proxy-server-nameserver"] = valid.clone();
            let out = sanitize_managed_config(&m).unwrap();
            assert_eq!(out["dns"]["proxy-server-nameserver"], valid);
        }

        // Tier 1 trap MUST be rejected when any proxy uses a domain hostname
        let mut domain_cfg = sample_valid_managed_input();
        domain_cfg["proxies"][0] = sample_vless_ws("node-a");
        domain_cfg["proxy-server-nameserver"] = json!(["tcp://127.0.0.1:1"]);
        assert!(matches!(
            sanitize_managed_config(&domain_cfg),
            Err(DigestError::InvalidBootstrapNameserver { .. })
        ));

        // Also accepted via `dns: { proxy-server-nameserver: [...] }`
        let mut via_dns = sample_valid_managed_input();
        via_dns["dns"] = json!({"proxy-server-nameserver": ["https://223.5.5.5/dns-query"]});
        let out = sanitize_managed_config(&via_dns).unwrap();
        assert_eq!(
            out["dns"]["proxy-server-nameserver"],
            json!(["https://223.5.5.5/dns-query"])
        );

        // Bare IPs (plaintext UDP/53!), empty list, system, dhcp, plain HTTP, domain-based DoH, loopback/private IPs all rejected
        for invalid in [
            json!([]),
            json!(["1.1.1.1"]),
            json!(["223.5.5.5"]),
            json!(["2606:4700:4700::1111"]),
            json!(["system"]),
            json!(["dhcp://en0"]),
            json!(["http://1.1.1.1/dns-query"]),
            json!(["udp://1.1.1.1:53"]),
            json!(["https://1.1.1.1/other-path"]),
            json!(["https://dns.google/dns-query"]),
            json!(["https://cloudflare-dns.com/dns-query"]),
            json!(["tls://dns.google:853"]),
            json!(["127.0.0.1"]),
            json!(["192.168.1.1"]),
            json!(["0.0.0.0"]),
            json!(["https://127.0.0.1/dns-query"]),
            json!(["https://1.1.1.1/dns-query#GLOBAL"]),
            json!(["not-a-resolver"]),
        ] {
            let mut m = sample_valid_managed_input();
            m["proxy-server-nameserver"] = invalid.clone();
            assert!(
                matches!(
                    sanitize_managed_config(&m),
                    Err(DigestError::InvalidBootstrapNameserver { .. })
                ),
                "expected invalid bootstrap nameserver {invalid} to be rejected"
            );
        }
    }
}

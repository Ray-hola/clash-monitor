//! Hardened YAML parsing, 0.7.0 offline proxy importers, and memory-bounded
//! redacted preview store for Claude Monitor 0.7 (`cfc-gateway`).
//!
//! Implements the architectural contracts from `docs/M-1-ARCHITECTURE-DECISIONS.md`
//! (§5.3, §6.2, §6.3, §10.1, §10.3):
//!
//! 1. **[`YamlBackend`] trait**: single-method abstraction
//!    (`parse_yaml_to_canonical(&self, bytes: &[u8], budget: &ParseBudget) -> Result<Value, ImportError>`)
//!    so M2b's migration from `serde_yaml 0.9.34` to pure-Rust `#![forbid(unsafe_code)]`
//!    `saphyr-parser` is a single-module drop-in with zero caller churn.
//! 2. **[`BudgetedCanonicalSeed`] + lexical YAML pre-scanner**:
//!    - Enforces [`ParseBudget`] (`max_input_bytes`, `max_depth = 32`,
//!      `max_total_nodes = 250_000`, `max_expanded_bytes = 16 MiB`,
//!      `max_anchors = 512`, `max_aliases_expanded`, `max_alias_depth = 4`,
//!      `max_documents = 1`).
//!    - Pre-scans raw YAML bytes in linear time (`< 50ms` fail-closed) to stop
//!      Billion Laughs alias bombs, anchor floods, explicit/custom tags
//!      (`!tag`, `!!binary`, `!!ruby/object`, `!<...>`, `%TAG`), UTF-16/32 BOMs,
//!      embedded NULs, and multi-document streams (`---`) before `serde_yaml`
//!      expands aliases.
//!    - Deserializes mapping keys strictly via `deserialize_any` (so booleans,
//!      numbers, nulls, and collections are NEVER coerced to strings), rejects
//!      duplicate keys at every nesting depth, rejects YAML merge keys (`<<`),
//!      rejects non-finite floats and out-of-range integers, and recursively
//!      canonicalizes object key order.
//! 3. **Offline 0.7.0 Importers**:
//!    - [`parse_local_yaml_import`]: extracts ONLY `proxies` & `proxy-groups`,
//!      records per-entry accepted/rejected diagnostics, enforces bootstrap DNS
//!      tier policy, and feeds into [`crate::digest::sanitize_managed_config`].
//!    - [`parse_node_uris`]: line-by-line parser for `vless://` (TLS/Reality/WS/gRPC)
//!      and `trojan://` (TLS/SNI/WS/gRPC); **explicitly rejects `http://` and
//!      `https://` subscription URLs with `E_SUBSCRIPTION_UNSUPPORTED_IN_0_7`**.
//!    - [`parse_verge_one_shot_import`]: strips `tun`, `rules`,
//!      `external-controller`, `proxy-providers`, `rule-providers`, etc., and
//!      extracts only whitelisted `proxies`/`proxy-groups`.
//! 4. **[`PreviewStore`]**: holds at most 2 in-memory pending import previews
//!    with a 120-second TTL backed by [`crate::clock::Clock`] (`CLOCK_MONOTONIC`
//!    in production), one-time 256-bit CSPRNG `preview_token`, zeroization on
//!    consume/expire/evict/drop, and strictly redacted summaries that NEVER
//!    expose `uuid`, `password`, or `reality-opts` secrets.

#![forbid(unsafe_code)]

use crate::clock::Clock;
use crate::digest::{
    canonical_json_bytes, is_reserved_proxy_name, managed_config_digest_v2,
    sanitize_managed_config, validate_bootstrap_nameserver, DigestError,
    DEFAULT_BOOTSTRAP_NAMESERVERS, MAX_GROUPS, MAX_PROXIES, TIER1_IP_ONLY_BOOTSTRAP_NAMESERVER,
};
use crate::layer2::{volatile_zeroize_string, volatile_zeroize_vec, ZeroizingArray};
use crate::types::{MonotonicNs, NS_PER_SEC};
use serde::de::{self, DeserializeSeed, EnumAccess, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::File;
use std::hint::black_box;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Budget, Limit, and Preset Constants
// ---------------------------------------------------------------------------

/// Maximum decoded raw input bytes for `proxy.import_preview` (512 KiB, §0 & §10.2).
pub const MAX_IMPORT_INPUT_BYTES: usize = 512 * 1024;

/// Maximum raw YAML input bytes for external `clash-verge.yaml` (2 MiB, §0 & §5.3).
pub const MAX_VERGE_YAML_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum YAML event/token budget (§5.3).
pub const DEFAULT_MAX_EVENTS: usize = 250_000;

/// Default maximum container nesting depth (§5.3).
pub const DEFAULT_MAX_DEPTH: usize = 32;

/// Default maximum total deserialized value nodes (§5.3).
pub const DEFAULT_MAX_TOTAL_NODES: usize = 250_000;

/// Default maximum cumulative expanded bytes (16 MiB, §5.3).
pub const DEFAULT_MAX_EXPANDED_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum YAML anchors (`&anchor`) allowed (§5.3).
pub const DEFAULT_MAX_ANCHORS: usize = 512;

/// Default maximum expanded alias invocations for built-in YAML import (`0`, §5.3).
pub const DEFAULT_BUILTIN_MAX_ALIASES_EXPANDED: usize = 0;

/// Default maximum expanded alias invocations for external Verge YAML (`1024`, §5.3).
pub const DEFAULT_VERGE_MAX_ALIASES_EXPANDED: usize = 1_024;

/// Default maximum alias dereference chain depth (`4`, §5.3).
pub const DEFAULT_MAX_ALIAS_DEPTH: usize = 4;

/// Default maximum YAML documents in a stream (`1`, §5.3).
pub const DEFAULT_MAX_DOCUMENTS: usize = 1;

/// Maximum number of concurrent in-memory pending import previews (§10.3).
pub const MAX_PENDING_PREVIEWS: usize = 2;

/// Pending preview time-to-live in whole seconds (120s, §10.3).
pub const PREVIEW_TTL_SECS: u64 = 120;

/// Pending preview time-to-live in exact integer nanoseconds (`120_000_000_000`).
pub const PREVIEW_TTL_NS: MonotonicNs = PREVIEW_TTL_SECS * NS_PER_SEC;

/// CSPRNG entropy size in raw bytes for one-time `preview_token` (256 bits -> 64 hex chars).
const PREVIEW_TOKEN_ENTROPY_BYTES: usize = 32;

/// Canonical 0.7.0 error code for unsupported remote subscription URLs (§10.3).
pub const E_SUBSCRIPTION_UNSUPPORTED_IN_0_7: &str = "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7";

/// Built-in Tier 2 bootstrap DNS presets (§6.3, domestic + global reachable encrypted IP-literal DoH).
pub const BOOTSTRAP_PRESET_CLOUDFLARE: &[&str] = DEFAULT_BOOTSTRAP_NAMESERVERS;
pub const BOOTSTRAP_PRESET_ALIDNS: &[&str] = &[
    "https://223.5.5.5/dns-query",
    "https://223.6.6.6/dns-query",
];
pub const BOOTSTRAP_PRESET_DNSPOD: &[&str] = &["https://1.12.12.12/dns-query"];
pub const BOOTSTRAP_PRESET_QUAD9: &[&str] = &[
    "https://9.9.9.9/dns-query",
    "https://149.112.112.112/dns-query",
];
pub const BOOTSTRAP_PRESET_GOOGLE: &[&str] = &[
    "https://8.8.8.8/dns-query",
    "https://8.8.4.4/dns-query",
];

const REDACTED_TEXT: &str = "[REDACTED]";

// ---------------------------------------------------------------------------
// ParseBudget & YamlBackend Trait
// ---------------------------------------------------------------------------

/// Strict fail-closed resource budget for YAML parsing (§5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseBudget {
    /// Maximum raw input length in bytes.
    pub max_input_bytes: usize,
    /// Maximum lexical events/tokens budget.
    pub max_events: usize,
    /// Maximum container (mapping/sequence) nesting depth.
    pub max_depth: usize,
    /// Maximum total deserialized JSON value nodes.
    pub max_total_nodes: usize,
    /// Maximum cumulative expanded bytes during deserialization.
    pub max_expanded_bytes: usize,
    /// Maximum YAML anchor (`&anchor`) definitions.
    pub max_anchors: usize,
    /// Maximum expanded alias (`*alias`) invocations (`0` for built-in import, `1024` for Verge).
    pub max_aliases_expanded: usize,
    /// Maximum alias dereference chain depth (`4` by default).
    pub max_alias_depth: usize,
    /// Maximum YAML documents per stream (`1` by default).
    pub max_documents: usize,
}

impl ParseBudget {
    /// Hardened budget for built-in local YAML import (`512 KiB`, zero aliases allowed).
    pub const fn builtin_import() -> Self {
        Self {
            max_input_bytes: MAX_IMPORT_INPUT_BYTES,
            max_events: DEFAULT_MAX_EVENTS,
            max_depth: DEFAULT_MAX_DEPTH,
            max_total_nodes: DEFAULT_MAX_TOTAL_NODES,
            max_expanded_bytes: DEFAULT_MAX_EXPANDED_BYTES,
            max_anchors: DEFAULT_MAX_ANCHORS,
            max_aliases_expanded: DEFAULT_BUILTIN_MAX_ALIASES_EXPANDED,
            max_alias_depth: DEFAULT_MAX_ALIAS_DEPTH,
            max_documents: DEFAULT_MAX_DOCUMENTS,
        }
    }

    /// Hardened budget for external Clash Verge `clash-verge.yaml` (`2 MiB`, up to 1024 expanded aliases).
    pub const fn external_verge() -> Self {
        Self {
            max_input_bytes: MAX_VERGE_YAML_BYTES,
            max_events: DEFAULT_MAX_EVENTS,
            max_depth: DEFAULT_MAX_DEPTH,
            max_total_nodes: DEFAULT_MAX_TOTAL_NODES,
            max_expanded_bytes: DEFAULT_MAX_EXPANDED_BYTES,
            max_anchors: DEFAULT_MAX_ANCHORS,
            max_aliases_expanded: DEFAULT_VERGE_MAX_ALIASES_EXPANDED,
            max_alias_depth: DEFAULT_MAX_ALIAS_DEPTH,
            max_documents: DEFAULT_MAX_DOCUMENTS,
        }
    }
}

impl Default for ParseBudget {
    fn default() -> Self {
        Self::builtin_import()
    }
}

/// Insertion-order-preserving YAML value returned by [`YamlBackend::parse_yaml_to_ordered`]
/// for read-only V1 failover compatibility (`crate::mihomo::v1_compat_node_digest`) and
/// external listener extraction.
#[derive(Debug, Clone, PartialEq)]
pub enum OrderedYamlValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Array(Vec<OrderedYamlValue>),
    Object(Vec<(String, OrderedYamlValue)>),
}

impl OrderedYamlValue {
    /// Convert a canonical [`serde_json::Value`] into an [`OrderedYamlValue`].
    pub fn from_json_value(value: Value) -> Result<Self, ImportError> {
        match value {
            Value::Null => Ok(Self::Null),
            Value::Bool(b) => Ok(Self::Bool(b)),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(Self::Int(i))
                } else if let Some(u) = n.as_u64() {
                    Ok(Self::Uint(u))
                } else if let Some(f) = n.as_f64() {
                    if !f.is_finite() {
                        return Err(ImportError::NonFiniteNumber);
                    }
                    Ok(Self::Float(f))
                } else {
                    Err(ImportError::NonFiniteNumber)
                }
            }
            Value::String(s) => Ok(Self::String(s)),
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::from_json_value(item)?);
                }
                Ok(Self::Array(out))
            }
            Value::Object(map) => {
                let mut out = Vec::with_capacity(map.len());
                for (k, v) in map {
                    out.push((k, Self::from_json_value(v)?));
                }
                Ok(Self::Object(out))
            }
        }
    }
}

/// Pluggable YAML-to-canonical-JSON backend trait.
///
/// Isolates the YAML parser implementation behind a single trait so M2b's
/// replacement of `serde_yaml 0.9.34` with pure-Rust `#![forbid(unsafe_code)]`
/// `saphyr-parser` requires changing only this backend implementation.
pub trait YamlBackend: Send + Sync {
    /// Parse raw YAML bytes into a recursively key-sorted canonical [`serde_json::Value`]
    /// while strictly enforcing `budget`.
    fn parse_yaml_to_canonical(
        &self,
        bytes: &[u8],
        budget: &ParseBudget,
    ) -> Result<Value, ImportError>;

    /// Parse raw YAML bytes into an insertion-order-preserving [`OrderedYamlValue`]
    /// while strictly enforcing `budget` (pre-scanner + streaming seed).
    fn parse_yaml_to_ordered(
        &self,
        bytes: &[u8],
        budget: &ParseBudget,
    ) -> Result<OrderedYamlValue, ImportError> {
        let canonical = self.parse_yaml_to_canonical(bytes, budget)?;
        OrderedYamlValue::from_json_value(canonical)
    }
}

/// Default M1/M2 YAML backend wrapping `serde_yaml 0.9.34` with linear-time raw
/// lexical pre-scanning and streaming [`BudgetedCanonicalSeed`] / [`BudgetedOrderedSeed`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SerdeYamlBackend;

impl YamlBackend for SerdeYamlBackend {
    fn parse_yaml_to_canonical(
        &self,
        bytes: &[u8],
        budget: &ParseBudget,
    ) -> Result<Value, ImportError> {
        parse_yaml_with_serde_yaml(bytes, budget)
    }

    fn parse_yaml_to_ordered(
        &self,
        bytes: &[u8],
        budget: &ParseBudget,
    ) -> Result<OrderedYamlValue, ImportError> {
        parse_yaml_ordered_with_serde_yaml(bytes, budget)
    }
}

/// Construct the default YAML backend for 0.7.0.
pub const fn default_yaml_backend() -> SerdeYamlBackend {
    SerdeYamlBackend
}

// ---------------------------------------------------------------------------
// Error Type (Never Interpolates Secret Material)
// ---------------------------------------------------------------------------

/// Structured, fail-closed error returned by YAML parsing, offline importers,
/// and [`PreviewStore`].
///
/// Error variants and formatted messages NEVER interpolate secret field values
/// (`uuid`, `password`, `public-key`, `short-id`, raw URIs, or subscription tokens).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportError {
    InputTooLarge { len: usize, limit: usize },
    BomForbidden,
    InvalidUtf8,
    EmbeddedNul,
    MultiDocumentForbidden { max_documents: usize },
    MergeKeyForbidden,
    DuplicateKey { key: String },
    NonStringKey { found: String },
    CustomTagForbidden { tag: String },
    AnchorLimitExceeded { count: usize, limit: usize },
    AliasBombDetected { detail: String },
    DepthLimitExceeded { max_depth: usize },
    NodeLimitExceeded { max_nodes: usize },
    ExpandedBytesExceeded { max_bytes: usize },
    EventLimitExceeded { max_events: usize },
    NonFiniteNumber,
    YamlSyntax(String),
    SubscriptionUnsupportedIn07,
    UnsupportedProtocol { protocol: String },
    DnsBootstrapRequired { detail: String },
    NoValidNodes { detail: String },
    InvalidNode { detail: String },
    SanitizeFailed(DigestError),
    PreviewExpired,
    DigestMismatch,
    RandomGenerationFailed(&'static str),
}

impl ImportError {
    /// Canonical console-v2 error code from `docs/M-1-ARCHITECTURE-DECISIONS.md` §10.3.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InputTooLarge { .. } => "E_FRAME_TOO_LARGE",
            Self::SubscriptionUnsupportedIn07 => E_SUBSCRIPTION_UNSUPPORTED_IN_0_7,
            Self::UnsupportedProtocol { .. } => "E_UNSUPPORTED_PROTOCOL",
            Self::DnsBootstrapRequired { .. } => "E_DNS_BOOTSTRAP_REQUIRED",
            Self::PreviewExpired => "E_PREVIEW_EXPIRED",
            Self::DigestMismatch => "E_DIGEST_MISMATCH",
            Self::SanitizeFailed(DigestError::InvalidBootstrapNameserver { .. }) => {
                "E_DNS_BOOTSTRAP_REQUIRED"
            }
            Self::BomForbidden
            | Self::InvalidUtf8
            | Self::EmbeddedNul
            | Self::MultiDocumentForbidden { .. }
            | Self::MergeKeyForbidden
            | Self::DuplicateKey { .. }
            | Self::NonStringKey { .. }
            | Self::CustomTagForbidden { .. }
            | Self::AnchorLimitExceeded { .. }
            | Self::AliasBombDetected { .. }
            | Self::DepthLimitExceeded { .. }
            | Self::NodeLimitExceeded { .. }
            | Self::ExpandedBytesExceeded { .. }
            | Self::EventLimitExceeded { .. }
            | Self::NonFiniteNumber
            | Self::YamlSyntax(_)
            | Self::NoValidNodes { .. }
            | Self::InvalidNode { .. }
            | Self::SanitizeFailed(_)
            | Self::RandomGenerationFailed(_) => "E_INVALID_NODE",
        }
    }

    /// Fine-grained diagnostic sub-code for structured logs and telemetry.
    pub const fn detail_code(&self) -> &'static str {
        match self {
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::BomForbidden => "YAML_BOM_FORBIDDEN",
            Self::InvalidUtf8 => "YAML_INVALID_UTF8",
            Self::EmbeddedNul => "YAML_EMBEDDED_NUL",
            Self::MultiDocumentForbidden { .. } => "YAML_MULTI_DOCUMENT",
            Self::MergeKeyForbidden => "YAML_MERGE_KEY",
            Self::DuplicateKey { .. } => "YAML_DUPLICATE_KEY",
            Self::NonStringKey { .. } => "YAML_NON_STRING_KEY",
            Self::CustomTagForbidden { .. } => "YAML_CUSTOM_TAG",
            Self::AnchorLimitExceeded { .. } => "YAML_ANCHOR_LIMIT",
            Self::AliasBombDetected { .. } => "YAML_ALIAS_BOMB",
            Self::DepthLimitExceeded { .. } => "YAML_DEPTH_LIMIT",
            Self::NodeLimitExceeded { .. } => "YAML_NODE_LIMIT",
            Self::ExpandedBytesExceeded { .. } => "YAML_EXPANDED_BYTES_LIMIT",
            Self::EventLimitExceeded { .. } => "YAML_EVENT_LIMIT",
            Self::NonFiniteNumber => "YAML_NON_FINITE_NUMBER",
            Self::YamlSyntax(_) => "YAML_SYNTAX",
            Self::SubscriptionUnsupportedIn07 => E_SUBSCRIPTION_UNSUPPORTED_IN_0_7,
            Self::UnsupportedProtocol { .. } => "E_UNSUPPORTED_PROTOCOL",
            Self::DnsBootstrapRequired { .. } => "E_DNS_BOOTSTRAP_REQUIRED",
            Self::NoValidNodes { .. } => "NO_VALID_NODES",
            Self::InvalidNode { .. } => "E_INVALID_NODE",
            Self::SanitizeFailed(_) => "SANITIZE_FAILED",
            Self::PreviewExpired => "E_PREVIEW_EXPIRED",
            Self::DigestMismatch => "E_DIGEST_MISMATCH",
            Self::RandomGenerationFailed(_) => "CSPRNG_FAILED",
        }
    }
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge { len, limit } => {
                write!(f, "input size {len} bytes exceeds limit of {limit} bytes")
            }
            Self::BomForbidden => {
                f.write_str("UTF-16/UTF-32 byte-order mark (BOM) is forbidden in YAML input")
            }
            Self::InvalidUtf8 => f.write_str("YAML input is not valid UTF-8"),
            Self::EmbeddedNul => f.write_str("embedded NUL byte is forbidden in import input"),
            Self::MultiDocumentForbidden { max_documents } => write!(
                f,
                "multi-document YAML stream exceeds maximum document count of {max_documents}"
            ),
            Self::MergeKeyForbidden => f.write_str("YAML merge key '<<' is forbidden"),
            Self::DuplicateKey { key } => write!(f, "duplicate YAML mapping key: {key:?}"),
            Self::NonStringKey { found } => {
                write!(f, "non-string YAML mapping key is forbidden (got {found})")
            }
            Self::CustomTagForbidden { tag } => {
                write!(f, "explicit or custom YAML tag {tag:?} is forbidden")
            }
            Self::AnchorLimitExceeded { count, limit } => {
                write!(f, "YAML anchor count {count} exceeds limit of {limit}")
            }
            Self::AliasBombDetected { detail } => {
                write!(f, "YAML alias expansion rejected: {detail}")
            }
            Self::DepthLimitExceeded { max_depth } => {
                write!(f, "YAML nesting depth exceeds limit of {max_depth}")
            }
            Self::NodeLimitExceeded { max_nodes } => {
                write!(f, "YAML total node count exceeds limit of {max_nodes}")
            }
            Self::ExpandedBytesExceeded { max_bytes } => {
                write!(
                    f,
                    "YAML expanded size exceeds limit of {max_bytes} bytes"
                )
            }
            Self::EventLimitExceeded { max_events } => {
                write!(f, "YAML lexical event count exceeds limit of {max_events}")
            }
            Self::NonFiniteNumber => {
                f.write_str("non-finite float (NaN/Infinity) or out-of-range integer is forbidden")
            }
            Self::YamlSyntax(msg) => write!(f, "invalid YAML syntax: {msg}"),
            Self::SubscriptionUnsupportedIn07 => f.write_str(
                "remote HTTP/HTTPS subscription URLs are not supported in 0.7.0 (E_SUBSCRIPTION_UNSUPPORTED_IN_0_7)",
            ),
            Self::UnsupportedProtocol { protocol } => write!(
                f,
                "unsupported proxy protocol {protocol:?} in 0.7.0 (only vless and trojan are supported)"
            ),
            Self::DnsBootstrapRequired { detail } => {
                write!(f, "explicit bootstrap DNS confirmation required: {detail}")
            }
            Self::NoValidNodes { detail } => write!(f, "no valid proxy nodes imported: {detail}"),
            Self::InvalidNode { detail } => write!(f, "invalid proxy node: {detail}"),
            Self::SanitizeFailed(err) => write!(f, "config sanitization failed: {err}"),
            Self::PreviewExpired => {
                f.write_str("import preview token is missing, already consumed, or expired")
            }
            Self::DigestMismatch => {
                f.write_str("expected Config Digest V2 does not match pending import preview")
            }
            Self::RandomGenerationFailed(reason) => {
                write!(f, "CSPRNG token generation failed: {reason}")
            }
        }
    }
}

impl std::error::Error for ImportError {}

impl From<DigestError> for ImportError {
    fn from(err: DigestError) -> Self {
        match err {
            DigestError::InvalidBootstrapNameserver { detail } => {
                Self::DnsBootstrapRequired { detail }
            }
            other => Self::SanitizeFailed(other),
        }
    }
}

// ---------------------------------------------------------------------------
// Bootstrap DNS Choice (Two-Tier Policy per §6.3)
// ---------------------------------------------------------------------------

/// Maximum diagnostic items stored per rejected/stripped category in
/// [`ImportDiagnostics`] so malformed bulk pastes cannot amplify
/// [`RedactedPreviewSummary`] past `console-v2.sock`'s 256 KiB reply cap.
pub const MAX_DIAGNOSTIC_ENTRIES: usize = 128;

/// Maximum proxy entries inspected via `probe_validate_single_proxy` per import.
pub const MAX_INSPECTED_PROXIES: usize = 512;

/// Maximum proxy groups inspected per import before rejecting overflow.
pub const MAX_INSPECTED_GROUPS: usize = 256;

/// Maximum non-empty URI lines inspected per `parse_node_uris` import.
pub const MAX_INSPECTED_URI_LINES: usize = 2048;

/// Explicit two-tier bootstrap DNS policy selected by the user during offline import (§6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "policy", rename_all = "snake_case", deny_unknown_fields)]
pub enum BootstrapDnsChoice {
    /// Tier 1 (`ip_only_zero_bootstrap_dns`): zero direct bootstrap DNS (`tcp://127.0.0.1:1`).
    ///
    /// Valid ONLY when all accepted proxy nodes use global unicast IP literal `server`s.
    /// Fails closed with [`ImportError::DnsBootstrapRequired`] (`E_DNS_BOOTSTRAP_REQUIRED`)
    /// if any accepted proxy node uses a domain `server`.
    IpOnlyZeroBootstrap,
    /// Tier 2 (`explicit_bootstrap_dns`): user-confirmed encrypted IP-literal DoH
    /// (`https://<global-ip>/dns-query`) or DoT (`tls://<global-ip>:<port>`) resolvers.
    ExplicitBootstrapDns { nameservers: Vec<String> },
}

impl BootstrapDnsChoice {
    /// Convenience constructor for Tier 2 explicit bootstrap DNS from a slice of URLs.
    pub fn explicit<I, S>(nameservers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::ExplicitBootstrapDns {
            nameservers: nameservers.into_iter().map(Into::into).collect(),
        }
    }

    /// Canonical policy identifier matching `docs/M-1-ARCHITECTURE-DECISIONS.md` §6.3.
    pub const fn policy_name(&self) -> &'static str {
        match self {
            Self::IpOnlyZeroBootstrap => "ip_only_zero_bootstrap_dns",
            Self::ExplicitBootstrapDns { .. } => "explicit_bootstrap_dns",
        }
    }

    /// Resolve and validate the `proxy-server-nameserver` list for an accepted proxy set.
    fn resolve_nameservers(&self, all_servers_are_ip: bool) -> Result<Vec<String>, ImportError> {
        match self {
            Self::IpOnlyZeroBootstrap => {
                if !all_servers_are_ip {
                    return Err(ImportError::DnsBootstrapRequired {
                        detail: "one or more imported nodes use a domain server; confirm explicit IP-literal DoH/DoT bootstrap DNS".into(),
                    });
                }
                Ok(vec![TIER1_IP_ONLY_BOOTSTRAP_NAMESERVER.to_string()])
            }
            Self::ExplicitBootstrapDns { nameservers } => {
                if nameservers.is_empty() {
                    return Err(ImportError::DnsBootstrapRequired {
                        detail: "explicit bootstrap DNS resolver list must not be empty".into(),
                    });
                }
                for entry in nameservers {
                    validate_bootstrap_nameserver(entry).map_err(|err| {
                        ImportError::DnsBootstrapRequired {
                            detail: err.to_string(),
                        }
                    })?;
                }
                Ok(nameservers.clone())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Step 2A: Linear-Time Raw YAML Lexical Pre-Scanner (Billion Laughs / Tags /
// Multi-Doc / BOM / NUL Defense)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct AnchorScope {
    id: usize,
    defined_line: usize,
    flow_depth: usize,
    scope_indent: usize,
    is_seq_item: bool,
    started_in_flow: bool,
    saw_inline_content: bool,
    entered_nested_flow: bool,
    is_block_collection_on_def_line: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorVisit {
    Visiting,
    Visited { depth: usize, calls: usize },
}

/// Validate raw bytes (size, BOM, embedded NUL, Unicode line breaks, UTF-8) and
/// pre-scan YAML tokens in linear time before `serde_yaml` constructs or expands
/// any alias graph.
///
/// Returns the validated UTF-8 slice (with an optional leading UTF-8 BOM stripped
/// so the pre-scanner and `serde_yaml` observe byte-identical input).
fn prescan_yaml<'a>(bytes: &'a [u8], budget: &ParseBudget) -> Result<&'a [u8], ImportError> {
    if bytes.len() > budget.max_input_bytes {
        return Err(ImportError::InputTooLarge {
            len: bytes.len(),
            limit: budget.max_input_bytes,
        });
    }
    if budget.max_documents == 0 {
        return Err(ImportError::MultiDocumentForbidden { max_documents: 0 });
    }

    // Reject UTF-32 BE, UTF-32 LE, UTF-16 LE, and UTF-16 BE BOMs immediately.
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
        || bytes.starts_with(&[0xFF, 0xFE])
        || bytes.starts_with(&[0xFE, 0xFF])
    {
        return Err(ImportError::BomForbidden);
    }

    // Strip optional single leading UTF-8 BOM so both pre-scanner and parser see identical bytes.
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);

    if slice.contains(&0) {
        return Err(ImportError::EmbeddedNul);
    }

    let text = std::str::from_utf8(slice).map_err(|_| ImportError::InvalidUtf8)?;

    // Reject any second / interior UTF-8 BOM (`U+FEFF`), which `unsafe-libyaml`
    // strips at column 0 of any line and would otherwise desync lexical scanning.
    if text.contains('\u{FEFF}') {
        return Err(ImportError::BomForbidden);
    }

    // Reject Unicode line-break characters (`NEL U+0085`, `LS U+2028`, `PS U+2029`)
    // that `unsafe-libyaml`'s `IS_BREAK_AT!` treats as EOL (closing comment-bypass
    // differentials).
    if text
        .chars()
        .any(|c| matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}'))
    {
        return Err(ImportError::YamlSyntax(
            "forbidden Unicode line separator (U+0085/U+2028/U+2029) in YAML".into(),
        ));
    }

    prescan_yaml_tokens(text.as_bytes(), budget)?;
    Ok(slice)
}

fn is_yaml_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn is_yaml_eol(b: u8) -> bool {
    b == b'\n' || b == b'\r'
}

fn is_anchor_char(b: u8) -> bool {
    !is_yaml_ws(b) && !is_yaml_eol(b) && !matches!(b, b'[' | b']' | b'{' | b'}' | b',')
}

fn is_tag_stop(b: u8) -> bool {
    is_yaml_ws(b) || is_yaml_eol(b) || matches!(b, b',' | b']' | b'}')
}

fn is_doc_marker_boundary(bytes: &[u8], idx: usize) -> bool {
    idx >= bytes.len() || is_yaml_ws(bytes[idx]) || is_yaml_eol(bytes[idx])
}

/// Check if `|` or `>` at `pos` begins a YAML block scalar header (followed only
/// by optional chomping/indent modifiers, horizontal whitespace, and optional `# comment`).
fn parse_block_scalar_header(bytes: &[u8], pos: usize) -> Option<(Option<usize>, usize)> {
    let mut i = pos + 1;
    let mut explicit_indent: Option<usize> = None;
    let mut saw_chomp = false;
    while i < bytes.len() {
        match bytes[i] {
            b'+' | b'-' if !saw_chomp => {
                saw_chomp = true;
                i += 1;
            }
            b'1'..=b'9' if explicit_indent.is_none() => {
                explicit_indent = Some((bytes[i] - b'0') as usize);
                i += 1;
            }
            _ => break,
        }
    }
    while i < bytes.len() && is_yaml_ws(bytes[i]) {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'#' {
        while i < bytes.len() && !is_yaml_eol(bytes[i]) {
            i += 1;
        }
    }
    if i >= bytes.len() {
        return Some((explicit_indent, i));
    }
    if bytes[i] == b'\r' {
        i += 1;
        if i < bytes.len() && bytes[i] == b'\n' {
            i += 1;
        }
        return Some((explicit_indent, i));
    }
    if bytes[i] == b'\n' {
        return Some((explicit_indent, i + 1));
    }
    None
}

fn prescan_yaml_tokens(bytes: &[u8], budget: &ParseBudget) -> Result<(), ImportError> {
    let len = bytes.len();
    let mut i = 0usize;
    let mut flow_depth = 0usize;
    let mut doc_start_markers = 0usize;
    let mut saw_doc_end_marker = false;
    let mut saw_doc_content = false;
    let mut event_count = 0usize;

    let mut anchor_names: BTreeMap<String, usize> = BTreeMap::new();
    let mut anchor_edges: Vec<Vec<usize>> = Vec::new();
    let mut all_raw_alias_targets: Vec<usize> = Vec::new();
    let mut anchor_stack: Vec<AnchorScope> = Vec::new();
    let mut total_raw_aliases = 0usize;

    let mut current_line = 0usize;
    let mut line_start_offset = 0usize;
    let mut line_start = true;
    let mut line_indent: usize;
    let mut block_parent_indent = 0usize;
    let mut current_token_col = 0usize;
    let mut at_token_start = true;
    let mut in_plain_scalar = false;
    let mut plain_parent_indent: Option<usize> = None;
    let mut last_seq_item_on_line = false;
    let mut just_closed_json_token = false;

    let charge_event = |count: &mut usize| -> Result<(), ImportError> {
        *count += 1;
        if *count > budget.max_events {
            return Err(ImportError::EventLimitExceeded {
                max_events: budget.max_events,
            });
        }
        Ok(())
    };

    while i < len {
        if line_start {
            line_start = false;
            last_seq_item_on_line = false;

            let indent_start = i;
            while i < len && bytes[i] == b' ' {
                i += 1;
            }
            line_indent = i - indent_start;

            if i >= len || is_yaml_eol(bytes[i]) {
                if i < len && bytes[i] == b'\r' {
                    i += 1;
                }
                if i < len && bytes[i] == b'\n' {
                    i += 1;
                }
                current_line += 1;
                line_start_offset = i;
                line_start = true;
                if !in_plain_scalar {
                    at_token_start = true;
                }
                continue;
            }

            if bytes[i] == b'#' {
                in_plain_scalar = false;
                plain_parent_indent = None;
                while i < len && !is_yaml_eol(bytes[i]) {
                    i += 1;
                }
                continue;
            }

            if line_indent == 0 && flow_depth == 0 {
                if bytes[i] == b'%' {
                    in_plain_scalar = false;
                    plain_parent_indent = None;
                    let dir_start = i;
                    while i < len && !is_yaml_ws(bytes[i]) && !is_yaml_eol(bytes[i]) {
                        i += 1;
                    }
                    let directive = std::str::from_utf8(&bytes[dir_start..i]).unwrap_or("%");
                    if directive == "%TAG" {
                        return Err(ImportError::CustomTagForbidden {
                            tag: "%TAG".to_string(),
                        });
                    }
                    while i < len && !is_yaml_eol(bytes[i]) {
                        i += 1;
                    }
                    continue;
                }
                if i + 3 <= len
                    && &bytes[i..i + 3] == b"---"
                    && is_doc_marker_boundary(bytes, i + 3)
                {
                    in_plain_scalar = false;
                    plain_parent_indent = None;
                    just_closed_json_token = false;
                    doc_start_markers += 1;
                    if doc_start_markers > budget.max_documents || saw_doc_content {
                        return Err(ImportError::MultiDocumentForbidden {
                            max_documents: budget.max_documents,
                        });
                    }
                    saw_doc_end_marker = false;
                    anchor_stack.clear();
                    i += 3;
                    at_token_start = true;
                    continue;
                }
                if i + 3 <= len
                    && &bytes[i..i + 3] == b"..."
                    && is_doc_marker_boundary(bytes, i + 3)
                {
                    in_plain_scalar = false;
                    plain_parent_indent = None;
                    just_closed_json_token = false;
                    saw_doc_end_marker = true;
                    anchor_stack.clear();
                    i += 3;
                    while i < len && !is_yaml_eol(bytes[i]) {
                        i += 1;
                    }
                    continue;
                }
            }

            if saw_doc_end_marker {
                return Err(ImportError::MultiDocumentForbidden {
                    max_documents: budget.max_documents,
                });
            }

            if flow_depth == 0 {
                let starts_block_seq = bytes[i] == b'-'
                    && (i + 1 >= len || is_yaml_ws(bytes[i + 1]) || is_yaml_eol(bytes[i + 1]));
                while let Some(top) = anchor_stack.last() {
                    if top.started_in_flow || top.entered_nested_flow {
                        break;
                    }
                    let should_pop = if line_indent < top.scope_indent {
                        true
                    } else if line_indent == top.scope_indent {
                        top.is_seq_item || !starts_block_seq
                    } else {
                        false
                    };
                    if should_pop {
                        anchor_stack.pop();
                    } else {
                        break;
                    }
                }
            }

            block_parent_indent = line_indent;

            if in_plain_scalar {
                let continues = if flow_depth > 0 {
                    true
                } else {
                    plain_parent_indent.is_some_and(|parent_ind| line_indent > parent_ind)
                };
                if continues {
                    at_token_start = false;
                } else {
                    in_plain_scalar = false;
                    plain_parent_indent = None;
                    at_token_start = true;
                }
            } else {
                at_token_start = true;
            }
        }

        let b = bytes[i];

        if is_yaml_eol(b) {
            if flow_depth == 0 {
                while let Some(top) = anchor_stack.last() {
                    if !top.started_in_flow
                        && !top.entered_nested_flow
                        && !top.is_block_collection_on_def_line
                        && top.saw_inline_content
                    {
                        anchor_stack.pop();
                    } else {
                        break;
                    }
                }
            }
            if b == b'\r' {
                i += 1;
                if i < len && bytes[i] == b'\n' {
                    i += 1;
                }
            } else {
                i += 1;
            }
            current_line += 1;
            line_start_offset = i;
            line_start = true;
            continue;
        }

        if is_yaml_ws(b) {
            i += 1;
            if !in_plain_scalar && !just_closed_json_token {
                at_token_start = true;
            }
            continue;
        }

        if b == b'#' && (i == 0 || is_yaml_ws(bytes[i - 1]) || is_yaml_eol(bytes[i - 1])) {
            in_plain_scalar = false;
            plain_parent_indent = None;
            while i < len && !is_yaml_eol(bytes[i]) {
                i += 1;
            }
            continue;
        }

        if b == b'\'' && at_token_start && !in_plain_scalar {
            saw_doc_content = true;
            current_token_col = i.saturating_sub(line_start_offset);
            charge_event(&mut event_count)?;
            if let Some(top) = anchor_stack.last_mut() {
                if top.defined_line == current_line
                    && !top.entered_nested_flow
                    && !top.is_block_collection_on_def_line
                {
                    top.saw_inline_content = true;
                }
            }
            i += 1;
            while i < len {
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                if bytes[i] == b'\r' {
                    i += 1;
                    if i < len && bytes[i] == b'\n' {
                        i += 1;
                    }
                    current_line += 1;
                    line_start_offset = i;
                    continue;
                }
                if bytes[i] == b'\n' {
                    i += 1;
                    current_line += 1;
                    line_start_offset = i;
                    continue;
                }
                i += 1;
            }
            at_token_start = false;
            just_closed_json_token = true;
            continue;
        }

        if b == b'"' && at_token_start && !in_plain_scalar {
            saw_doc_content = true;
            current_token_col = i.saturating_sub(line_start_offset);
            charge_event(&mut event_count)?;
            if let Some(top) = anchor_stack.last_mut() {
                if top.defined_line == current_line
                    && !top.entered_nested_flow
                    && !top.is_block_collection_on_def_line
                {
                    top.saw_inline_content = true;
                }
            }
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < len {
                        if bytes[i] == b'\r' {
                            i += 1;
                            if i < len && bytes[i] == b'\n' {
                                i += 1;
                            }
                            current_line += 1;
                            line_start_offset = i;
                        } else if bytes[i] == b'\n' {
                            i += 1;
                            current_line += 1;
                            line_start_offset = i;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                if bytes[i] == b'\r' {
                    i += 1;
                    if i < len && bytes[i] == b'\n' {
                        i += 1;
                    }
                    current_line += 1;
                    line_start_offset = i;
                    continue;
                }
                if bytes[i] == b'\n' {
                    i += 1;
                    current_line += 1;
                    line_start_offset = i;
                    continue;
                }
                i += 1;
            }
            at_token_start = false;
            just_closed_json_token = true;
            continue;
        }

        if (b == b'|' || b == b'>') && at_token_start && !in_plain_scalar && flow_depth == 0 {
            if let Some((explicit_indent, next_line_pos)) = parse_block_scalar_header(bytes, i) {
                saw_doc_content = true;
                charge_event(&mut event_count)?;
                if let Some(top) = anchor_stack.last_mut() {
                    if top.defined_line == current_line
                        && !top.entered_nested_flow
                        && !top.is_block_collection_on_def_line
                    {
                        top.saw_inline_content = true;
                    }
                }
                let scalar_parent_indent = block_parent_indent;
                i = next_line_pos;
                current_line += 1;
                line_start_offset = i;
                let mut content_indent: Option<usize> =
                    explicit_indent.map(|d| scalar_parent_indent.saturating_add(d));
                while i < len {
                    let ls = i;
                    while i < len && bytes[i] == b' ' {
                        i += 1;
                    }
                    let ind = i - ls;
                    if i >= len {
                        break;
                    }
                    if is_yaml_eol(bytes[i]) {
                        if bytes[i] == b'\r' {
                            i += 1;
                            if i < len && bytes[i] == b'\n' {
                                i += 1;
                            }
                        } else {
                            i += 1;
                        }
                        current_line += 1;
                        line_start_offset = i;
                        continue;
                    }
                    let min_indent = match content_indent {
                        Some(ci) => ci,
                        None => {
                            if ind > scalar_parent_indent {
                                content_indent = Some(ind);
                                ind
                            } else {
                                i = ls;
                                break;
                            }
                        }
                    };
                    if ind < min_indent {
                        i = ls;
                        break;
                    }
                    while i < len && !is_yaml_eol(bytes[i]) {
                        i += 1;
                    }
                    if i < len && bytes[i] == b'\r' {
                        i += 1;
                        if i < len && bytes[i] == b'\n' {
                            i += 1;
                        }
                    } else if i < len && bytes[i] == b'\n' {
                        i += 1;
                    }
                    current_line += 1;
                    line_start_offset = i;
                }
                while let Some(top) = anchor_stack.last() {
                    if !top.started_in_flow
                        && !top.entered_nested_flow
                        && !top.is_block_collection_on_def_line
                        && top.saw_inline_content
                    {
                        anchor_stack.pop();
                    } else {
                        break;
                    }
                }
                line_start = true;
                at_token_start = true;
                in_plain_scalar = false;
                plain_parent_indent = None;
                just_closed_json_token = false;
                continue;
            }
        }

        match b {
            b'[' | b'{' if flow_depth > 0 || (at_token_start && !in_plain_scalar) => {
                saw_doc_content = true;
                in_plain_scalar = false;
                plain_parent_indent = None;
                current_token_col = i.saturating_sub(line_start_offset);
                charge_event(&mut event_count)?;
                if let Some(top) = anchor_stack.last_mut() {
                    if !top.saw_inline_content {
                        top.entered_nested_flow = true;
                    }
                }
                flow_depth += 1;
                if flow_depth > budget.max_depth.saturating_add(1) {
                    return Err(ImportError::DepthLimitExceeded {
                        max_depth: budget.max_depth,
                    });
                }
                i += 1;
                at_token_start = true;
                just_closed_json_token = false;
                continue;
            }
            b']' | b'}' if flow_depth > 0 => {
                saw_doc_content = true;
                in_plain_scalar = false;
                plain_parent_indent = None;
                charge_event(&mut event_count)?;
                flow_depth = flow_depth.saturating_sub(1);
                while let Some(top) = anchor_stack.last() {
                    if (top.started_in_flow || top.entered_nested_flow)
                        && flow_depth <= top.flow_depth
                    {
                        anchor_stack.pop();
                    } else {
                        break;
                    }
                }
                i += 1;
                at_token_start = false;
                just_closed_json_token = true;
                continue;
            }
            b',' if flow_depth > 0 => {
                in_plain_scalar = false;
                plain_parent_indent = None;
                charge_event(&mut event_count)?;
                while let Some(top) = anchor_stack.last() {
                    if top.started_in_flow && flow_depth == top.flow_depth {
                        anchor_stack.pop();
                    } else {
                        break;
                    }
                }
                i += 1;
                at_token_start = true;
                just_closed_json_token = false;
                continue;
            }
            b':' if (just_closed_json_token
                || i + 1 >= len
                || is_yaml_ws(bytes[i + 1])
                || is_yaml_eol(bytes[i + 1])
                || (flow_depth > 0 && matches!(bytes[i + 1], b',' | b']' | b'}'))) =>
            {
                saw_doc_content = true;
                in_plain_scalar = false;
                plain_parent_indent = None;
                if flow_depth == 0 {
                    block_parent_indent = current_token_col;
                    if let Some(top) = anchor_stack.last_mut() {
                        if top.defined_line == current_line && !top.started_in_flow {
                            top.is_block_collection_on_def_line = true;
                            top.saw_inline_content = false;
                            top.scope_indent = current_token_col;
                        }
                    }
                }
                charge_event(&mut event_count)?;
                i += 1;
                at_token_start = true;
                just_closed_json_token = false;
                continue;
            }
            b'-' if at_token_start
                && !in_plain_scalar
                && flow_depth == 0
                && (i + 1 >= len || is_yaml_ws(bytes[i + 1]) || is_yaml_eol(bytes[i + 1])) =>
            {
                saw_doc_content = true;
                last_seq_item_on_line = true;
                if let Some(top) = anchor_stack.last_mut() {
                    if top.defined_line == current_line && !top.started_in_flow {
                        top.is_block_collection_on_def_line = true;
                        top.saw_inline_content = false;
                    }
                }
                charge_event(&mut event_count)?;
                i += 1;
                at_token_start = true;
                just_closed_json_token = false;
                continue;
            }
            b'?' if at_token_start
                && !in_plain_scalar
                && (i + 1 >= len || is_yaml_ws(bytes[i + 1]) || is_yaml_eol(bytes[i + 1])) =>
            {
                saw_doc_content = true;
                charge_event(&mut event_count)?;
                i += 1;
                at_token_start = true;
                just_closed_json_token = false;
                continue;
            }
            _ => {}
        }

        if b == b'!' && at_token_start && !in_plain_scalar {
            let start = i;
            i += 1;
            if i < len && bytes[i] == b'<' {
                while i < len && bytes[i] != b'>' && !is_yaml_eol(bytes[i]) {
                    i += 1;
                }
                if i < len && bytes[i] == b'>' {
                    i += 1;
                }
            } else {
                while i < len && !is_tag_stop(bytes[i]) {
                    i += 1;
                }
            }
            let tag = std::str::from_utf8(&bytes[start..i]).unwrap_or("!").to_string();
            return Err(ImportError::CustomTagForbidden { tag });
        }

        if b == b'&' && at_token_start && !in_plain_scalar {
            saw_doc_content = true;
            just_closed_json_token = false;
            charge_event(&mut event_count)?;
            let start = i + 1;
            let mut end = start;
            while end < len && is_anchor_char(bytes[end]) {
                end += 1;
            }
            if end > start {
                let name = std::str::from_utf8(&bytes[start..end])
                    .unwrap_or("")
                    .to_string();
                let anchor_id = anchor_edges.len();
                if anchor_id + 1 > budget.max_anchors {
                    return Err(ImportError::AnchorLimitExceeded {
                        count: anchor_id + 1,
                        limit: budget.max_anchors,
                    });
                }
                anchor_edges.push(Vec::new());
                anchor_names.insert(name, anchor_id);
                anchor_stack.push(AnchorScope {
                    id: anchor_id,
                    defined_line: current_line,
                    flow_depth,
                    scope_indent: block_parent_indent,
                    is_seq_item: last_seq_item_on_line,
                    started_in_flow: flow_depth > 0,
                    saw_inline_content: false,
                    entered_nested_flow: false,
                    is_block_collection_on_def_line: false,
                });
                i = end;
                at_token_start = true;
                continue;
            }
        }

        if b == b'*' && at_token_start && !in_plain_scalar {
            saw_doc_content = true;
            just_closed_json_token = false;
            charge_event(&mut event_count)?;
            let start = i + 1;
            let mut end = start;
            while end < len && is_anchor_char(bytes[end]) {
                end += 1;
            }
            if end > start {
                total_raw_aliases += 1;
                if budget.max_aliases_expanded == 0 {
                    return Err(ImportError::AliasBombDetected {
                        detail: "YAML aliases are forbidden (max_aliases_expanded = 0)".into(),
                    });
                }
                if total_raw_aliases > budget.max_aliases_expanded {
                    return Err(ImportError::AliasBombDetected {
                        detail: format!(
                            "raw YAML alias count exceeds limit of {}",
                            budget.max_aliases_expanded
                        ),
                    });
                }
                let name = std::str::from_utf8(&bytes[start..end]).unwrap_or("");
                if let Some(&target_id) = anchor_names.get(name) {
                    all_raw_alias_targets.push(target_id);
                    for enclosing in &anchor_stack {
                        anchor_edges[enclosing.id].push(target_id);
                    }
                }
                if let Some(top) = anchor_stack.last_mut() {
                    if top.defined_line == current_line
                        && !top.entered_nested_flow
                        && !top.is_block_collection_on_def_line
                    {
                        top.saw_inline_content = true;
                    }
                }
                i = end;
                at_token_start = false;
                continue;
            }
        }

        if b == b'<' && at_token_start && !in_plain_scalar && i + 1 < len && bytes[i + 1] == b'<' {
            let mut look = i + 2;
            while look < len && is_yaml_ws(bytes[look]) {
                look += 1;
            }
            if look < len
                && bytes[look] == b':'
                && (look + 1 >= len || is_yaml_ws(bytes[look + 1]) || is_yaml_eol(bytes[look + 1]))
            {
                return Err(ImportError::MergeKeyForbidden);
            }
        }

        saw_doc_content = true;
        if at_token_start && !in_plain_scalar {
            current_token_col = i.saturating_sub(line_start_offset);
            charge_event(&mut event_count)?;
            in_plain_scalar = true;
            if flow_depth == 0 {
                plain_parent_indent = Some(block_parent_indent);
            }
            if let Some(top) = anchor_stack.last_mut() {
                if top.defined_line == current_line
                    && !top.entered_nested_flow
                    && !top.is_block_collection_on_def_line
                {
                    top.saw_inline_content = true;
                }
            }
        }
        i += 1;
        at_token_start = false;
        just_closed_json_token = false;
    }

    if total_raw_aliases > 0 {
        check_alias_expansion_graph(&anchor_edges, &all_raw_alias_targets, budget)?;
    }

    Ok(())
}

fn check_alias_expansion_graph(
    anchor_edges: &[Vec<usize>],
    all_raw_alias_targets: &[usize],
    budget: &ParseBudget,
) -> Result<(), ImportError> {
    let mut states: Vec<Option<AnchorVisit>> = vec![None; anchor_edges.len()];

    fn dfs(
        id: usize,
        edges: &[Vec<usize>],
        states: &mut [Option<AnchorVisit>],
        budget: &ParseBudget,
    ) -> Result<(usize, usize), ImportError> {
        if let Some(state) = states[id] {
            return match state {
                AnchorVisit::Visiting => Err(ImportError::AliasBombDetected {
                    detail: "cyclic YAML alias reference detected".into(),
                }),
                AnchorVisit::Visited { depth, calls } => Ok((depth, calls)),
            };
        }
        states[id] = Some(AnchorVisit::Visiting);
        let mut max_child_depth = 0usize;
        let mut child_calls = 0usize;
        for &child in &edges[id] {
            let (cd, cc) = dfs(child, edges, states, budget)?;
            if cd > max_child_depth {
                max_child_depth = cd;
            }
            child_calls = child_calls.saturating_add(cc);
            if child_calls > budget.max_aliases_expanded {
                return Err(ImportError::AliasBombDetected {
                    detail: format!(
                        "expanded YAML alias invocations exceed limit of {}",
                        budget.max_aliases_expanded
                    ),
                });
            }
        }
        let depth = 1 + max_child_depth;
        if depth > budget.max_alias_depth {
            return Err(ImportError::AliasBombDetected {
                detail: format!(
                    "YAML alias chain depth {depth} exceeds limit of {}",
                    budget.max_alias_depth
                ),
            });
        }
        let calls = 1usize.saturating_add(child_calls);
        if calls > budget.max_aliases_expanded {
            return Err(ImportError::AliasBombDetected {
                detail: format!(
                    "expanded YAML alias invocations exceed limit of {}",
                    budget.max_aliases_expanded
                ),
            });
        }
        states[id] = Some(AnchorVisit::Visited { depth, calls });
        Ok((depth, calls))
    }

    for anchor_id in 0..anchor_edges.len() {
        let _ = dfs(anchor_id, anchor_edges, &mut states, budget)?;
    }

    let mut total_expanded = 0usize;
    for &target in all_raw_alias_targets {
        let (_depth, calls) = dfs(target, anchor_edges, &mut states, budget)?;
        total_expanded = total_expanded.saturating_add(calls);
        if total_expanded > budget.max_aliases_expanded {
            return Err(ImportError::AliasBombDetected {
                detail: format!(
                    "expanded YAML alias invocations exceed limit of {}",
                    budget.max_aliases_expanded
                ),
            });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 2B: BudgetedCanonicalSeed (serde::de::DeserializeSeed + Visitor)
// ---------------------------------------------------------------------------

/// Shared mutable accounting state threaded across [`BudgetedCanonicalSeed`]
/// and `StrictStringKeySeed` during a single deserialization pass.
#[derive(Debug)]
pub struct BudgetTracker<'a> {
    budget: &'a ParseBudget,
    nodes: usize,
    expanded_bytes: usize,
    first_error: Option<ImportError>,
}

impl<'a> BudgetTracker<'a> {
    /// Create a fresh tracker enforcing `budget`.
    pub const fn new(budget: &'a ParseBudget) -> Self {
        Self {
            budget,
            nodes: 0,
            expanded_bytes: 0,
            first_error: None,
        }
    }

    /// Total deserialized value nodes observed so far.
    pub const fn nodes(&self) -> usize {
        self.nodes
    }

    /// Total expanded byte budget consumed so far.
    pub const fn expanded_bytes(&self) -> usize {
        self.expanded_bytes
    }

    /// Extract the first structured [`ImportError`] recorded during deserialization, if any.
    pub fn take_error(&mut self) -> Option<ImportError> {
        self.first_error.take()
    }

    fn record_error<E: de::Error>(&mut self, err: ImportError) -> E {
        let msg = err.to_string();
        if self.first_error.is_none() {
            self.first_error = Some(err);
        }
        E::custom(msg)
    }

    fn charge_node<E: de::Error>(&mut self) -> Result<(), E> {
        self.nodes += 1;
        if self.nodes > self.budget.max_total_nodes {
            return Err(self.record_error(ImportError::NodeLimitExceeded {
                max_nodes: self.budget.max_total_nodes,
            }));
        }
        Ok(())
    }

    fn charge_bytes<E: de::Error>(&mut self, len: usize) -> Result<(), E> {
        self.expanded_bytes = self.expanded_bytes.saturating_add(len);
        if self.expanded_bytes > self.budget.max_expanded_bytes {
            return Err(self.record_error(ImportError::ExpandedBytesExceeded {
                max_bytes: self.budget.max_expanded_bytes,
            }));
        }
        Ok(())
    }
}

/// Strict string-only mapping key seed that delegates to `deserialize_any` so
/// YAML booleans, numbers, nulls, collections, and tagged scalars are NEVER
/// silently coerced to strings.
struct StrictStringKeySeed<'a, 'b> {
    tracker: &'a mut BudgetTracker<'b>,
}

impl<'de, 'a, 'b> DeserializeSeed<'de> for StrictStringKeySeed<'a, 'b> {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a, 'b> Visitor<'de> for StrictStringKeySeed<'a, 'b> {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a strict UTF-8 string YAML mapping key")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(v.len().saturating_add(3))?;
        if v == "<<" {
            return Err(self.tracker.record_error(ImportError::MergeKeyForbidden));
        }
        if v.as_bytes().contains(&0) {
            return Err(self.tracker.record_error(ImportError::EmbeddedNul));
        }
        Ok(v.to_owned())
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(v.len().saturating_add(3))?;
        if v == "<<" {
            return Err(self.tracker.record_error(ImportError::MergeKeyForbidden));
        }
        if v.as_bytes().contains(&0) {
            return Err(self.tracker.record_error(ImportError::EmbeddedNul));
        }
        Ok(v)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(self.tracker.record_error(ImportError::NonStringKey {
            found: format!("bool({v})"),
        }))
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(self.tracker.record_error(ImportError::NonStringKey {
            found: "integer".into(),
        }))
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(self.tracker.record_error(ImportError::NonStringKey {
            found: "integer".into(),
        }))
    }

    fn visit_i128<E>(self, _v: i128) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(self.tracker.record_error(ImportError::NonStringKey {
            found: "integer".into(),
        }))
    }

    fn visit_u128<E>(self, _v: u128) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(self.tracker.record_error(ImportError::NonStringKey {
            found: "integer".into(),
        }))
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(self.tracker.record_error(ImportError::NonStringKey {
            found: "float".into(),
        }))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(self.tracker.record_error(ImportError::NonStringKey {
            found: "null".into(),
        }))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(self.tracker.record_error(ImportError::NonStringKey {
            found: "null".into(),
        }))
    }

    fn visit_bytes<E>(self, _v: &[u8]) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(self.tracker.record_error(ImportError::NonStringKey {
            found: "bytes".into(),
        }))
    }

    fn visit_seq<A>(self, _seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        Err(self.tracker.record_error(ImportError::NonStringKey {
            found: "sequence".into(),
        }))
    }

    fn visit_map<A>(self, _map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        Err(self.tracker.record_error(ImportError::NonStringKey {
            found: "mapping".into(),
        }))
    }

    fn visit_enum<A>(self, data: A) -> Result<Self::Value, A::Error>
    where
        A: EnumAccess<'de>,
    {
        let tag = extract_tag_name(data).unwrap_or_else(|_| "!custom".into());
        Err(self
            .tracker
            .record_error(ImportError::CustomTagForbidden { tag }))
    }
}

/// Hardened [`DeserializeSeed`] + [`Visitor`] converting a YAML document into a
/// recursively key-sorted canonical [`serde_json::Value`] under [`ParseBudget`].
pub struct BudgetedCanonicalSeed<'a, 'b> {
    tracker: &'a mut BudgetTracker<'b>,
    depth: usize,
}

impl<'a, 'b> BudgetedCanonicalSeed<'a, 'b> {
    /// Construct a root seed at nesting depth 0 backed by `tracker`.
    pub fn new(tracker: &'a mut BudgetTracker<'b>) -> Self {
        Self { tracker, depth: 0 }
    }
}

impl<'de, 'a, 'b> DeserializeSeed<'de> for BudgetedCanonicalSeed<'a, 'b> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a, 'b> Visitor<'de> for BudgetedCanonicalSeed<'a, 'b> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a budgeted canonical YAML value")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(4)?;
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(4)?;
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(if v { 4 } else { 5 })?;
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(8)?;
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(8)?;
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_i128<E>(self, _v: i128) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(self.tracker.record_error(ImportError::NonFiniteNumber))
    }

    fn visit_u128<E>(self, _v: u128) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(self.tracker.record_error(ImportError::NonFiniteNumber))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(16)?;
        if !v.is_finite() {
            return Err(self.tracker.record_error(ImportError::NonFiniteNumber));
        }
        let normalized = if v == 0.0 { 0.0 } else { v };
        let num = Number::from_f64(normalized)
            .ok_or_else(|| self.tracker.record_error::<E>(ImportError::NonFiniteNumber))?;
        Ok(Value::Number(num))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(v.len().saturating_add(2))?;
        if v.as_bytes().contains(&0) {
            return Err(self.tracker.record_error(ImportError::EmbeddedNul));
        }
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(v.len().saturating_add(2))?;
        if v.as_bytes().contains(&0) {
            return Err(self.tracker.record_error(ImportError::EmbeddedNul));
        }
        Ok(Value::String(v))
    }

    fn visit_bytes<E>(self, _v: &[u8]) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(self.tracker.record_error(ImportError::CustomTagForbidden {
            tag: "!!binary".into(),
        }))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(2)?;
        let next_depth = self.depth + 1;
        if next_depth > self.tracker.budget.max_depth {
            return Err(self.tracker.record_error(ImportError::DepthLimitExceeded {
                max_depth: self.tracker.budget.max_depth,
            }));
        }
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(BudgetedCanonicalSeed {
            tracker: self.tracker,
            depth: next_depth,
        })? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(2)?;
        let next_depth = self.depth + 1;
        if next_depth > self.tracker.budget.max_depth {
            return Err(self.tracker.record_error(ImportError::DepthLimitExceeded {
                max_depth: self.tracker.budget.max_depth,
            }));
        }
        let mut sorted = BTreeMap::new();
        while let Some(key) = map.next_key_seed(StrictStringKeySeed {
            tracker: self.tracker,
        })? {
            if sorted.contains_key(&key) {
                return Err(self
                    .tracker
                    .record_error(ImportError::DuplicateKey { key }));
            }
            let val = map.next_value_seed(BudgetedCanonicalSeed {
                tracker: self.tracker,
                depth: next_depth,
            })?;
            sorted.insert(key, val);
        }
        let mut out = Map::with_capacity(sorted.len());
        for (k, v) in sorted {
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }

    fn visit_enum<A>(self, data: A) -> Result<Self::Value, A::Error>
    where
        A: EnumAccess<'de>,
    {
        let tag = extract_tag_name(data).unwrap_or_else(|_| "!custom".into());
        Err(self
            .tracker
            .record_error(ImportError::CustomTagForbidden { tag }))
    }
}

fn extract_tag_name<'de, A: EnumAccess<'de>>(data: A) -> Result<String, A::Error> {
    struct TagNameSeed;
    impl<'de> DeserializeSeed<'de> for TagNameSeed {
        type Value = String;
        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct TagVisitor;
            impl<'de> Visitor<'de> for TagVisitor {
                type Value = String;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a YAML tag name")
                }
                fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(format!("!{v}"))
                }
            }
            deserializer.deserialize_identifier(TagVisitor)
        }
    }
    let (tag, _variant) = data.variant_seed(TagNameSeed)?;
    Ok(tag)
}

/// Streaming [`DeserializeSeed`] + [`Visitor`] converting a YAML document into an
/// insertion-order-preserving [`OrderedYamlValue`] under [`ParseBudget`].
pub struct BudgetedOrderedSeed<'a, 'b> {
    tracker: &'a mut BudgetTracker<'b>,
    depth: usize,
}

impl<'a, 'b> BudgetedOrderedSeed<'a, 'b> {
    /// Construct a root seed at nesting depth 0 backed by `tracker`.
    pub fn new(tracker: &'a mut BudgetTracker<'b>) -> Self {
        Self { tracker, depth: 0 }
    }
}

impl<'de, 'a, 'b> DeserializeSeed<'de> for BudgetedOrderedSeed<'a, 'b> {
    type Value = OrderedYamlValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a, 'b> Visitor<'de> for BudgetedOrderedSeed<'a, 'b> {
    type Value = OrderedYamlValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a budgeted insertion-order-preserving YAML value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(4)?;
        Ok(OrderedYamlValue::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(4)?;
        Ok(OrderedYamlValue::Null)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(if v { 4 } else { 5 })?;
        Ok(OrderedYamlValue::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(8)?;
        Ok(OrderedYamlValue::Int(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(8)?;
        Ok(OrderedYamlValue::Uint(v))
    }

    fn visit_i128<E: de::Error>(self, _v: i128) -> Result<Self::Value, E> {
        Err(self.tracker.record_error(ImportError::NonFiniteNumber))
    }

    fn visit_u128<E: de::Error>(self, _v: u128) -> Result<Self::Value, E> {
        Err(self.tracker.record_error(ImportError::NonFiniteNumber))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(16)?;
        if !v.is_finite() {
            return Err(self.tracker.record_error(ImportError::NonFiniteNumber));
        }
        let normalized = if v == 0.0 { 0.0 } else { v };
        Ok(OrderedYamlValue::Float(normalized))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(v.len().saturating_add(2))?;
        if v.as_bytes().contains(&0) {
            return Err(self.tracker.record_error(ImportError::EmbeddedNul));
        }
        Ok(OrderedYamlValue::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(v.len().saturating_add(2))?;
        if v.as_bytes().contains(&0) {
            return Err(self.tracker.record_error(ImportError::EmbeddedNul));
        }
        Ok(OrderedYamlValue::String(v))
    }

    fn visit_bytes<E: de::Error>(self, _v: &[u8]) -> Result<Self::Value, E> {
        Err(self.tracker.record_error(ImportError::CustomTagForbidden {
            tag: "!!binary".into(),
        }))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(2)?;
        let next_depth = self.depth + 1;
        if next_depth > self.tracker.budget.max_depth {
            return Err(self.tracker.record_error(ImportError::DepthLimitExceeded {
                max_depth: self.tracker.budget.max_depth,
            }));
        }
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(BudgetedOrderedSeed {
            tracker: self.tracker,
            depth: next_depth,
        })? {
            items.push(elem);
        }
        Ok(OrderedYamlValue::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(2)?;
        let next_depth = self.depth + 1;
        if next_depth > self.tracker.budget.max_depth {
            return Err(self.tracker.record_error(ImportError::DepthLimitExceeded {
                max_depth: self.tracker.budget.max_depth,
            }));
        }
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key_seed(StrictStringKeySeed {
            tracker: self.tracker,
        })? {
            if !seen.insert(key.clone()) {
                return Err(self
                    .tracker
                    .record_error(ImportError::DuplicateKey { key }));
            }
            let val = map.next_value_seed(BudgetedOrderedSeed {
                tracker: self.tracker,
                depth: next_depth,
            })?;
            entries.push((key, val));
        }
        Ok(OrderedYamlValue::Object(entries))
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        let tag = extract_tag_name(data).unwrap_or_else(|_| "!custom".into());
        Err(self
            .tracker
            .record_error(ImportError::CustomTagForbidden { tag }))
    }
}

fn parse_yaml_ordered_with_serde_yaml(
    bytes: &[u8],
    budget: &ParseBudget,
) -> Result<OrderedYamlValue, ImportError> {
    let clean_slice = prescan_yaml(bytes, budget)?;
    let mut docs = serde_yaml::Deserializer::from_slice(clean_slice);

    let Some(first_doc) = docs.next() else {
        return Err(ImportError::YamlSyntax("empty YAML stream".into()));
    };

    let mut tracker = BudgetTracker::new(budget);
    let value = match BudgetedOrderedSeed::new(&mut tracker).deserialize(first_doc) {
        Ok(v) => v,
        Err(err) => {
            if let Some(structured) = tracker.take_error() {
                return Err(structured);
            }
            return Err(classify_serde_yaml_error(err, budget));
        }
    };

    if docs.next().is_some() {
        return Err(ImportError::MultiDocumentForbidden {
            max_documents: budget.max_documents,
        });
    }

    Ok(value)
}

fn parse_yaml_with_serde_yaml(bytes: &[u8], budget: &ParseBudget) -> Result<Value, ImportError> {
    let clean_slice = prescan_yaml(bytes, budget)?;
    let mut docs = serde_yaml::Deserializer::from_slice(clean_slice);

    let Some(first_doc) = docs.next() else {
        return Err(ImportError::YamlSyntax("empty YAML stream".into()));
    };

    let mut tracker = BudgetTracker::new(budget);
    let value = match BudgetedCanonicalSeed::new(&mut tracker).deserialize(first_doc) {
        Ok(v) => v,
        Err(err) => {
            if let Some(structured) = tracker.take_error() {
                return Err(structured);
            }
            return Err(classify_serde_yaml_error(err, budget));
        }
    };

    if docs.next().is_some() {
        return Err(ImportError::MultiDocumentForbidden {
            max_documents: budget.max_documents,
        });
    }

    Ok(value)
}

fn classify_serde_yaml_error(err: serde_yaml::Error, budget: &ParseBudget) -> ImportError {
    let msg = err.to_string();
    if msg.contains("more than one document") {
        ImportError::MultiDocumentForbidden {
            max_documents: budget.max_documents,
        }
    } else if msg.contains("recursion limit exceeded") {
        ImportError::DepthLimitExceeded {
            max_depth: budget.max_depth,
        }
    } else if msg.contains("repetition limit exceeded") {
        ImportError::AliasBombDetected {
            detail: "alias repetition limit exceeded".into(),
        }
    } else {
        ImportError::YamlSyntax(msg)
    }
}

// ---------------------------------------------------------------------------
// Diagnostics & ImportResult
// ---------------------------------------------------------------------------

/// Offline import source category supported in 0.7.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportSourceKind {
    LocalYaml,
    NodeUris,
    VergeOneShot,
}

/// Kind of entry referenced in import diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Proxy,
    ProxyGroup,
    Line,
    TopLevelField,
}

/// Redacted per-entry acceptance record safe for UI preview display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedEntryDiagnostic {
    pub kind: EntryKind,
    pub index: usize,
    pub name: String,
    pub protocol_or_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_hint: Option<String>,
}

/// Redacted per-entry rejection record safe for UI preview display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedEntryDiagnostic {
    pub kind: EntryKind,
    pub index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub code: String,
    pub reason: String,
}

/// Aggregated per-entry diagnostics for an offline import attempt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportDiagnostics {
    pub accepted_proxies: Vec<AcceptedEntryDiagnostic>,
    pub rejected_proxies: Vec<RejectedEntryDiagnostic>,
    pub accepted_groups: Vec<AcceptedEntryDiagnostic>,
    pub rejected_groups: Vec<RejectedEntryDiagnostic>,
    pub stripped_fields: Vec<String>,
    pub requires_bootstrap_dns: bool,
}

/// Validated offline import result ready for insertion into [`PreviewStore`].
///
/// Deliberately does NOT implement [`Serialize`] and redacts `sanitized_config`
/// in [`fmt::Debug`] so proxy credentials (`uuid`, `password`, `reality-opts`)
/// cannot leak into console broadcasts or logs.
#[derive(Clone)]
pub struct ImportResult {
    pub source_kind: ImportSourceKind,
    pub sanitized_config: Value,
    pub config_digest_v2: String,
    pub entry_group: String,
    pub bootstrap_dns_policy: String,
    pub bootstrap_nameservers: Vec<String>,
    pub diagnostics: ImportDiagnostics,
}

impl fmt::Debug for ImportResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportResult")
            .field("source_kind", &self.source_kind)
            .field("sanitized_config", &REDACTED_TEXT)
            .field("config_digest_v2", &self.config_digest_v2)
            .field("entry_group", &self.entry_group)
            .field("bootstrap_dns_policy", &self.bootstrap_dns_policy)
            .field("bootstrap_nameservers", &self.bootstrap_nameservers)
            .field("diagnostics", &self.diagnostics)
            .finish()
    }
}

/// Recursively volatile-zeroize all string values inside a `serde_json::Value`
/// tree so proxy credentials (`uuid`, `password`, `public-key`, `short-id`) do
/// not linger in freed heap memory on Drop.
fn volatile_zeroize_json_value(val: &mut Value) {
    match val {
        Value::String(s) => volatile_zeroize_string(s),
        Value::Array(items) => {
            for item in items.iter_mut() {
                volatile_zeroize_json_value(item);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                volatile_zeroize_json_value(v);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

impl Drop for ImportResult {
    fn drop(&mut self) {
        volatile_zeroize_json_value(&mut self.sanitized_config);
    }
}

/// Detect whether raw pasted YAML/URI bytes represent a remote `http://` or
/// `https://` subscription URL that MUST be rejected with
/// `E_SUBSCRIPTION_UNSUPPORTED_IN_0_7` in 0.7.0.
pub fn is_remote_subscription_input(bytes: &[u8], is_yaml_mode: bool) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let clean = text.trim_start_matches('\u{FEFF}');
    if is_yaml_mode {
        for raw_line in clean.split(['\n', '\r']) {
            let without_bom = raw_line.trim_start_matches('\u{FEFF}');
            let trimmed = without_bom.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if without_bom.starts_with(' ') || without_bom.starts_with('\t') {
                return false;
            }
            let unquoted = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(trimmed);
            return is_http_subscription_url(unquoted);
        }
        false
    } else {
        clean.split(['\n', '\r']).any(|raw_line| {
            let line = raw_line
                .trim_start_matches('\u{FEFF}')
                .trim()
                .trim_start_matches('\u{FEFF}');
            !line.is_empty() && !line.starts_with('#') && is_http_subscription_url(line)
        })
    }
}

fn push_bounded_rejected(
    list: &mut Vec<RejectedEntryDiagnostic>,
    kind: EntryKind,
    entry: RejectedEntryDiagnostic,
) {
    if list.len() < MAX_DIAGNOSTIC_ENTRIES {
        list.push(entry);
    } else if list.len() == MAX_DIAGNOSTIC_ENTRIES {
        list.push(RejectedEntryDiagnostic {
            kind,
            index: entry.index,
            name: None,
            code: "E_DIAGNOSTICS_TRUNCATED".into(),
            reason: format!("additional rejected entries omitted after {MAX_DIAGNOSTIC_ENTRIES}"),
        });
    }
}

fn push_bounded_stripped(list: &mut Vec<String>, field: String) {
    if list.len() < MAX_DIAGNOSTIC_ENTRIES {
        list.push(field);
    } else if list.len() == MAX_DIAGNOSTIC_ENTRIES {
        list.push(format!("... (truncated after {MAX_DIAGNOSTIC_ENTRIES})"));
    }
}

// ---------------------------------------------------------------------------
// Offline Importer 1: Local YAML Import
// ---------------------------------------------------------------------------

/// Parse a local YAML configuration file for built-in Mihomo mode.
///
/// - Enforces [`ParseBudget::builtin_import`] (`512 KiB`, zero aliases, depth 32,
///   duplicate/merge/non-string key & tag rejection).
/// - Explicitly rejects pasted `http://` / `https://` subscription URLs with
///   [`ImportError::SubscriptionUnsupportedIn07`].
/// - Extracts ONLY `proxies` & `proxy-groups` (plus optional `entry-group` hint),
///   recording stripped top-level fields and per-entry accepted/rejected
///   diagnostics cleanly.
/// - Validates and synthesizes the final configuration through
///   [`crate::digest::sanitize_managed_config`].
pub fn parse_local_yaml_import(
    bytes: &[u8],
    bootstrap_dns_choice: &BootstrapDnsChoice,
) -> Result<ImportResult, ImportError> {
    parse_local_yaml_import_with_backend(&SerdeYamlBackend, bytes, bootstrap_dns_choice)
}

/// Hardened raw-YAML-to-canonical-JSON parser shared with [`crate::mihomo_compat`].
/// Reuses the linear-time Billion-Laughs pre-scanner and streaming `BudgetedCanonicalSeed`.
pub(crate) fn parse_yaml_bytes_canonical(
    bytes: &[u8],
    max_input_bytes: usize,
    max_aliases_expanded: usize,
) -> Result<Value, ImportError> {
    let mut budget = ParseBudget::builtin_import();
    budget.max_input_bytes = max_input_bytes;
    budget.max_aliases_expanded = max_aliases_expanded;
    SerdeYamlBackend.parse_yaml_to_canonical(bytes, &budget)
}

/// Same as [`parse_local_yaml_import`], parameterized over [`YamlBackend`] for
/// deterministic testing and M2b's drop-in `saphyr-parser` swap.
pub fn parse_local_yaml_import_with_backend<B: YamlBackend>(
    backend: &B,
    bytes: &[u8],
    bootstrap_dns_choice: &BootstrapDnsChoice,
) -> Result<ImportResult, ImportError> {
    if is_remote_subscription_input(bytes, true) {
        return Err(ImportError::SubscriptionUnsupportedIn07);
    }
    let parsed = backend.parse_yaml_to_canonical(bytes, &ParseBudget::builtin_import())?;
    import_from_canonical_yaml(
        parsed,
        bootstrap_dns_choice,
        ImportSourceKind::LocalYaml,
        false,
    )
}

// ---------------------------------------------------------------------------
// Offline Importer 3: External Clash Verge One-Shot Import
// ---------------------------------------------------------------------------

/// One-shot explicit offline import of an existing Clash Verge `clash-verge.yaml`.
///
/// - Enforces [`ParseBudget::external_verge`] (`2 MiB`, up to `1024` expanded
///   aliases, chain depth `<= 4`).
/// - Explicitly rejects pasted `http://` / `https://` subscription URLs with
///   [`ImportError::SubscriptionUnsupportedIn07`].
/// - Strips `tun`, `rules`, `external-controller`, `proxy-providers`,
///   `rule-providers`, `dns`, `listeners`, `script`, and all other non-whitelisted
///   top-level fields.
/// - Extracts ONLY whitelisted `vless`/`trojan` nodes (forcing `udp: false` for
///   Verge TUN profile compatibility while strictly rejecting `skip-cert-verify: true`,
///   `tls: false`, `dialer-proxy`, unknown fields, and non-global IPs) and
///   whitelisted `select`/`fallback` groups, then feeds into
///   [`crate::digest::sanitize_managed_config`].
pub fn parse_verge_one_shot_import(
    verge_yaml_bytes: &[u8],
    bootstrap_dns_choice: &BootstrapDnsChoice,
) -> Result<ImportResult, ImportError> {
    parse_verge_one_shot_import_with_backend(
        &SerdeYamlBackend,
        verge_yaml_bytes,
        bootstrap_dns_choice,
    )
}

/// Same as [`parse_verge_one_shot_import`], parameterized over [`YamlBackend`].
pub fn parse_verge_one_shot_import_with_backend<B: YamlBackend>(
    backend: &B,
    verge_yaml_bytes: &[u8],
    bootstrap_dns_choice: &BootstrapDnsChoice,
) -> Result<ImportResult, ImportError> {
    if is_remote_subscription_input(verge_yaml_bytes, true) {
        return Err(ImportError::SubscriptionUnsupportedIn07);
    }
    let parsed = backend.parse_yaml_to_canonical(verge_yaml_bytes, &ParseBudget::external_verge())?;
    import_from_canonical_yaml(
        parsed,
        bootstrap_dns_choice,
        ImportSourceKind::VergeOneShot,
        true,
    )
}

// ---------------------------------------------------------------------------
// Shared Canonical YAML Extraction & Per-Entry Sanitization Pipeline
// ---------------------------------------------------------------------------

fn import_from_canonical_yaml(
    mut parsed: Value,
    bootstrap_dns_choice: &BootstrapDnsChoice,
    source_kind: ImportSourceKind,
    verge_mode: bool,
) -> Result<ImportResult, ImportError> {
    struct ZeroizingValueGuard(Value);
    impl Drop for ZeroizingValueGuard {
        fn drop(&mut self) {
            volatile_zeroize_json_value(&mut self.0);
        }
    }
    let parsed_guard = ZeroizingValueGuard(std::mem::take(&mut parsed));
    let parsed = &parsed_guard.0;

    if let Some(root_str) = parsed.as_str() {
        let trimmed = root_str.trim_start_matches('\u{FEFF}').trim();
        if is_http_subscription_url(trimmed) {
            return Err(ImportError::SubscriptionUnsupportedIn07);
        }
    }

    let root = parsed
        .as_object()
        .ok_or_else(|| ImportError::InvalidNode {
            detail: "top-level YAML document must be a mapping".into(),
        })?;

    let mut diagnostics = ImportDiagnostics::default();

    let explicit_entry_hint = root
        .get("entry-group")
        .and_then(Value::as_str)
        .map(str::to_string);
    let listener_entry_hint = if verge_mode {
        extract_verge_listener_entry_hint(root.get("listeners"))
    } else {
        None
    };

    for key in root.keys() {
        let kept = match key.as_str() {
            "proxies" | "proxy-groups" => true,
            "entry-group" if !verge_mode => true,
            _ => false,
        };
        if !kept {
            push_bounded_stripped(&mut diagnostics.stripped_fields, key.clone());
        }
    }

    let raw_proxies = root
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or_else(|| ImportError::NoValidNodes {
            detail: "YAML document does not contain a 'proxies' list".into(),
        })?;

    let mut accepted_proxies: Vec<Value> = Vec::new();
    let mut accepted_proxy_names: BTreeSet<String> = BTreeSet::new();
    let mut all_servers_are_ip = true;

    for (idx, raw_node) in raw_proxies.iter().enumerate() {
        if idx >= MAX_INSPECTED_PROXIES {
            push_bounded_rejected(
                &mut diagnostics.rejected_proxies,
                EntryKind::Proxy,
                RejectedEntryDiagnostic {
                    kind: EntryKind::Proxy,
                    index: idx,
                    name: raw_node_name_hint(raw_node),
                    code: "E_INVALID_NODE".into(),
                    reason: format!(
                        "exceeds maximum of {MAX_INSPECTED_PROXIES} inspected proxy entries"
                    ),
                },
            );
            break;
        }
        if accepted_proxies.len() >= MAX_PROXIES {
            push_bounded_rejected(
                &mut diagnostics.rejected_proxies,
                EntryKind::Proxy,
                RejectedEntryDiagnostic {
                    kind: EntryKind::Proxy,
                    index: idx,
                    name: raw_node_name_hint(raw_node),
                    code: "E_INVALID_NODE".into(),
                    reason: format!("exceeds maximum of {MAX_PROXIES} proxy nodes"),
                },
            );
            continue;
        }

        let Some(obj) = raw_node.as_object() else {
            push_bounded_rejected(
                &mut diagnostics.rejected_proxies,
                EntryKind::Proxy,
                RejectedEntryDiagnostic {
                    kind: EntryKind::Proxy,
                    index: idx,
                    name: None,
                    code: "E_INVALID_NODE".into(),
                    reason: "proxy entry must be a mapping".into(),
                },
            );
            continue;
        };

        let name_hint = raw_node_name_hint(raw_node);

        let node_type = match obj.get("type").and_then(Value::as_str) {
            Some(t) if t == "vless" || t == "trojan" => t,
            Some(other) => {
                push_bounded_rejected(
                    &mut diagnostics.rejected_proxies,
                    EntryKind::Proxy,
                    RejectedEntryDiagnostic {
                        kind: EntryKind::Proxy,
                        index: idx,
                        name: name_hint,
                        code: "E_UNSUPPORTED_PROTOCOL".into(),
                        reason: format!(
                            "unsupported proxy protocol {other:?} in 0.7.0 (only 'vless' and 'trojan' are supported)"
                        ),
                    },
                );
                continue;
            }
            None => {
                push_bounded_rejected(
                    &mut diagnostics.rejected_proxies,
                    EntryKind::Proxy,
                    RejectedEntryDiagnostic {
                        kind: EntryKind::Proxy,
                        index: idx,
                        name: name_hint,
                        code: "E_INVALID_NODE".into(),
                        reason: "missing or non-string proxy 'type'".into(),
                    },
                );
                continue;
            }
        };

        let mut candidate = obj.clone();
        if verge_mode && candidate.get("udp").and_then(Value::as_bool) == Some(true) {
            candidate.insert("udp".into(), Value::Bool(false));
        }
        let mut candidate_val = Value::Object(candidate);

        match probe_validate_single_proxy(&candidate_val) {
            Ok((name, server_is_ip, server_hint)) => {
                if !accepted_proxy_names.insert(name.clone()) {
                    volatile_zeroize_json_value(&mut candidate_val);
                    push_bounded_rejected(
                        &mut diagnostics.rejected_proxies,
                        EntryKind::Proxy,
                        RejectedEntryDiagnostic {
                            kind: EntryKind::Proxy,
                            index: idx,
                            name: Some(name),
                            code: "E_INVALID_NODE".into(),
                            reason: "duplicate proxy node name".into(),
                        },
                    );
                    continue;
                }
                if !server_is_ip {
                    all_servers_are_ip = false;
                }
                diagnostics.accepted_proxies.push(AcceptedEntryDiagnostic {
                    kind: EntryKind::Proxy,
                    index: idx,
                    name,
                    protocol_or_type: node_type.to_string(),
                    server_hint: Some(server_hint),
                });
                accepted_proxies.push(candidate_val);
            }
            Err(err) => {
                volatile_zeroize_json_value(&mut candidate_val);
                push_bounded_rejected(
                    &mut diagnostics.rejected_proxies,
                    EntryKind::Proxy,
                    RejectedEntryDiagnostic {
                        kind: EntryKind::Proxy,
                        index: idx,
                        name: name_hint,
                        code: err.code().into(),
                        reason: err.to_string(),
                    },
                );
            }
        }
    }

    if accepted_proxies.is_empty() {
        return Err(empty_nodes_error(&diagnostics.rejected_proxies));
    }

    diagnostics.requires_bootstrap_dns = !all_servers_are_ip;

    // 2. Enforce two-tier bootstrap DNS choice BEFORE synthesizing config.
    let bootstrap_nameservers = bootstrap_dns_choice.resolve_nameservers(all_servers_are_ip)?;

    // 3. Per-entry proxy-group extraction and validation.
    let raw_groups_opt = root.get("proxy-groups");
    let (final_groups, chosen_entry_hint) = match raw_groups_opt {
        None => {
            let synth = synthesize_default_select_group(&accepted_proxy_names, &accepted_proxies);
            let synth_name = synth["name"].as_str().unwrap_or("Proxy").to_string();
            diagnostics.accepted_groups.push(AcceptedEntryDiagnostic {
                kind: EntryKind::ProxyGroup,
                index: 0,
                name: synth_name.clone(),
                protocol_or_type: "select".into(),
                server_hint: None,
            });
            (vec![synth], Some(synth_name))
        }
        Some(raw_groups_val) => {
            let raw_groups = raw_groups_val
                .as_array()
                .ok_or_else(|| ImportError::InvalidNode {
                    detail: "'proxy-groups' must be a list".into(),
                })?;
            extract_and_filter_groups(
                raw_groups,
                &accepted_proxy_names,
                &accepted_proxies,
                explicit_entry_hint.or(listener_entry_hint),
                verge_mode,
                &mut diagnostics,
            )?
        }
    };

    // 4. Assemble minimal input object and run authoritative `digest::sanitize_managed_config`.
    let mut assembled = Map::new();
    assembled.insert("proxies".into(), Value::Array(accepted_proxies));
    assembled.insert("proxy-groups".into(), Value::Array(final_groups));
    assembled.insert(
        "proxy-server-nameserver".into(),
        Value::Array(
            bootstrap_nameservers
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );
    if let Some(entry_name) = chosen_entry_hint {
        assembled.insert("entry-group".into(), Value::String(entry_name));
    }

    finalize_import_result(
        Value::Object(assembled),
        source_kind,
        bootstrap_dns_choice,
        bootstrap_nameservers,
        diagnostics,
    )
}

fn extract_verge_listener_entry_hint(listeners: Option<&Value>) -> Option<String> {
    let arr = listeners?.as_array()?;
    for entry in arr {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let Some(listen) = obj.get("listen").and_then(Value::as_str) else {
            continue;
        };
        let Some(port) = obj.get("port").and_then(Value::as_u64) else {
            continue;
        };
        if listen == "127.0.0.1" && (port == 7893 || port == 17893) {
            if let Some(proxy) = obj.get("proxy").and_then(Value::as_str) {
                if !proxy.is_empty() && !is_reserved_proxy_name(proxy) {
                    return Some(proxy.to_string());
                }
            }
        }
    }
    None
}

fn extract_and_filter_groups(
    raw_groups: &[Value],
    accepted_proxy_names: &BTreeSet<String>,
    accepted_proxies: &[Value],
    entry_hint: Option<String>,
    verge_mode: bool,
    diagnostics: &mut ImportDiagnostics,
) -> Result<(Vec<Value>, Option<String>), ImportError> {
    struct CandidateGroup {
        index: usize,
        name: String,
        group_type: String,
        obj: Map<String, Value>,
        members: Vec<String>,
    }

    let mut prelim_map: BTreeMap<String, CandidateGroup> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut seen_group_names: BTreeSet<String> = BTreeSet::new();

    for (idx, raw_group) in raw_groups.iter().enumerate() {
        if idx >= MAX_INSPECTED_GROUPS {
            push_bounded_rejected(
                &mut diagnostics.rejected_groups,
                EntryKind::ProxyGroup,
                RejectedEntryDiagnostic {
                    kind: EntryKind::ProxyGroup,
                    index: idx,
                    name: None,
                    code: "E_INVALID_NODE".into(),
                    reason: format!(
                        "exceeds maximum of {MAX_INSPECTED_GROUPS} inspected proxy groups"
                    ),
                },
            );
            break;
        }
        let Some(obj) = raw_group.as_object() else {
            push_bounded_rejected(
                &mut diagnostics.rejected_groups,
                EntryKind::ProxyGroup,
                RejectedEntryDiagnostic {
                    kind: EntryKind::ProxyGroup,
                    index: idx,
                    name: None,
                    code: "E_INVALID_NODE".into(),
                    reason: "proxy-group entry must be a mapping".into(),
                },
            );
            continue;
        };

        let name = match obj.get("name").and_then(Value::as_str) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => {
                push_bounded_rejected(
                    &mut diagnostics.rejected_groups,
                    EntryKind::ProxyGroup,
                    RejectedEntryDiagnostic {
                        kind: EntryKind::ProxyGroup,
                        index: idx,
                        name: None,
                        code: "E_INVALID_NODE".into(),
                        reason: "proxy-group missing valid string 'name'".into(),
                    },
                );
                continue;
            }
        };

        if verge_mode && name.eq_ignore_ascii_case("GLOBAL") {
            push_bounded_stripped(&mut diagnostics.stripped_fields, "proxy-groups[GLOBAL]".into());
            continue;
        }

        if is_reserved_proxy_name(&name) {
            push_bounded_rejected(
                &mut diagnostics.rejected_groups,
                EntryKind::ProxyGroup,
                RejectedEntryDiagnostic {
                    kind: EntryKind::ProxyGroup,
                    index: idx,
                    name: Some(name),
                    code: "E_INVALID_NODE".into(),
                    reason: "reserved built-in proxy-group name is forbidden".into(),
                },
            );
            continue;
        }

        if accepted_proxy_names.contains(&name) || !seen_group_names.insert(name.clone()) {
            push_bounded_rejected(
                &mut diagnostics.rejected_groups,
                EntryKind::ProxyGroup,
                RejectedEntryDiagnostic {
                    kind: EntryKind::ProxyGroup,
                    index: idx,
                    name: Some(name),
                    code: "E_INVALID_NODE".into(),
                    reason: "duplicate proxy-group name or collision with proxy node".into(),
                },
            );
            continue;
        }

        if obj.contains_key("use")
            || obj.contains_key("filter")
            || obj.contains_key("exclude-filter")
            || obj.contains_key("include-all")
            || obj.contains_key("include-all-proxies")
            || obj.contains_key("include-all-providers")
        {
            push_bounded_rejected(
                &mut diagnostics.rejected_groups,
                EntryKind::ProxyGroup,
                RejectedEntryDiagnostic {
                    kind: EntryKind::ProxyGroup,
                    index: idx,
                    name: Some(name),
                    code: "E_INVALID_NODE".into(),
                    reason: "provider-backed or dynamic filter proxy groups are forbidden in 0.7.0"
                        .into(),
                },
            );
            continue;
        }

        let group_type = match obj.get("type").and_then(Value::as_str) {
            Some(t @ ("select" | "fallback")) => t.to_string(),
            Some(other) => {
                push_bounded_rejected(
                    &mut diagnostics.rejected_groups,
                    EntryKind::ProxyGroup,
                    RejectedEntryDiagnostic {
                        kind: EntryKind::ProxyGroup,
                        index: idx,
                        name: Some(name),
                        code: "E_INVALID_NODE".into(),
                        reason: format!(
                            "unsupported proxy-group type {other:?} in 0.7.0 (only 'select' and 'fallback' are supported)"
                        ),
                    },
                );
                continue;
            }
            None => {
                push_bounded_rejected(
                    &mut diagnostics.rejected_groups,
                    EntryKind::ProxyGroup,
                    RejectedEntryDiagnostic {
                        kind: EntryKind::ProxyGroup,
                        index: idx,
                        name: Some(name),
                        code: "E_INVALID_NODE".into(),
                        reason: "proxy-group missing valid string 'type'".into(),
                    },
                );
                continue;
            }
        };

        let Some(raw_members) = obj.get("proxies").and_then(Value::as_array) else {
            push_bounded_rejected(
                &mut diagnostics.rejected_groups,
                EntryKind::ProxyGroup,
                RejectedEntryDiagnostic {
                    kind: EntryKind::ProxyGroup,
                    index: idx,
                    name: Some(name),
                    code: "E_INVALID_NODE".into(),
                    reason: "proxy-group missing 'proxies' member list".into(),
                },
            );
            continue;
        };

        let mut members = Vec::with_capacity(raw_members.len());
        let mut bad_member: Option<String> = None;
        for m in raw_members {
            let Some(ms) = m.as_str().filter(|s| !s.is_empty()) else {
                bad_member = Some("every proxy-group member must be a non-empty string".into());
                break;
            };
            if is_reserved_proxy_name(ms) {
                bad_member = Some(format!(
                    "reserved target {ms:?} is forbidden in proxy-group members"
                ));
                break;
            }
            members.push(ms.to_string());
        }
        if let Some(reason) = bad_member {
            push_bounded_rejected(
                &mut diagnostics.rejected_groups,
                EntryKind::ProxyGroup,
                RejectedEntryDiagnostic {
                    kind: EntryKind::ProxyGroup,
                    index: idx,
                    name: Some(name),
                    code: "E_INVALID_NODE".into(),
                    reason,
                },
            );
            continue;
        }

        let allowed_keys: &[&str] = if group_type == "select" {
            &["name", "type", "proxies"]
        } else {
            &["name", "type", "proxies", "url", "interval", "timeout", "lazy"]
        };
        if let Some(unknown) = obj.keys().find(|k| !allowed_keys.contains(&k.as_str())) {
            push_bounded_rejected(
                &mut diagnostics.rejected_groups,
                EntryKind::ProxyGroup,
                RejectedEntryDiagnostic {
                    kind: EntryKind::ProxyGroup,
                    index: idx,
                    name: Some(name),
                    code: "E_INVALID_NODE".into(),
                    reason: format!("unknown or forbidden proxy-group field {unknown:?}"),
                },
            );
            continue;
        }

        order.push(name.clone());
        prelim_map.insert(
            name.clone(),
            CandidateGroup {
                index: idx,
                name,
                group_type,
                obj: obj.clone(),
                members,
            },
        );
    }

    // O(V + E) reverse-adjacency pruning.
    let mut reverse_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut valid_member_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut reject_queue: VecDeque<(String, String)> = VecDeque::new();

    for name in &order {
        let Some(g) = prelim_map.get(name) else {
            continue;
        };
        if g.group_type == "fallback" {
            let mut err_reason = None;
            for m in &g.members {
                if !accepted_proxy_names.contains(m) {
                    err_reason = Some(format!(
                        "fallback member {m:?} is not an accepted leaf proxy node"
                    ));
                    break;
                }
            }
            if err_reason.is_none() && (g.members.len() < 2 || g.members.len() > 8) {
                err_reason = Some(
                    "fallback group must contain 2..=8 accepted leaf proxy nodes".into(),
                );
            }
            if let Some(reason) = err_reason {
                reject_queue.push_back((name.clone(), reason));
            }
        } else {
            let mut valid_cnt = 0usize;
            let mut missing_member: Option<String> = None;
            let mut unique_group_deps: BTreeSet<&str> = BTreeSet::new();
            for m in &g.members {
                if accepted_proxy_names.contains(m) {
                    valid_cnt += 1;
                } else if prelim_map.contains_key(m) {
                    valid_cnt += 1;
                    if unique_group_deps.insert(m.as_str()) {
                        reverse_deps
                            .entry(m.clone())
                            .or_default()
                            .push(name.clone());
                    }
                } else if !verge_mode && missing_member.is_none() {
                    missing_member = Some(m.clone());
                }
            }
            if let Some(m) = missing_member {
                reject_queue.push_back((
                    name.clone(),
                    format!("references unknown or rejected member {m:?}"),
                ));
            } else if valid_cnt == 0 {
                reject_queue.push_back((
                    name.clone(),
                    "select group has no remaining valid members".into(),
                ));
            } else {
                valid_member_counts.insert(name.clone(), valid_cnt);
            }
        }
    }

    let mut rejected_set: BTreeSet<String> = BTreeSet::new();
    while let Some((bad_name, reason)) = reject_queue.pop_front() {
        if !rejected_set.insert(bad_name.clone()) {
            continue;
        }
        if let Some(removed) = prelim_map.remove(&bad_name) {
            push_bounded_rejected(
                &mut diagnostics.rejected_groups,
                EntryKind::ProxyGroup,
                RejectedEntryDiagnostic {
                    kind: EntryKind::ProxyGroup,
                    index: removed.index,
                    name: Some(removed.name),
                    code: "E_INVALID_NODE".into(),
                    reason,
                },
            );
            if let Some(dependents) = reverse_deps.remove(&bad_name) {
                for dep_name in dependents {
                    if rejected_set.contains(&dep_name) {
                        continue;
                    }
                    if !verge_mode {
                        reject_queue.push_back((
                            dep_name,
                            format!("references unknown or rejected member {bad_name:?}"),
                        ));
                    } else if let Some(dep_group) = prelim_map.get(&dep_name) {
                        let lost = dep_group.members.iter().filter(|m| **m == bad_name).count();
                        if let Some(cnt) = valid_member_counts.get_mut(&dep_name) {
                            *cnt = cnt.saturating_sub(lost);
                            if *cnt == 0 {
                                reject_queue.push_back((
                                    dep_name,
                                    "select group has no remaining valid members".into(),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    let mut prelim: Vec<CandidateGroup> = Vec::with_capacity(prelim_map.len());
    for name in &order {
        if let Some(mut g) = prelim_map.remove(name) {
            if verge_mode && g.group_type == "select" {
                let filtered: Vec<String> = g
                    .members
                    .iter()
                    .filter(|m| {
                        accepted_proxy_names.contains(*m)
                            || (seen_group_names.contains(*m) && !rejected_set.contains(*m))
                    })
                    .cloned()
                    .collect();
                if filtered.len() != g.members.len() {
                    g.members = filtered;
                    g.obj.insert(
                        "proxies".into(),
                        Value::Array(g.members.iter().cloned().map(Value::String).collect()),
                    );
                }
            }
            prelim.push(g);
        }
    }

    if verge_mode {
        if let Some(ref hint) = entry_hint {
            let group_index: BTreeMap<&str, usize> = prelim
                .iter()
                .enumerate()
                .map(|(i, g)| (g.name.as_str(), i))
                .collect();
            if let Some(&hint_idx) = group_index.get(hint.as_str()) {
                if prelim[hint_idx].group_type == "select" {
                    let mut reachable = BTreeSet::new();
                    let mut queue = vec![hint.clone()];
                    while let Some(curr) = queue.pop() {
                        if !reachable.insert(curr.clone()) {
                            continue;
                        }
                        if let Some(&ci) = group_index.get(curr.as_str()) {
                            for m in &prelim[ci].members {
                                if group_index.contains_key(m.as_str()) {
                                    queue.push(m.clone());
                                }
                            }
                        }
                    }
                    prelim.retain(|g| reachable.contains(&g.name));
                }
            }
        }

        if prelim.is_empty() {
            let synth = synthesize_default_select_group(accepted_proxy_names, accepted_proxies);
            let synth_name = synth["name"].as_str().unwrap_or("Proxy").to_string();
            diagnostics.accepted_groups.push(AcceptedEntryDiagnostic {
                kind: EntryKind::ProxyGroup,
                index: 0,
                name: synth_name.clone(),
                protocol_or_type: "select".into(),
                server_hint: None,
            });
            return Ok((vec![synth], Some(synth_name)));
        }

        // If multiple unrelated roots survived without a Verge listener hint, wrap them or
        // pick a single entry `select` group if unambiguous.
        let referenced: BTreeSet<&str> = prelim
            .iter()
            .flat_map(|g| g.members.iter().map(String::as_str))
            .collect();
        let root_selects: Vec<&CandidateGroup> = prelim
            .iter()
            .filter(|g| !referenced.contains(g.name.as_str()) && g.group_type == "select")
            .collect();
        if entry_hint.is_none() && root_selects.len() != 1 {
            // Fall back to a single clean default `select` group over all accepted leaf proxies
            // plus any valid `fallback` groups (so Verge profiles without a 7893 listener still import cleanly).
            let mut valid_fallbacks: Vec<CandidateGroup> = prelim
                .into_iter()
                .filter(|g| g.group_type == "fallback")
                .take(MAX_GROUPS.saturating_sub(1))
                .collect();
            let mut members: Vec<String> = valid_fallbacks.iter().map(|g| g.name.clone()).collect();
            for p in accepted_proxies {
                if let Some(name) = p.get("name").and_then(Value::as_str) {
                    members.push(name.to_string());
                }
            }
            let taken: BTreeSet<String> = accepted_proxy_names
                .iter()
                .chain(valid_fallbacks.iter().map(|g| &g.name))
                .cloned()
                .collect();
            let entry_name = choose_default_group_name(&taken);
            let mut entry_obj = Map::new();
            entry_obj.insert("name".into(), Value::String(entry_name.clone()));
            entry_obj.insert("type".into(), Value::String("select".into()));
            entry_obj.insert(
                "proxies".into(),
                Value::Array(members.into_iter().map(Value::String).collect()),
            );

            diagnostics.accepted_groups.push(AcceptedEntryDiagnostic {
                kind: EntryKind::ProxyGroup,
                index: 0,
                name: entry_name.clone(),
                protocol_or_type: "select".into(),
                server_hint: None,
            });
            let mut out = vec![Value::Object(entry_obj)];
            for fb in valid_fallbacks.drain(..) {
                diagnostics.accepted_groups.push(AcceptedEntryDiagnostic {
                    kind: EntryKind::ProxyGroup,
                    index: fb.index,
                    name: fb.name,
                    protocol_or_type: fb.group_type,
                    server_hint: None,
                });
                out.push(Value::Object(fb.obj));
            }
            return Ok((out, Some(entry_name)));
        }
    }

    if prelim.is_empty() {
        return Err(ImportError::InvalidNode {
            detail: "no valid proxy-groups remained after validation".into(),
        });
    }

    if prelim.len() > MAX_GROUPS {
        for overflow in prelim.drain(MAX_GROUPS..) {
            push_bounded_rejected(
                &mut diagnostics.rejected_groups,
                EntryKind::ProxyGroup,
                RejectedEntryDiagnostic {
                    kind: EntryKind::ProxyGroup,
                    index: overflow.index,
                    name: Some(overflow.name),
                    code: "E_INVALID_NODE".into(),
                    reason: format!("exceeds maximum of {MAX_GROUPS} proxy groups"),
                },
            );
        }
    }

    let chosen_hint = entry_hint.filter(|h| prelim.iter().any(|g| g.name == *h));
    let mut out = Vec::with_capacity(prelim.len());
    for g in prelim {
        diagnostics.accepted_groups.push(AcceptedEntryDiagnostic {
            kind: EntryKind::ProxyGroup,
            index: g.index,
            name: g.name,
            protocol_or_type: g.group_type,
            server_hint: None,
        });
        out.push(Value::Object(g.obj));
    }

    Ok((out, chosen_hint))
}

fn choose_default_group_name(taken: &BTreeSet<String>) -> String {
    for candidate in ["Proxy", "Built-in-Proxy", "Claude-Proxy"] {
        if !taken.contains(candidate) {
            return candidate.to_string();
        }
    }
    for n in 1..=1024 {
        let candidate = format!("Built-in-Proxy-{n}");
        if !taken.contains(&candidate) {
            return candidate;
        }
    }
    "Built-in-Proxy-Default".to_string()
}

fn synthesize_default_select_group(
    accepted_proxy_names: &BTreeSet<String>,
    accepted_proxies: &[Value],
) -> Value {
    let name = choose_default_group_name(accepted_proxy_names);
    let members: Vec<Value> = accepted_proxies
        .iter()
        .filter_map(|p| p.get("name").and_then(Value::as_str))
        .map(|s| Value::String(s.to_string()))
        .collect();
    let mut map = Map::new();
    map.insert("name".into(), Value::String(name));
    map.insert("type".into(), Value::String("select".into()));
    map.insert("proxies".into(), Value::Array(members));
    Value::Object(map)
}

/// Probe-validate a single candidate proxy node using `crate::digest::sanitize_managed_config`
/// so every per-entry check matches the authoritative sanitizer byte-for-byte.
fn probe_validate_single_proxy(node: &Value) -> Result<(String, bool, String), ImportError> {
    let obj = node.as_object().ok_or_else(|| ImportError::InvalidNode {
        detail: "proxy node must be an object".into(),
    })?;
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ImportError::InvalidNode {
            detail: "proxy node missing non-empty string 'name'".into(),
        })?;
    let probe_group_name = if name == "__cm_probe_sel" {
        "__cm_probe_sel_2"
    } else {
        "__cm_probe_sel"
    };

    let mut group = Map::new();
    group.insert("name".into(), Value::String(probe_group_name.into()));
    group.insert("type".into(), Value::String("select".into()));
    group.insert("proxies".into(), Value::Array(vec![Value::String(name.into())]));

    let mut probe_cfg = Map::new();
    probe_cfg.insert("proxies".into(), Value::Array(vec![node.clone()]));
    probe_cfg.insert("proxy-groups".into(), Value::Array(vec![Value::Object(group)]));
    probe_cfg.insert(
        "proxy-server-nameserver".into(),
        Value::Array(
            DEFAULT_BOOTSTRAP_NAMESERVERS
                .iter()
                .map(|s| Value::String((*s).into()))
                .collect(),
        ),
    );

    let mut probe_cfg_val = Value::Object(probe_cfg);
    let sanitized_res = sanitize_managed_config(&probe_cfg_val);
    volatile_zeroize_json_value(&mut probe_cfg_val);
    let mut sanitized = sanitized_res?;
    let sanitized_node = sanitized["proxies"][0]
        .as_object()
        .ok_or_else(|| ImportError::InvalidNode {
            detail: "internal sanitizer probe produced invalid node".into(),
        })?;
    let server = sanitized_node["server"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let port = sanitized_node["port"].as_u64().unwrap_or(0);
    let server_is_ip = server.parse::<IpAddr>().is_ok();
    let server_hint = format_server_hint(&server, port as u16);
    volatile_zeroize_json_value(&mut sanitized);

    Ok((name.to_string(), server_is_ip, server_hint))
}

fn format_server_hint(server: &str, port: u16) -> String {
    if server.parse::<Ipv6Addr>().is_ok() {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    }
}

fn raw_node_name_hint(node: &Value) -> Option<String> {
    node.as_object()
        .and_then(|o| o.get("name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.as_bytes().contains(&0))
        .map(str::to_string)
}

fn empty_nodes_error(rejected: &[RejectedEntryDiagnostic]) -> ImportError {
    if !rejected.is_empty()
        && rejected
            .iter()
            .all(|r| r.code == "E_UNSUPPORTED_PROTOCOL")
    {
        return ImportError::UnsupportedProtocol {
            protocol: "non-vless/trojan".into(),
        };
    }
    ImportError::NoValidNodes {
        detail: if rejected.is_empty() {
            "no proxy entries found".into()
        } else {
            format!("all {} proxy entries were rejected", rejected.len())
        },
    }
}

fn finalize_import_result(
    mut assembled: Value,
    source_kind: ImportSourceKind,
    bootstrap_dns_choice: &BootstrapDnsChoice,
    bootstrap_nameservers: Vec<String>,
    diagnostics: ImportDiagnostics,
) -> Result<ImportResult, ImportError> {
    let sanitized_res = sanitize_managed_config(&assembled);
    volatile_zeroize_json_value(&mut assembled);
    let sanitized_config = sanitized_res?;
    let config_digest_v2 = managed_config_digest_v2(&sanitized_config)?;
    let entry_group = sanitized_config["listeners"][0]["proxy"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    Ok(ImportResult {
        source_kind,
        sanitized_config,
        config_digest_v2,
        entry_group,
        bootstrap_dns_policy: bootstrap_dns_choice.policy_name().to_string(),
        bootstrap_nameservers,
        diagnostics,
    })
}

// ---------------------------------------------------------------------------
// Offline Importer 2: Line-by-Line Node URI Importer (`vless://`, `trojan://`)
// ---------------------------------------------------------------------------

/// Parse offline proxy node share links (`vless://` and `trojan://`) line-by-line.
///
/// - **Explicitly rejects `http://` and `https://` subscription URLs with
///   [`ImportError::SubscriptionUnsupportedIn07`] (`E_SUBSCRIPTION_UNSUPPORTED_IN_0_7`)**.
/// - Supports `vless://` (TLS/Reality/WS/gRPC query parameters) and `trojan://`
///   (TLS/SNI/WS/gRPC query parameters).
/// - Rejects `allowInsecure=1` / `skip-cert-verify=true`, plaintext `security=none`,
///   unsupported transports/protocols, duplicate names, and non-global IPs.
/// - Feeds all accepted nodes through [`crate::digest::sanitize_managed_config`].
pub fn parse_node_uris(
    text: &str,
    bootstrap_dns_choice: &BootstrapDnsChoice,
) -> Result<ImportResult, ImportError> {
    if text.len() > MAX_IMPORT_INPUT_BYTES {
        return Err(ImportError::InputTooLarge {
            len: text.len(),
            limit: MAX_IMPORT_INPUT_BYTES,
        });
    }
    if text.as_bytes().contains(&0) {
        return Err(ImportError::EmbeddedNul);
    }

    let clean = text.trim_start_matches('\u{FEFF}');

    for raw_line in clean.split(['\n', '\r']) {
        let line = raw_line
            .trim_start_matches('\u{FEFF}')
            .trim()
            .trim_start_matches('\u{FEFF}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if is_http_subscription_url(line) {
            return Err(ImportError::SubscriptionUnsupportedIn07);
        }
    }

    let mut diagnostics = ImportDiagnostics::default();
    let mut accepted_proxies: Vec<Value> = Vec::new();
    let mut accepted_proxy_names: BTreeSet<String> = BTreeSet::new();
    let mut all_servers_are_ip = true;
    let mut inspected_lines = 0usize;

    for (line_idx, raw_line) in clean.split(['\n', '\r']).enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line
            .trim_start_matches('\u{FEFF}')
            .trim()
            .trim_start_matches('\u{FEFF}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        inspected_lines += 1;
        if inspected_lines > MAX_INSPECTED_URI_LINES {
            push_bounded_rejected(
                &mut diagnostics.rejected_proxies,
                EntryKind::Line,
                RejectedEntryDiagnostic {
                    kind: EntryKind::Line,
                    index: line_no,
                    name: None,
                    code: "E_INVALID_NODE".into(),
                    reason: format!(
                        "exceeds maximum of {MAX_INSPECTED_URI_LINES} inspected URI lines"
                    ),
                },
            );
            break;
        }

        if accepted_proxies.len() >= MAX_PROXIES {
            push_bounded_rejected(
                &mut diagnostics.rejected_proxies,
                EntryKind::Line,
                RejectedEntryDiagnostic {
                    kind: EntryKind::Line,
                    index: line_no,
                    name: None,
                    code: "E_INVALID_NODE".into(),
                    reason: format!("exceeds maximum of {MAX_PROXIES} proxy nodes"),
                },
            );
            continue;
        }

        let Some((scheme_raw, rest)) = line.split_once("://") else {
            push_bounded_rejected(
                &mut diagnostics.rejected_proxies,
                EntryKind::Line,
                RejectedEntryDiagnostic {
                    kind: EntryKind::Line,
                    index: line_no,
                    name: None,
                    code: "E_INVALID_NODE".into(),
                    reason: "line is not a valid proxy URI (missing '://')".into(),
                },
            );
            continue;
        };

        let scheme = scheme_raw.to_ascii_lowercase();
        let parsed_node = match scheme.as_str() {
            "http" | "https" => return Err(ImportError::SubscriptionUnsupportedIn07),
            "vless" => parse_vless_uri(rest, line_no),
            "trojan" => parse_trojan_uri(rest, line_no),
            other => {
                push_bounded_rejected(
                    &mut diagnostics.rejected_proxies,
                    EntryKind::Line,
                    RejectedEntryDiagnostic {
                        kind: EntryKind::Line,
                        index: line_no,
                        name: None,
                        code: "E_UNSUPPORTED_PROTOCOL".into(),
                        reason: format!(
                            "unsupported protocol {other:?} in 0.7.0 (only vless:// and trojan:// are supported)"
                        ),
                    },
                );
                continue;
            }
        };

        let mut node_val = match parsed_node {
            Ok(v) => v,
            Err(err) => {
                push_bounded_rejected(
                    &mut diagnostics.rejected_proxies,
                    EntryKind::Line,
                    RejectedEntryDiagnostic {
                        kind: EntryKind::Line,
                        index: line_no,
                        name: None,
                        code: err.code().into(),
                        reason: err.to_string(),
                    },
                );
                continue;
            }
        };

        match probe_validate_single_proxy(&node_val) {
            Ok((name, server_is_ip, server_hint)) => {
                if !accepted_proxy_names.insert(name.clone()) {
                    volatile_zeroize_json_value(&mut node_val);
                    push_bounded_rejected(
                        &mut diagnostics.rejected_proxies,
                        EntryKind::Line,
                        RejectedEntryDiagnostic {
                            kind: EntryKind::Line,
                            index: line_no,
                            name: Some(name),
                            code: "E_INVALID_NODE".into(),
                            reason: "duplicate proxy node name".into(),
                        },
                    );
                    continue;
                }
                if !server_is_ip {
                    all_servers_are_ip = false;
                }
                diagnostics.accepted_proxies.push(AcceptedEntryDiagnostic {
                    kind: EntryKind::Proxy,
                    index: line_no,
                    name,
                    protocol_or_type: scheme,
                    server_hint: Some(server_hint),
                });
                accepted_proxies.push(node_val);
            }
            Err(err) => {
                let name_hint = raw_node_name_hint(&node_val);
                volatile_zeroize_json_value(&mut node_val);
                push_bounded_rejected(
                    &mut diagnostics.rejected_proxies,
                    EntryKind::Line,
                    RejectedEntryDiagnostic {
                        kind: EntryKind::Line,
                        index: line_no,
                        name: name_hint,
                        code: err.code().into(),
                        reason: err.to_string(),
                    },
                );
            }
        }
    }

    if accepted_proxies.is_empty() {
        return Err(empty_nodes_error(&diagnostics.rejected_proxies));
    }

    diagnostics.requires_bootstrap_dns = !all_servers_are_ip;
    let bootstrap_nameservers = bootstrap_dns_choice.resolve_nameservers(all_servers_are_ip)?;

    let entry_group_val = synthesize_default_select_group(&accepted_proxy_names, &accepted_proxies);
    let entry_group_name = entry_group_val["name"]
        .as_str()
        .unwrap_or("Proxy")
        .to_string();
    diagnostics.accepted_groups.push(AcceptedEntryDiagnostic {
        kind: EntryKind::ProxyGroup,
        index: 0,
        name: entry_group_name.clone(),
        protocol_or_type: "select".into(),
        server_hint: None,
    });

    let mut assembled = Map::new();
    assembled.insert("proxies".into(), Value::Array(accepted_proxies));
    assembled.insert("proxy-groups".into(), Value::Array(vec![entry_group_val]));
    assembled.insert("entry-group".into(), Value::String(entry_group_name));
    assembled.insert(
        "proxy-server-nameserver".into(),
        Value::Array(
            bootstrap_nameservers
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );

    finalize_import_result(
        Value::Object(assembled),
        ImportSourceKind::NodeUris,
        bootstrap_dns_choice,
        bootstrap_nameservers,
        diagnostics,
    )
}

fn is_http_subscription_url(line: &str) -> bool {
    let bytes = line.as_bytes();
    bytes
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"http://"))
        || bytes
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"))
}

struct ParsedUriParts {
    userinfo: String,
    host: String,
    port: u16,
    params: BTreeMap<String, String>,
    name: String,
}

fn split_proxy_uri(
    rest: &str,
    default_prefix: &str,
    line_no: usize,
) -> Result<ParsedUriParts, ImportError> {
    let (before_frag, raw_frag) = match rest.split_once('#') {
        Some((head, frag)) => (head, Some(frag)),
        None => (rest, None),
    };
    let (before_query, raw_query) = match before_frag.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (before_frag, None),
    };

    // Strip at most a single optional trailing '/' after authority; reject arbitrary paths.
    let authority = before_query.strip_suffix('/').unwrap_or(before_query);
    if authority.contains('/') {
        return Err(ImportError::InvalidNode {
            detail: "unexpected path segment in proxy URI authority".into(),
        });
    }

    let (raw_userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| ImportError::InvalidNode {
            detail: "proxy URI missing '@' credential separator".into(),
        })?;
    if raw_userinfo.is_empty() {
        return Err(ImportError::InvalidNode {
            detail: "proxy URI missing credential before '@'".into(),
        });
    }
    let userinfo = percent_decode_utf8(raw_userinfo)?;
    let (host, port) = parse_host_port(hostport)?;

    let mut params = BTreeMap::new();
    if let Some(q) = raw_query {
        if !q.is_empty() {
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k_raw, v_raw) = pair
                    .split_once('=')
                    .ok_or_else(|| ImportError::InvalidNode {
                        detail: "malformed query parameter (missing '=')".into(),
                    })?;
                let key = percent_decode_utf8(k_raw)?;
                let val = percent_decode_utf8(v_raw)?;
                if key.is_empty() {
                    return Err(ImportError::InvalidNode {
                        detail: "empty query parameter key".into(),
                    });
                }
                if params.insert(key.clone(), val).is_some() {
                    return Err(ImportError::InvalidNode {
                        detail: format!("duplicate URI query parameter {key:?}"),
                    });
                }
            }
        }
    }

    let name = match raw_frag {
        Some(f) if !f.trim().is_empty() => percent_decode_utf8(f)?.trim().to_string(),
        _ => format!("{default_prefix}-{line_no}"),
    };
    if name.is_empty() {
        return Err(ImportError::InvalidNode {
            detail: "empty node name".into(),
        });
    }

    Ok(ParsedUriParts {
        userinfo,
        host,
        port,
        params,
        name,
    })
}

fn parse_host_port(hostport: &str) -> Result<(String, u16), ImportError> {
    if hostport.is_empty() {
        return Err(ImportError::InvalidNode {
            detail: "missing server host and port".into(),
        });
    }
    let (host, port_str) = if let Some(rest) = hostport.strip_prefix('[') {
        let (addr, tail) = rest
            .split_once(']')
            .ok_or_else(|| ImportError::InvalidNode {
                detail: "unclosed IPv6 bracket in URI host".into(),
            })?;
        if addr.parse::<Ipv6Addr>().is_err() {
            return Err(ImportError::InvalidNode {
                detail: "bracketed URI host must be a valid IPv6 literal".into(),
            });
        }
        let p = tail
            .strip_prefix(':')
            .ok_or_else(|| ImportError::InvalidNode {
                detail: "missing ':port' after IPv6 host".into(),
            })?;
        (addr, p)
    } else {
        let (h, p) = hostport
            .rsplit_once(':')
            .ok_or_else(|| ImportError::InvalidNode {
                detail: "missing ':port' in proxy URI".into(),
            })?;
        if h.contains(':') || h.contains('[') || h.contains(']') {
            return Err(ImportError::InvalidNode {
                detail: "IPv6 hosts in proxy URIs must be bracketed as '[addr]:port'".into(),
            });
        }
        (h, p)
    };

    if host.is_empty() {
        return Err(ImportError::InvalidNode {
            detail: "empty server host in proxy URI".into(),
        });
    }
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ImportError::InvalidNode {
            detail: "invalid port in proxy URI".into(),
        });
    }
    let port: u16 = port_str.parse().map_err(|_| ImportError::InvalidNode {
        detail: "port out of range 1..=65535".into(),
    })?;
    if port == 0 {
        return Err(ImportError::InvalidNode {
            detail: "port must be in 1..=65535".into(),
        });
    }
    Ok((host.to_string(), port))
}

fn percent_decode_utf8(input: &str) -> Result<String, ImportError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ImportError::InvalidNode {
                    detail: "truncated percent-encoding in URI".into(),
                });
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| ImportError::InvalidNode {
                detail: "invalid hex digit in percent-encoding".into(),
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| ImportError::InvalidNode {
                detail: "invalid hex digit in percent-encoding".into(),
            })?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err(ImportError::EmbeddedNul);
            }
            out.push(decoded);
            i += 3;
        } else {
            if bytes[i] == 0 {
                return Err(ImportError::EmbeddedNul);
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ImportError::InvalidUtf8)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn check_insecure_param(params: &BTreeMap<String, String>) -> Result<(), ImportError> {
    for key in ["allowInsecure", "insecure", "skip-cert-verify"] {
        if let Some(val) = params.get(key) {
            match val.to_ascii_lowercase().as_str() {
                "0" | "false" | "" => {}
                _ => {
                    return Err(ImportError::InvalidNode {
                        detail: "skip-cert-verify / allowInsecure is forbidden".into(),
                    });
                }
            }
        }
    }
    Ok(())
}

fn parse_alpn_param(val: &str) -> Result<Option<Vec<Value>>, ImportError> {
    if val.is_empty() {
        return Ok(None);
    }
    let items: Vec<Value> = val
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_string()))
        .collect();
    if items.is_empty() {
        return Err(ImportError::InvalidNode {
            detail: "alpn parameter must contain at least one protocol".into(),
        });
    }
    Ok(Some(items))
}

fn resolve_alias_param<'a>(
    params: &'a BTreeMap<String, String>,
    primary: &str,
    alias: &str,
) -> Result<Option<&'a str>, ImportError> {
    match (params.get(primary), params.get(alias)) {
        (Some(a), Some(b)) if a != b => Err(ImportError::InvalidNode {
            detail: format!("conflicting '{primary}' and '{alias}' parameters in proxy URI"),
        }),
        (Some(v), _) | (None, Some(v)) if !v.is_empty() => Ok(Some(v.as_str())),
        _ => Ok(None),
    }
}

fn build_ws_opts_from_params(params: &BTreeMap<String, String>) -> Result<Option<Value>, ImportError> {
    let raw_path = params.get("path").map(String::as_str);
    let host = params.get("host").map(String::as_str).filter(|s| !s.is_empty());
    let ed_param = resolve_alias_param(params, "ed", "max-early-data")?;
    let eh_param = resolve_alias_param(params, "eh", "early-data-header-name")?;

    if raw_path.is_none() && host.is_none() && ed_param.is_none() && eh_param.is_none() {
        return Ok(None);
    }

    let mut path = raw_path.unwrap_or("/").to_string();
    let mut max_early_data: Option<u64> = None;
    let mut early_data_header_name: Option<String> = eh_param.map(str::to_string);

    // Support Xray convention `path=/ws?ed=2048` by cleanly extracting `ed` when it is the sole query param.
    if let Some((base_path, tail_query)) = path.split_once('?') {
        if let Some(ed_str) = tail_query.strip_prefix("ed=") {
            if !ed_str.contains('&') && !ed_str.contains('=') && !ed_str.is_empty() {
                let n: u64 = ed_str.parse().map_err(|_| ImportError::InvalidNode {
                    detail: "invalid ws early-data size in path".into(),
                })?;
                if ed_param.is_some() {
                    return Err(ImportError::InvalidNode {
                        detail: "conflicting ws early-data parameters".into(),
                    });
                }
                max_early_data = Some(n);
                if early_data_header_name.is_none() {
                    early_data_header_name = Some("Sec-WebSocket-Protocol".into());
                }
                path = base_path.to_string();
            }
        }
    }

    if let Some(ed_str) = ed_param {
        let n: u64 = ed_str.parse().map_err(|_| ImportError::InvalidNode {
            detail: "invalid ws max-early-data integer".into(),
        })?;
        max_early_data = Some(n);
    }

    let mut ws = Map::new();
    ws.insert("path".into(), Value::String(path));
    if let Some(h) = host {
        let mut headers = Map::new();
        headers.insert("Host".into(), Value::String(h.to_string()));
        ws.insert("headers".into(), Value::Object(headers));
    }
    if let Some(n) = max_early_data {
        ws.insert("max-early-data".into(), Value::Number(Number::from(n)));
    }
    if let Some(eh) = early_data_header_name {
        ws.insert("early-data-header-name".into(), Value::String(eh));
    }
    Ok(Some(Value::Object(ws)))
}

fn build_grpc_opts_from_params(
    params: &BTreeMap<String, String>,
) -> Result<Option<Value>, ImportError> {
    let svc = resolve_alias_param(params, "serviceName", "grpc-service-name")?;
    if let Some(mode) = params.get("mode").map(String::as_str) {
        if !matches!(mode, "" | "gun" | "multi") {
            return Err(ImportError::InvalidNode {
                detail: format!("unsupported gRPC mode {mode:?}"),
            });
        }
    }
    let Some(svc_name) = svc else {
        return Ok(None);
    };
    let mut grpc = Map::new();
    grpc.insert("grpc-service-name".into(), Value::String(svc_name.to_string()));
    Ok(Some(Value::Object(grpc)))
}

fn parse_vless_uri(rest: &str, line_no: usize) -> Result<Value, ImportError> {
    let parts = split_proxy_uri(rest, "vless", line_no)?;
    check_insecure_param(&parts.params)?;

    const ALLOWED_VLESS_URI_PARAMS: &[&str] = &[
        "encryption",
        "security",
        "type",
        "network",
        "sni",
        "servername",
        "fp",
        "client-fingerprint",
        "flow",
        "pbk",
        "sid",
        "spx",
        "alpn",
        "packetEncoding",
        "packet-encoding",
        "path",
        "host",
        "ed",
        "max-early-data",
        "eh",
        "early-data-header-name",
        "serviceName",
        "grpc-service-name",
        "mode",
        "headerType",
        "allowInsecure",
        "insecure",
        "skip-cert-verify",
    ];
    for key in parts.params.keys() {
        if !ALLOWED_VLESS_URI_PARAMS.contains(&key.as_str()) {
            return Err(ImportError::InvalidNode {
                detail: format!("unsupported vless:// query parameter {key:?}"),
            });
        }
    }

    if let Some(enc) = parts.params.get("encryption") {
        if !enc.is_empty() && enc != "none" {
            return Err(ImportError::InvalidNode {
                detail: "vless:// encryption must be 'none'".into(),
            });
        }
    }
    if let Some(ht) = parts.params.get("headerType") {
        if !ht.is_empty() && ht != "none" {
            return Err(ImportError::InvalidNode {
                detail: format!("unsupported vless:// headerType {ht:?}"),
            });
        }
    }

    let security = parts
        .params
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_reality = match security.as_str() {
        "tls" => false,
        "reality" => true,
        "" | "none" => {
            return Err(ImportError::InvalidNode {
                detail: "vless:// requires security=tls or security=reality (plaintext forbidden)"
                    .into(),
            });
        }
        other => {
            return Err(ImportError::InvalidNode {
                detail: format!("unsupported vless:// security {other:?}"),
            });
        }
    };

    let network = match (parts.params.get("type"), parts.params.get("network")) {
        (Some(a), Some(b)) if a != b => {
            return Err(ImportError::InvalidNode {
                detail: "conflicting 'type' and 'network' parameters in vless:// URI".into(),
            });
        }
        (Some(t), _) | (None, Some(t)) if !t.is_empty() => t.to_ascii_lowercase(),
        _ => "tcp".to_string(),
    };
    if !matches!(network.as_str(), "tcp" | "ws" | "grpc") {
        return Err(ImportError::InvalidNode {
            detail: format!("unsupported vless:// transport {network:?} (allowed: tcp, ws, grpc)"),
        });
    }

    let servername = match (parts.params.get("sni"), parts.params.get("servername")) {
        (Some(a), Some(b)) if a != b => {
            return Err(ImportError::InvalidNode {
                detail: "conflicting 'sni' and 'servername' parameters in vless:// URI".into(),
            });
        }
        (Some(s), _) | (None, Some(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };

    let fp = match (parts.params.get("fp"), parts.params.get("client-fingerprint")) {
        (Some(a), Some(b)) if a != b => {
            return Err(ImportError::InvalidNode {
                detail: "conflicting 'fp' and 'client-fingerprint' parameters".into(),
            });
        }
        (Some(s), _) | (None, Some(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };

    let mut node = Map::new();
    node.insert("name".into(), Value::String(parts.name));
    node.insert("type".into(), Value::String("vless".into()));
    node.insert("server".into(), Value::String(parts.host));
    node.insert("port".into(), Value::Number(Number::from(parts.port)));
    node.insert("uuid".into(), Value::String(parts.userinfo));
    node.insert("tls".into(), Value::Bool(true));
    node.insert("network".into(), Value::String(network.clone()));
    node.insert("udp".into(), Value::Bool(false));
    node.insert("skip-cert-verify".into(), Value::Bool(false));

    if let Some(sni) = servername {
        node.insert("servername".into(), Value::String(sni));
    }
    if let Some(fingerprint) = fp {
        node.insert("client-fingerprint".into(), Value::String(fingerprint));
    }
    if let Some(flow) = parts.params.get("flow").filter(|s| !s.is_empty()) {
        node.insert("flow".into(), Value::String(flow.clone()));
    }
    if let Some(alpn_raw) = parts.params.get("alpn") {
        if let Some(alpn) = parse_alpn_param(alpn_raw)? {
            node.insert("alpn".into(), Value::Array(alpn));
        }
    }
    if let Some(pe) = resolve_alias_param(&parts.params, "packetEncoding", "packet-encoding")? {
        node.insert("packet-encoding".into(), Value::String(pe.to_string()));
    }

    if is_reality {
        let pbk = parts
            .params
            .get("pbk")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ImportError::InvalidNode {
                detail: "vless:// security=reality requires 'pbk' public-key".into(),
            })?;
        if let Some(spx) = parts.params.get("spx") {
            if spx.len() > 256
                || (!spx.is_empty() && !spx.starts_with('/'))
                || spx.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(ImportError::InvalidNode {
                    detail: "invalid Reality 'spx' spider path".into(),
                });
            }
        }
        let mut ropts = Map::new();
        ropts.insert("public-key".into(), Value::String(pbk.clone()));
        if let Some(sid) = parts.params.get("sid").filter(|s| !s.is_empty()) {
            ropts.insert("short-id".into(), Value::String(sid.clone()));
        }
        node.insert("reality-opts".into(), Value::Object(ropts));
    } else if parts.params.contains_key("pbk")
        || parts.params.contains_key("sid")
        || parts.params.contains_key("spx")
    {
        return Err(ImportError::InvalidNode {
            detail: "'pbk'/'sid'/'spx' parameters are only valid with security=reality".into(),
        });
    }

    match network.as_str() {
        "ws" => {
            if let Some(ws) = build_ws_opts_from_params(&parts.params)? {
                node.insert("ws-opts".into(), ws);
            }
            if parts.params.contains_key("serviceName")
                || parts.params.contains_key("grpc-service-name")
                || parts.params.contains_key("mode")
            {
                return Err(ImportError::InvalidNode {
                    detail: "gRPC parameters are not valid when type=ws".into(),
                });
            }
        }
        "grpc" => {
            if let Some(grpc) = build_grpc_opts_from_params(&parts.params)? {
                node.insert("grpc-opts".into(), grpc);
            }
            if parts.params.contains_key("path")
                || parts.params.contains_key("host")
                || parts.params.contains_key("ed")
                || parts.params.contains_key("max-early-data")
                || parts.params.contains_key("eh")
                || parts.params.contains_key("early-data-header-name")
            {
                return Err(ImportError::InvalidNode {
                    detail: "WebSocket parameters are not valid when type=grpc".into(),
                });
            }
        }
        _ => {
            if parts.params.contains_key("path")
                || parts.params.contains_key("host")
                || parts.params.contains_key("ed")
                || parts.params.contains_key("max-early-data")
                || parts.params.contains_key("eh")
                || parts.params.contains_key("early-data-header-name")
                || parts.params.contains_key("serviceName")
                || parts.params.contains_key("grpc-service-name")
                || parts.params.contains_key("mode")
            {
                return Err(ImportError::InvalidNode {
                    detail: "WS/gRPC transport parameters are not valid when type=tcp".into(),
                });
            }
        }
    }

    Ok(Value::Object(node))
}

fn parse_trojan_uri(rest: &str, line_no: usize) -> Result<Value, ImportError> {
    let parts = split_proxy_uri(rest, "trojan", line_no)?;
    check_insecure_param(&parts.params)?;

    const ALLOWED_TROJAN_URI_PARAMS: &[&str] = &[
        "security",
        "sni",
        "peer",
        "type",
        "network",
        "fp",
        "client-fingerprint",
        "alpn",
        "path",
        "host",
        "ed",
        "max-early-data",
        "eh",
        "early-data-header-name",
        "serviceName",
        "grpc-service-name",
        "mode",
        "headerType",
        "allowInsecure",
        "insecure",
        "skip-cert-verify",
    ];
    for key in parts.params.keys() {
        if !ALLOWED_TROJAN_URI_PARAMS.contains(&key.as_str()) {
            return Err(ImportError::InvalidNode {
                detail: format!("unsupported trojan:// query parameter {key:?}"),
            });
        }
    }

    if let Some(sec) = parts.params.get("security") {
        let lower = sec.to_ascii_lowercase();
        if !lower.is_empty() && lower != "tls" {
            return Err(ImportError::InvalidNode {
                detail: format!("trojan:// only permits security=tls (got {sec:?})"),
            });
        }
    }
    if let Some(ht) = parts.params.get("headerType") {
        if !ht.is_empty() && ht != "none" {
            return Err(ImportError::InvalidNode {
                detail: format!("unsupported trojan:// headerType {ht:?}"),
            });
        }
    }

    let network = match (parts.params.get("type"), parts.params.get("network")) {
        (Some(a), Some(b)) if a != b => {
            return Err(ImportError::InvalidNode {
                detail: "conflicting 'type' and 'network' parameters in trojan:// URI".into(),
            });
        }
        (Some(t), _) | (None, Some(t)) if !t.is_empty() => t.to_ascii_lowercase(),
        _ => "tcp".to_string(),
    };
    if !matches!(network.as_str(), "tcp" | "ws" | "grpc") {
        return Err(ImportError::InvalidNode {
            detail: format!(
                "unsupported trojan:// transport {network:?} (allowed: tcp, ws, grpc)"
            ),
        });
    }

    let sni = match (parts.params.get("sni"), parts.params.get("peer")) {
        (Some(a), Some(b)) if a != b => {
            return Err(ImportError::InvalidNode {
                detail: "conflicting 'sni' and 'peer' parameters in trojan:// URI".into(),
            });
        }
        (Some(s), _) | (None, Some(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };

    let fp = match (parts.params.get("fp"), parts.params.get("client-fingerprint")) {
        (Some(a), Some(b)) if a != b => {
            return Err(ImportError::InvalidNode {
                detail: "conflicting 'fp' and 'client-fingerprint' parameters".into(),
            });
        }
        (Some(s), _) | (None, Some(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };

    let mut node = Map::new();
    node.insert("name".into(), Value::String(parts.name));
    node.insert("type".into(), Value::String("trojan".into()));
    node.insert("server".into(), Value::String(parts.host));
    node.insert("port".into(), Value::Number(Number::from(parts.port)));
    node.insert("password".into(), Value::String(parts.userinfo));
    node.insert("network".into(), Value::String(network.clone()));
    node.insert("udp".into(), Value::Bool(false));
    node.insert("skip-cert-verify".into(), Value::Bool(false));

    if let Some(s) = sni {
        node.insert("sni".into(), Value::String(s));
    }
    if let Some(fingerprint) = fp {
        node.insert("client-fingerprint".into(), Value::String(fingerprint));
    }
    if let Some(alpn_raw) = parts.params.get("alpn") {
        if let Some(alpn) = parse_alpn_param(alpn_raw)? {
            node.insert("alpn".into(), Value::Array(alpn));
        }
    }

    match network.as_str() {
        "ws" => {
            if let Some(ws) = build_ws_opts_from_params(&parts.params)? {
                node.insert("ws-opts".into(), ws);
            }
            if parts.params.contains_key("serviceName")
                || parts.params.contains_key("grpc-service-name")
                || parts.params.contains_key("mode")
            {
                return Err(ImportError::InvalidNode {
                    detail: "gRPC parameters are not valid when type=ws".into(),
                });
            }
        }
        "grpc" => {
            if let Some(grpc) = build_grpc_opts_from_params(&parts.params)? {
                node.insert("grpc-opts".into(), grpc);
            }
            if parts.params.contains_key("path")
                || parts.params.contains_key("host")
                || parts.params.contains_key("ed")
                || parts.params.contains_key("max-early-data")
                || parts.params.contains_key("eh")
                || parts.params.contains_key("early-data-header-name")
            {
                return Err(ImportError::InvalidNode {
                    detail: "WebSocket parameters are not valid when type=grpc".into(),
                });
            }
        }
        _ => {
            if parts.params.contains_key("path")
                || parts.params.contains_key("host")
                || parts.params.contains_key("ed")
                || parts.params.contains_key("max-early-data")
                || parts.params.contains_key("eh")
                || parts.params.contains_key("early-data-header-name")
                || parts.params.contains_key("serviceName")
                || parts.params.contains_key("grpc-service-name")
                || parts.params.contains_key("mode")
            {
                return Err(ImportError::InvalidNode {
                    detail: "WS/gRPC transport parameters are not valid when type=tcp".into(),
                });
            }
        }
    }

    Ok(Value::Object(node))
}

// ---------------------------------------------------------------------------
// 4. PreviewStore (Max 2 Pending Previews, 120s TTL on Clock, CSPRNG Token,
//    Zeroized on Consume/Expire/Evict/Drop, Strictly Redacted Summaries)
// ---------------------------------------------------------------------------

/// Redacted single-node summary safe to transmit to the SwiftUI console.
/// NEVER contains `uuid`, `password`, `public-key`, or `short-id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedProxySummary {
    pub name: String,
    pub protocol: String,
    pub server_hint: String,
    pub host_kind: String,
    pub network: String,
    pub tls: bool,
    pub has_reality: bool,
}

/// Redacted proxy-group summary safe to transmit to the SwiftUI console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedGroupSummary {
    pub name: String,
    pub group_type: String,
    pub members: Vec<String>,
}

/// Redacted preview summary returned to `proxy.import_preview` callers (§10.3).
/// NEVER contains `uuid`, `password`, or `reality-opts` secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedPreviewSummary {
    pub preview_token: String,
    pub source_kind: ImportSourceKind,
    pub config_digest_v2: String,
    pub entry_group: String,
    pub bootstrap_dns_policy: String,
    pub bootstrap_nameservers: Vec<String>,
    pub proxies: Vec<RedactedProxySummary>,
    pub groups: Vec<RedactedGroupSummary>,
    pub diagnostics: ImportDiagnostics,
    pub ttl_secs: u64,
    pub expires_at_ns: MonotonicNs,
}

/// Volatile-zeroizing byte buffer preserving `#![forbid(unsafe_code)]` in
/// `yaml_import.rs` by delegating to `layer2::volatile_zeroize_vec` (full capacity).
struct ZeroizingBytes {
    bytes: Vec<u8>,
}

impl ZeroizingBytes {
    fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    fn zeroize(&mut self) {
        volatile_zeroize_vec(&mut self.bytes);
    }
}

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_TEXT)
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Consumed one-time preview payload ready for atomic commit and helper IPC.
///
/// Automatically zeroizes its serialized canonical config bytes on [`Drop`] and
/// redacts them in [`fmt::Debug`].
pub struct ConsumedPreview {
    pub source_kind: ImportSourceKind,
    pub config_digest_v2: String,
    pub entry_group: String,
    pub bootstrap_dns_policy: String,
    pub bootstrap_nameservers: Vec<String>,
    config_json_bytes: ZeroizingBytes,
}

impl ConsumedPreview {
    /// Canonical UTF-8 JSON bytes of the sanitized Gateway->Helper config IR.
    /// Callers MUST NOT log these bytes.
    pub fn config_json_bytes(&self) -> &[u8] {
        self.config_json_bytes.as_slice()
    }

    /// Re-parse the canonical JSON bytes into a [`serde_json::Value`] if needed.
    pub fn parse_config_value(&self) -> Result<Value, ImportError> {
        serde_json::from_slice(self.config_json_bytes.as_slice())
            .map_err(|e| ImportError::InvalidNode { detail: e.to_string() })
    }
}

impl fmt::Debug for ConsumedPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumedPreview")
            .field("source_kind", &self.source_kind)
            .field("config_digest_v2", &self.config_digest_v2)
            .field("entry_group", &self.entry_group)
            .field("bootstrap_dns_policy", &self.bootstrap_dns_policy)
            .field("bootstrap_nameservers", &self.bootstrap_nameservers)
            .field("config_json_bytes", &REDACTED_TEXT)
            .finish()
    }
}

struct StoredPreview {
    token: ZeroizingBytes,
    created_at_ns: MonotonicNs,
    expires_at_ns: MonotonicNs,
    source_kind: ImportSourceKind,
    config_digest_v2: String,
    entry_group: String,
    bootstrap_dns_policy: String,
    bootstrap_nameservers: Vec<String>,
    config_json_bytes: ZeroizingBytes,
}

impl StoredPreview {
    fn is_live(&self, now_ns: MonotonicNs) -> bool {
        now_ns >= self.created_at_ns && now_ns < self.expires_at_ns
    }
}

impl fmt::Debug for StoredPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPreview")
            .field("token", &REDACTED_TEXT)
            .field("created_at_ns", &self.created_at_ns)
            .field("expires_at_ns", &self.expires_at_ns)
            .field("source_kind", &self.source_kind)
            .field("config_digest_v2", &self.config_digest_v2)
            .field("config_json_bytes", &REDACTED_TEXT)
            .finish()
    }
}

/// Bounded in-memory store holding at most [`MAX_PENDING_PREVIEWS`] (2) pending
/// import previews with a [`PREVIEW_TTL_NS`] (120s) monotonic TTL.
///
/// Security invariants:
/// - Backed by [`crate::clock::Clock`] (`CLOCK_MONOTONIC`, advancing across macOS sleep).
/// - Generates a fresh 256-bit CSPRNG one-time `preview_token` per insertion.
/// - Compares tokens and digests in constant time.
/// - Zeroizes stored tokens and serialized config bytes on consume, expiry,
///   FIFO eviction, clear, and [`Drop`].
/// - Returns strictly redacted [`RedactedPreviewSummary`] DTOs with zero secret fields.
pub struct PreviewStore {
    clock: Arc<dyn Clock>,
    ttl_ns: MonotonicNs,
    entries: Vec<StoredPreview>,
}

impl fmt::Debug for PreviewStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreviewStore")
            .field("ttl_ns", &self.ttl_ns)
            .field("active_entries", &self.entries.len())
            .finish()
    }
}

impl PreviewStore {
    /// Construct a new [`PreviewStore`] with the canonical 120-second TTL (§10.3).
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::with_ttl_ns(clock, PREVIEW_TTL_NS)
    }

    /// Construct a [`PreviewStore`] with a custom monotonic TTL in nanoseconds.
    pub fn with_ttl_ns(clock: Arc<dyn Clock>, ttl_ns: MonotonicNs) -> Self {
        Self {
            clock,
            ttl_ns,
            entries: Vec::with_capacity(MAX_PENDING_PREVIEWS),
        }
    }

    /// Remove and zeroize all previews whose monotonic TTL has expired (`now >= expires_at`
    /// or clock moved backward relative to `created_at`). Returns the number purged.
    pub fn purge_expired(&mut self) -> usize {
        let now_ns = self.clock.now_ns();
        let before = self.entries.len();
        self.entries.retain(|entry| entry.is_live(now_ns));
        before - self.entries.len()
    }

    /// Return the current number of live (non-expired) previews, purging any expired ones.
    pub fn active_count(&mut self) -> usize {
        self.purge_expired();
        self.entries.len()
    }

    /// Raw count of currently held entries (without advancing/purging).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no previews are currently held.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Immediately zeroize and discard all stored previews.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Store a validated [`ImportResult`] in memory (evicting and zeroizing the
    /// oldest entry if 2 live previews are already stored) and return its
    /// strictly redacted [`RedactedPreviewSummary`] carrying a fresh one-time
    /// CSPRNG `preview_token`.
    pub fn insert(&mut self, mut import: ImportResult) -> Result<RedactedPreviewSummary, ImportError> {
        self.purge_expired();

        // Compute canonical JSON and CSPRNG token BEFORE evicting oldest entry
        // so an error cannot destroy an existing valid preview.
        let canonical_bytes = canonical_json_bytes(&import.sanitized_config)?;
        let token_str = generate_csprng_token_hex()?;
        let now_ns = self.clock.now_ns();
        let expires_at_ns = now_ns.saturating_add(self.ttl_ns);

        let summary = build_redacted_preview_summary(
            &import,
            token_str.clone(),
            self.ttl_ns / NS_PER_SEC,
            expires_at_ns,
        );

        while self.entries.len() >= MAX_PENDING_PREVIEWS {
            // Removing index 0 drops the oldest StoredPreview and immediately zeroizes its buffers.
            self.entries.remove(0);
        }

        let stored = StoredPreview {
            token: ZeroizingBytes::new(token_str.into_bytes()),
            created_at_ns: now_ns,
            expires_at_ns,
            source_kind: import.source_kind,
            config_digest_v2: std::mem::take(&mut import.config_digest_v2),
            entry_group: std::mem::take(&mut import.entry_group),
            bootstrap_dns_policy: std::mem::take(&mut import.bootstrap_dns_policy),
            bootstrap_nameservers: std::mem::take(&mut import.bootstrap_nameservers),
            config_json_bytes: ZeroizingBytes::new(canonical_bytes),
        };
        // `import` drops here, running `ImportResult::drop` to volatile-zeroize
        // `sanitized_config` strings (`uuid`, `password`, `reality-opts`).
        self.entries.push(stored);

        Ok(summary)
    }

    /// Consume a pending preview by one-time `preview_token` and `expected_digest_v2`.
    ///
    /// - Purges expired previews first (strict `now < expires_at_ns` boundary).
    /// - Performs constant-time token comparison across live entries.
    /// - Verifies `expected_digest_v2` matches the stored Config Digest V2 in constant time.
    /// - Removes and zeroizes the stored slot upon consumption so the token can NEVER be reused.
    pub fn consume(
        &mut self,
        preview_token: &str,
        expected_digest_v2: &str,
    ) -> Result<ConsumedPreview, ImportError> {
        self.purge_expired();
        if preview_token.is_empty() {
            return Err(ImportError::PreviewExpired);
        }

        let mut matched_idx: Option<usize> = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            if ct_eq_slices(entry.token.as_slice(), preview_token.as_bytes()) {
                matched_idx = Some(idx);
            }
        }

        let Some(idx) = matched_idx else {
            return Err(ImportError::PreviewExpired);
        };

        if !ct_eq_slices(
            self.entries[idx].config_digest_v2.as_bytes(),
            expected_digest_v2.as_bytes(),
        ) {
            return Err(ImportError::DigestMismatch);
        }

        let mut removed = self.entries.remove(idx);
        removed.token.zeroize();

        Ok(ConsumedPreview {
            source_kind: removed.source_kind,
            config_digest_v2: removed.config_digest_v2,
            entry_group: removed.entry_group,
            bootstrap_dns_policy: removed.bootstrap_dns_policy,
            bootstrap_nameservers: removed.bootstrap_nameservers,
            config_json_bytes: removed.config_json_bytes,
        })
    }
}

impl Drop for PreviewStore {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Build a strictly redacted summary directly from a sanitized [`ImportResult`].
fn build_redacted_preview_summary(
    import: &ImportResult,
    preview_token: String,
    ttl_secs: u64,
    expires_at_ns: MonotonicNs,
) -> RedactedPreviewSummary {
    let proxies = import
        .sanitized_config
        .get("proxies")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|node| {
                    let obj = node.as_object()?;
                    let name = obj.get("name")?.as_str()?.to_string();
                    let protocol = obj.get("type")?.as_str()?.to_string();
                    let server = obj.get("server")?.as_str()?;
                    let port = obj.get("port")?.as_u64()? as u16;
                    let host_kind = if server.parse::<IpAddr>().is_ok() {
                        "ip"
                    } else {
                        "domain"
                    }
                    .to_string();
                    let network = obj
                        .get("network")
                        .and_then(Value::as_str)
                        .unwrap_or("tcp")
                        .to_string();
                    let tls = obj.get("tls").and_then(Value::as_bool).unwrap_or(true);
                    let has_reality = obj.contains_key("reality-opts");
                    Some(RedactedProxySummary {
                        name,
                        protocol,
                        server_hint: format_server_hint(server, port),
                        host_kind,
                        network,
                        tls,
                        has_reality,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let groups = import
        .sanitized_config
        .get("proxy-groups")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|group| {
                    let obj = group.as_object()?;
                    let name = obj.get("name")?.as_str()?.to_string();
                    let group_type = obj.get("type")?.as_str()?.to_string();
                    let members = obj
                        .get("proxies")?
                        .as_array()?
                        .iter()
                        .filter_map(|m| m.as_str().map(str::to_string))
                        .collect();
                    Some(RedactedGroupSummary {
                        name,
                        group_type,
                        members,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    RedactedPreviewSummary {
        preview_token,
        source_kind: import.source_kind,
        config_digest_v2: import.config_digest_v2.clone(),
        entry_group: import.entry_group.clone(),
        bootstrap_dns_policy: import.bootstrap_dns_policy.clone(),
        bootstrap_nameservers: import.bootstrap_nameservers.clone(),
        proxies,
        groups,
        diagnostics: import.diagnostics.clone(),
        ttl_secs,
        expires_at_ns,
    }
}

fn generate_csprng_token_hex() -> Result<String, ImportError> {
    let mut raw = ZeroizingArray::<PREVIEW_TOKEN_ENTROPY_BYTES>::zeroed();
    let mut urandom = File::open("/dev/urandom")
        .map_err(|_| ImportError::RandomGenerationFailed("cannot open /dev/urandom"))?;
    urandom
        .read_exact(raw.as_mut_slice())
        .map_err(|_| ImportError::RandomGenerationFailed("short read from /dev/urandom"))?;

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(PREVIEW_TOKEN_ENTROPY_BYTES * 2);
    for &b in raw.as_slice() {
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(hex)
}

fn ct_eq_slices(a: &[u8], b: &[u8]) -> bool {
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

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::VirtualClock;
    use crate::ipc::validate_helper_config_payload;
    use std::time::Instant;

    const TEST_UUID_A: &str = "550e8400-e29b-41d4-a716-446655440000";
    const TEST_UUID_B: &str = "660e8400-e29b-41d4-a716-446655440111";
    const TEST_REALITY_PBK: &str = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
    const TEST_REALITY_SID: &str = "a1b2c3d4";
    const TEST_TROJAN_PW: &str = "super-secret-trojan-password-9999";

    fn tier1_dns() -> BootstrapDnsChoice {
        BootstrapDnsChoice::IpOnlyZeroBootstrap
    }

    fn tier2_dns() -> BootstrapDnsChoice {
        BootstrapDnsChoice::explicit(["https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"])
    }

    // -----------------------------------------------------------------------
    // 1. YAML Security: Billion Laughs, Duplicate Keys, Merge Keys,
    //    Non-String Keys, Tags, BOM, NUL, Multi-Document, Budgets
    // -----------------------------------------------------------------------

    #[test]
    fn rejects_billion_laughs_under_50ms_both_builtin_and_verge() {
        let bomb = br#"
a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]
g: &g [*f, *f, *f, *f, *f, *f, *f, *f, *f, *f]
h: &h [*g, *g, *g, *g, *g, *g, *g, *g, *g, *g]
i: [*h, *h, *h, *h, *h, *h, *h, *h, *h, *h]
"#;
        let backend = default_yaml_backend();

        let t0 = Instant::now();
        let err_builtin = backend
            .parse_yaml_to_canonical(bomb, &ParseBudget::builtin_import())
            .unwrap_err();
        let dt_builtin = t0.elapsed();
        assert!(
            matches!(err_builtin, ImportError::AliasBombDetected { .. }),
            "unexpected builtin error: {err_builtin:?}"
        );
        assert!(
            dt_builtin.as_millis() < 50,
            "builtin billion laughs took {}ms (>= 50ms)",
            dt_builtin.as_millis()
        );

        let t1 = Instant::now();
        let err_verge = backend
            .parse_yaml_to_canonical(bomb, &ParseBudget::external_verge())
            .unwrap_err();
        let dt_verge = t1.elapsed();
        assert!(
            matches!(err_verge, ImportError::AliasBombDetected { .. }),
            "unexpected verge error: {err_verge:?}"
        );
        assert!(
            dt_verge.as_millis() < 50,
            "verge billion laughs took {}ms (>= 50ms)",
            dt_verge.as_millis()
        );
    }

    #[test]
    fn rejects_shallow_wide_alias_expansion_and_alias_cycles() {
        let backend = default_yaml_backend();

        // Block-style chained bomb (unindented sequence items under mapping anchor)
        let block_bomb = br#"
a: &a
- 1
- 2
b: &b
- *a
- *a
- *a
- *a
- *a
- *a
- *a
- *a
- *a
- *a
c: &c
- *b
- *b
- *b
- *b
- *b
- *b
- *b
- *b
- *b
- *b
d: &d
- *c
- *c
- *c
- *c
- *c
- *c
- *c
- *c
- *c
- *c
e: [*d, *d, *d, *d]
"#;
        let err = backend
            .parse_yaml_to_canonical(block_bomb, &ParseBudget::external_verge())
            .unwrap_err();
        assert!(matches!(err, ImportError::AliasBombDetected { .. }));

        // Direct self-cyclic alias
        let cyclic = b"a: &a [*a]\n";
        let err_cycle = backend
            .parse_yaml_to_canonical(cyclic, &ParseBudget::external_verge())
            .unwrap_err();
        assert!(matches!(err_cycle, ImportError::AliasBombDetected { .. }));

        // Spaceless JSON-key alias bomb (`{"a":&a [...],"b":&b [*a,*a,...]}`)
        let json_bomb = br#"{"a":&a ["x","x","x","x","x"],"b":&b [*a,*a,*a,*a,*a],"c":&c [*b,*b,*b,*b,*b],"d":&d [*c,*c,*c,*c,*c],"e":&e [*d,*d,*d,*d,*d],"f":[*e,*e]}"#;
        let err_json_bomb = backend
            .parse_yaml_to_canonical(json_bomb, &ParseBudget::external_verge())
            .unwrap_err();
        assert!(matches!(
            err_json_bomb,
            ImportError::AliasBombDetected { .. }
        ));

        // Wide string expansion bomb (passes low alias count, caught by BudgetedCanonicalSeed max_expanded_bytes)
        let big_str = "A".repeat(4096);
        let mut wide = format!("a: &a \"{big_str}\"\nb: [");
        for i in 0..40 {
            if i > 0 {
                wide.push(',');
            }
            wide.push_str("*a");
        }
        wide.push_str("]\n");
        let mut tight_budget = ParseBudget::external_verge();
        tight_budget.max_expanded_bytes = 32 * 1024;
        let err_bytes = backend
            .parse_yaml_to_canonical(wide.as_bytes(), &tight_budget)
            .unwrap_err();
        assert!(matches!(
            err_bytes,
            ImportError::ExpandedBytesExceeded { .. }
        ));
    }

    #[test]
    fn allows_modest_safe_aliases_in_external_verge_only() {
        let yaml = b"base: &b\n  udp: false\nitems:\n  - *b\n  - *b\n";
        let backend = default_yaml_backend();

        // Built-in import forbids aliases completely (max_aliases_expanded = 0).
        let err = backend
            .parse_yaml_to_canonical(yaml, &ParseBudget::builtin_import())
            .unwrap_err();
        assert!(matches!(err, ImportError::AliasBombDetected { .. }));

        // External Verge budget allows modest non-explosive aliases.
        let val = backend
            .parse_yaml_to_canonical(yaml, &ParseBudget::external_verge())
            .unwrap();
        assert_eq!(val["items"][0]["udp"], Value::Bool(false));
        assert_eq!(val["items"][1]["udp"], Value::Bool(false));
    }

    #[test]
    fn rejects_duplicate_keys_at_all_nesting_levels() {
        let backend = default_yaml_backend();
        let budget = ParseBudget::builtin_import();

        // Top-level duplicate
        let top = b"proxies: []\nproxies: []\n";
        let err = backend.parse_yaml_to_canonical(top, &budget).unwrap_err();
        assert_eq!(
            err,
            ImportError::DuplicateKey {
                key: "proxies".into()
            }
        );

        // Quoted vs unquoted duplicate
        let quoted = b"a: 1\n\"a\": 2\n";
        let err = backend.parse_yaml_to_canonical(quoted, &budget).unwrap_err();
        assert_eq!(err, ImportError::DuplicateKey { key: "a".into() });

        // Deeply nested duplicate inside sequence -> mapping -> mapping
        let nested = b"proxies:\n  - name: n1\n    reality-opts:\n      public-key: aaa\n      public-key: bbb\n";
        let err = backend.parse_yaml_to_canonical(nested, &budget).unwrap_err();
        assert_eq!(
            err,
            ImportError::DuplicateKey {
                key: "public-key".into()
            }
        );
    }

    #[test]
    fn rejects_merge_keys_both_unquoted_and_quoted() {
        let backend = default_yaml_backend();

        // Classic merge key with alias (under Verge budget where aliases are otherwise allowed)
        let merge_alias = b"base: &b\n  k: 1\nchild:\n  <<: *b\n  x: 2\n";
        let err = backend
            .parse_yaml_to_canonical(merge_alias, &ParseBudget::external_verge())
            .unwrap_err();
        assert_eq!(err, ImportError::MergeKeyForbidden);

        // Inline mapping merge key without alias
        let merge_inline = b"child:\n  <<: { a: 1 }\n";
        let err = backend
            .parse_yaml_to_canonical(merge_inline, &ParseBudget::builtin_import())
            .unwrap_err();
        assert_eq!(err, ImportError::MergeKeyForbidden);

        // Quoted merge key (caught by StrictStringKeySeed)
        let merge_quoted = b"child:\n  \"<<\": { a: 1 }\n";
        let err = backend
            .parse_yaml_to_canonical(merge_quoted, &ParseBudget::builtin_import())
            .unwrap_err();
        assert_eq!(err, ImportError::MergeKeyForbidden);
    }

    #[test]
    fn rejects_non_string_keys_without_coercion() {
        let backend = default_yaml_backend();
        let budget = ParseBudget::builtin_import();

        for (case, yaml) in [
            ("bool_true", &b"true: 1\n"[..]),
            ("bool_false", &b"false: 2\n"[..]),
            ("integer", &b"123: foo\n"[..]),
            ("negative_int", &b"-7: bar\n"[..]),
            ("float", &b"3.14: pi\n"[..]),
            ("null_word", &b"null: x\n"[..]),
            ("null_tilde", &b"~: y\n"[..]),
            ("seq_key", &b"? [a, b]\n: 1\n"[..]),
            ("map_key", &b"? {a: 1}\n: 2\n"[..]),
        ] {
            let err = backend.parse_yaml_to_canonical(yaml, &budget).unwrap_err();
            assert!(
                matches!(err, ImportError::NonStringKey { .. }),
                "case {case}: expected NonStringKey, got {err:?}"
            );
        }

        // Quoted string keys like "true" and "123" MUST be accepted as strings.
        let quoted_ok = backend
            .parse_yaml_to_canonical(b"\"true\": 1\n\"123\": ok\n", &budget)
            .unwrap();
        assert_eq!(quoted_ok["true"], Value::Number(1.into()));
        assert_eq!(quoted_ok["123"], Value::String("ok".into()));
    }

    #[test]
    fn rejects_custom_yaml_tags_while_allowing_quoted_bangs() {
        let backend = default_yaml_backend();
        let budget = ParseBudget::builtin_import();

        for yaml in [
            &b"a: !custom foo\n"[..],
            &b"a: !!ruby/object:Gem::Installer {}\n"[..],
            &b"a: !!binary R0lGODlh\n"[..],
            &b"{\"a\":!!binary R0lGODlh}\n"[..],
            &b"a: !<tag:example.com,2024:evil> x\n"[..],
            &b"%TAG !e! tag:example.com,2000:\na: 1\n"[..],
        ] {
            let err = backend.parse_yaml_to_canonical(yaml, &budget).unwrap_err();
            assert!(
                matches!(err, ImportError::CustomTagForbidden { .. }),
                "expected CustomTagForbidden for {:?}, got {err:?}",
                String::from_utf8_lossy(yaml)
            );
        }

        // Quoted leading '!' and mid-scalar '!' are ordinary strings, NOT tags.
        let ok = backend
            .parse_yaml_to_canonical(b"a: \"!not-a-tag\"\nb: pass!word\n", &budget)
            .unwrap();
        assert_eq!(ok["a"], Value::String("!not-a-tag".into()));
        assert_eq!(ok["b"], Value::String("pass!word".into()));
    }

    #[test]
    fn rejects_utf16_utf32_bom_embedded_nul_and_multi_document_streams() {
        let backend = default_yaml_backend();
        let budget = ParseBudget::builtin_import();

        // UTF-16 LE, UTF-16 BE, UTF-32 LE, UTF-32 BE BOMs
        assert_eq!(
            backend
                .parse_yaml_to_canonical(&[0xFF, 0xFE, b'a', 0x00], &budget)
                .unwrap_err(),
            ImportError::BomForbidden
        );
        assert_eq!(
            backend
                .parse_yaml_to_canonical(&[0xFE, 0xFF, 0x00, b'a'], &budget)
                .unwrap_err(),
            ImportError::BomForbidden
        );
        assert_eq!(
            backend
                .parse_yaml_to_canonical(&[0x00, 0x00, 0xFE, 0xFF, 0, 0, 0, b'a'], &budget)
                .unwrap_err(),
            ImportError::BomForbidden
        );
        assert_eq!(
            backend
                .parse_yaml_to_canonical(&[0xFF, 0xFE, 0x00, 0x00, b'a', 0, 0, 0], &budget)
                .unwrap_err(),
            ImportError::BomForbidden
        );

        // Embedded NUL
        assert_eq!(
            backend
                .parse_yaml_to_canonical(b"name: foo\0bar\n", &budget)
                .unwrap_err(),
            ImportError::EmbeddedNul
        );

        // Multi-document streams (`---`)
        assert!(matches!(
            backend
                .parse_yaml_to_canonical(b"a: 1\n---\nb: 2\n", &budget)
                .unwrap_err(),
            ImportError::MultiDocumentForbidden { max_documents: 1 }
        ));
        assert!(matches!(
            backend
                .parse_yaml_to_canonical(b"---\na: 1\n---\nb: 2\n", &budget)
                .unwrap_err(),
            ImportError::MultiDocumentForbidden { max_documents: 1 }
        ));
        assert!(matches!(
            backend
                .parse_yaml_to_canonical(b"a: 1\n...\nb: 2\n", &budget)
                .unwrap_err(),
            ImportError::MultiDocumentForbidden { max_documents: 1 }
        ));

        // Single document with optional leading `---` and block scalar containing `---` is valid.
        let single_doc = backend
            .parse_yaml_to_canonical(b"---\nnote: |\n  ---\n  *not-alias\n  !not-tag\n", &budget)
            .unwrap();
        assert!(single_doc["note"].as_str().unwrap().contains("---"));
    }

    #[test]
    fn enforces_depth_node_and_input_size_budgets() {
        let backend = default_yaml_backend();

        // Depth > 32
        let mut deep = String::new();
        for _ in 0..34 {
            deep.push('[');
        }
        deep.push('1');
        for _ in 0..34 {
            deep.push(']');
        }
        let err = backend
            .parse_yaml_to_canonical(deep.as_bytes(), &ParseBudget::builtin_import())
            .unwrap_err();
        assert!(matches!(
            err,
            ImportError::DepthLimitExceeded { max_depth: 32 }
        ));

        // Node budget
        let mut small_nodes = ParseBudget::builtin_import();
        small_nodes.max_total_nodes = 10;
        let err_nodes = backend
            .parse_yaml_to_canonical(b"[1,2,3,4,5,6,7,8,9,10,11]\n", &small_nodes)
            .unwrap_err();
        assert!(matches!(
            err_nodes,
            ImportError::NodeLimitExceeded { max_nodes: 10 }
        ));

        // Input size budget
        let mut small_input = ParseBudget::builtin_import();
        small_input.max_input_bytes = 8;
        let err_size = backend
            .parse_yaml_to_canonical(b"key: value_too_long\n", &small_input)
            .unwrap_err();
        assert!(matches!(err_size, ImportError::InputTooLarge { limit: 8, .. }));

        // Non-finite float rejected
        let err_nan = backend
            .parse_yaml_to_canonical(b"x: .nan\n", &ParseBudget::builtin_import())
            .unwrap_err();
        assert_eq!(err_nan, ImportError::NonFiniteNumber);
    }

    // -----------------------------------------------------------------------
    // 2. Offline Importers: Local YAML, Node URIs, Verge One-Shot
    // -----------------------------------------------------------------------

    #[test]
    fn local_yaml_import_extracts_proxies_groups_and_reports_diagnostics() {
        let yaml = format!(
            r#"
tun:
  enable: true
rules:
  - MATCH,DIRECT
external-controller: 127.0.0.1:9090
proxies:
  - name: US-Reality
    type: vless
    server: 203.0.113.10
    port: 443
    uuid: {TEST_UUID_A}
    tls: true
    flow: xtls-rprx-vision
    network: tcp
    servername: edge.example.com
    client-fingerprint: chrome
    udp: false
    reality-opts:
      public-key: {TEST_REALITY_PBK}
      short-id: {TEST_REALITY_SID}
  - name: Legacy-SS
    type: ss
    server: 203.0.113.11
    port: 8388
    cipher: aes-256-gcm
    password: ignored
  - name: Insecure-Trojan
    type: trojan
    server: 198.51.100.20
    port: 443
    password: {TEST_TROJAN_PW}
    sni: insecure.example.com
    skip-cert-verify: true
  - name: JP-Trojan
    type: trojan
    server: 198.51.100.21
    port: 443
    password: {TEST_TROJAN_PW}
    sni: jp.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: tun-svc
proxy-groups:
  - name: Claude
    type: select
    proxies:
      - Claude-Auto
      - US-Reality
      - JP-Trojan
  - name: Claude-Auto
    type: fallback
    proxies:
      - US-Reality
      - JP-Trojan
    url: https://www.gstatic.com/generate_204
    interval: 300
  - name: Bad-Direct
    type: select
    proxies:
      - US-Reality
      - DIRECT
"#
        );

        let result = parse_local_yaml_import(yaml.as_bytes(), &tier1_dns()).unwrap();
        assert_eq!(result.source_kind, ImportSourceKind::LocalYaml);
        assert_eq!(result.entry_group, "Claude");
        assert_eq!(result.bootstrap_dns_policy, "ip_only_zero_bootstrap_dns");
        assert_eq!(
            result.bootstrap_nameservers,
            vec![TIER1_IP_ONLY_BOOTSTRAP_NAMESERVER.to_string()]
        );

        // Stripped dangerous top-level fields
        assert!(result.diagnostics.stripped_fields.contains(&"tun".to_string()));
        assert!(result.diagnostics.stripped_fields.contains(&"rules".to_string()));
        assert!(result
            .diagnostics
            .stripped_fields
            .contains(&"external-controller".to_string()));

        // Per-entry accepted / rejected diagnostics
        assert_eq!(result.diagnostics.accepted_proxies.len(), 2);
        assert_eq!(result.diagnostics.rejected_proxies.len(), 2);
        assert_eq!(
            result.diagnostics.rejected_proxies[0].code,
            "E_UNSUPPORTED_PROTOCOL"
        );
        assert_eq!(result.diagnostics.rejected_proxies[1].code, "E_INVALID_NODE");
        assert_eq!(result.diagnostics.accepted_groups.len(), 2);
        assert_eq!(result.diagnostics.rejected_groups.len(), 1);
        assert_eq!(
            result.diagnostics.rejected_groups[0].name.as_deref(),
            Some("Bad-Direct")
        );

        // Output MUST satisfy root helper independent re-validation too!
        let bytes = canonical_json_bytes(&result.sanitized_config).unwrap();
        let validated = validate_helper_config_payload(&bytes).unwrap();
        assert_eq!(validated.entry_group, "Claude");
        assert_eq!(result.sanitized_config["tun"]["enable"], Value::Bool(false));
        assert_eq!(result.sanitized_config["rules"], Value::Array(vec![]));

        // Diagnostics & Debug NEVER leak secrets.
        let diag_json = serde_json::to_string(&result.diagnostics).unwrap();
        assert!(!diag_json.contains(TEST_UUID_A));
        assert!(!diag_json.contains(TEST_REALITY_PBK));
        assert!(!diag_json.contains(TEST_TROJAN_PW));
        let dbg = format!("{result:?}");
        assert!(!dbg.contains(TEST_UUID_A));
        assert!(!dbg.contains(TEST_TROJAN_PW));
    }

    #[test]
    fn parses_vless_and_trojan_uris_with_tls_reality_ws_grpc() {
        let uris = format!(
            "\
# Offline share links
vless://{TEST_UUID_A}@203.0.113.10:443?encryption=none&security=reality&sni=edge.example.com&fp=chrome&pbk={TEST_REALITY_PBK}&sid={TEST_REALITY_SID}&flow=xtls-rprx-vision&type=tcp#US-Reality
vless://{TEST_UUID_B}@ws.example.com:8443?security=tls&type=ws&path=%2Ftunnel%2Fv2%3Fed%3D2048&host=ws.example.com&sni=ws.example.com&fp=safari&alpn=h2%2Chttp%2F1.1#WS-Node
trojan://{TEST_TROJAN_PW}@198.51.100.20:443?security=tls&sni=grpc.example.com&type=grpc&serviceName=tun-grpc&fp=firefox&alpn=h2#Trojan-GRPC
trojan://{TEST_TROJAN_PW}@trojan-ws.example.com:443?sni=trojan-ws.example.com&type=ws&path=%2Ftr-ws&host=trojan-ws.example.com#Trojan-WS
vmess://eyJ2IjoiMiJ9#Unsupported-Vmess
vless://{TEST_UUID_A}@203.0.113.99:443?security=tls&sni=bad.example.com&allowInsecure=1#Bad-Insecure
"
        );

        // Domain nodes present => Tier 1 IP-only choice MUST fail closed with E_DNS_BOOTSTRAP_REQUIRED!
        let err_dns = parse_node_uris(&uris, &tier1_dns()).unwrap_err();
        assert_eq!(err_dns.code(), "E_DNS_BOOTSTRAP_REQUIRED");

        // Tier 2 explicit IP-literal DoH succeeds cleanly.
        let result = parse_node_uris(&uris, &tier2_dns()).unwrap();
        assert_eq!(result.source_kind, ImportSourceKind::NodeUris);
        assert_eq!(result.diagnostics.accepted_proxies.len(), 4);
        assert_eq!(result.diagnostics.rejected_proxies.len(), 2);
        assert_eq!(
            result.diagnostics.rejected_proxies[0].code,
            "E_UNSUPPORTED_PROTOCOL"
        );
        assert_eq!(result.diagnostics.rejected_proxies[1].code, "E_INVALID_NODE");
        assert!(result.diagnostics.requires_bootstrap_dns);

        let proxies = result.sanitized_config["proxies"].as_array().unwrap();
        assert_eq!(proxies[0]["name"], "US-Reality");
        assert_eq!(proxies[0]["reality-opts"]["public-key"], TEST_REALITY_PBK);
        assert_eq!(proxies[0]["reality-opts"]["short-id"], TEST_REALITY_SID);
        assert_eq!(proxies[0]["flow"], "xtls-rprx-vision");

        assert_eq!(proxies[1]["name"], "WS-Node");
        assert_eq!(proxies[1]["network"], "ws");
        assert_eq!(proxies[1]["ws-opts"]["path"], "/tunnel/v2");
        assert_eq!(proxies[1]["ws-opts"]["headers"]["Host"], "ws.example.com");
        assert_eq!(proxies[1]["ws-opts"]["max-early-data"], 2048);
        assert_eq!(
            proxies[1]["ws-opts"]["early-data-header-name"],
            "Sec-WebSocket-Protocol"
        );

        assert_eq!(proxies[2]["name"], "Trojan-GRPC");
        assert_eq!(proxies[2]["type"], "trojan");
        assert_eq!(proxies[2]["sni"], "grpc.example.com");
        assert_eq!(proxies[2]["grpc-opts"]["grpc-service-name"], "tun-grpc");

        assert_eq!(proxies[3]["name"], "Trojan-WS");
        assert_eq!(proxies[3]["ws-opts"]["path"], "/tr-ws");

        // Passes root helper independent re-validation.
        let bytes = canonical_json_bytes(&result.sanitized_config).unwrap();
        validate_helper_config_payload(&bytes).unwrap();
    }

    #[test]
    fn rejects_http_and_https_subscription_urls_with_exact_0_7_error_code() {
        for sub in [
            "https://sub.example.com",
            "https://sub.example.com/api/v1/subscribe?token=topsecret",
            "http://sub.example.com/clash.yaml",
            "HTTPS://SUB.EXAMPLE.COM/nodes",
            // Even when mixed alongside a valid vless:// line, subscription URL MUST be rejected.
            &format!(
                "vless://{TEST_UUID_A}@203.0.113.10:443?security=tls&sni=edge.example.com#OK\nhttps://sub.example.com/list"
            ),
        ] {
            let err = parse_node_uris(sub, &tier2_dns()).unwrap_err();
            assert_eq!(err, ImportError::SubscriptionUnsupportedIn07);
            assert_eq!(err.code(), "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7");
            assert!(!err.to_string().contains("topsecret"));
        }
    }

    #[test]
    fn verge_one_shot_import_strips_dangerous_sections_and_extracts_whitelisted_entries() {
        let verge_yaml = format!(
            r#"
mode: rule
allow-lan: true
mixed-port: 7897
external-controller: 127.0.0.1:9097
secret: verge-api-secret
tun:
  enable: true
  stack: system
  auto-route: true
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - 223.5.5.5
proxy-providers:
  remote-sub:
    type: http
    url: https://sub.example.com/profile.yaml
rule-providers:
  reject:
    type: http
    url: https://rules.example.com/reject.yaml
rules:
  - DOMAIN-SUFFIX,claude.ai,Claude
  - MATCH,DIRECT
listeners:
  - name: protected-browser
    type: mixed
    listen: 127.0.0.1
    port: 7893
    proxy: Claude
    udp: false
proxies:
  - name: Verge-VLESS
    type: vless
    server: 203.0.113.30
    port: 443
    uuid: {TEST_UUID_A}
    tls: true
    servername: verge.example.com
    udp: true
    client-fingerprint: chrome
    reality-opts:
      public-key: {TEST_REALITY_PBK}
      short-id: {TEST_REALITY_SID}
  - name: Verge-Trojan
    type: trojan
    server: 198.51.100.31
    port: 443
    password: {TEST_TROJAN_PW}
    sni: verge-tr.example.com
    udp: true
  - name: Verge-SS
    type: ss
    server: 203.0.113.32
    port: 8388
    cipher: chacha20-ietf-poly1305
    password: ss-secret
proxy-groups:
  - name: Claude
    type: select
    proxies:
      - Claude-Fallback
      - Verge-VLESS
      - Verge-Trojan
      - Verge-SS
  - name: Claude-Fallback
    type: fallback
    proxies:
      - Verge-VLESS
      - Verge-Trojan
    url: https://www.gstatic.com/generate_204
    interval: 300
  - name: Auto-Test
    type: url-test
    proxies:
      - Verge-VLESS
      - Verge-Trojan
    url: https://www.gstatic.com/generate_204
    interval: 300
  - name: Main
    type: select
    proxies:
      - Verge-VLESS
      - DIRECT
  - name: GLOBAL
    type: select
    proxies:
      - DIRECT
      - Claude
"#
        );

        let result = parse_verge_one_shot_import(verge_yaml.as_bytes(), &tier1_dns()).unwrap();
        assert_eq!(result.source_kind, ImportSourceKind::VergeOneShot);
        assert_eq!(result.entry_group, "Claude");

        // Dangerous Verge top-level sections stripped & recorded
        for field in [
            "tun",
            "rules",
            "external-controller",
            "proxy-providers",
            "rule-providers",
            "dns",
            "secret",
            "allow-lan",
        ] {
            assert!(
                result.diagnostics.stripped_fields.iter().any(|f| f == field),
                "expected stripped_fields to contain {field}"
            );
        }

        // Only whitelisted VLESS/Trojan nodes survived with udp forced to false
        let proxies = result.sanitized_config["proxies"].as_array().unwrap();
        assert_eq!(proxies.len(), 2);
        assert_eq!(proxies[0]["udp"], Value::Bool(false));
        assert_eq!(proxies[1]["udp"], Value::Bool(false));

        // Sanitized output has safe closed-world defaults
        assert_eq!(result.sanitized_config["mode"], "global");
        assert_eq!(result.sanitized_config["tun"]["enable"], Value::Bool(false));
        assert_eq!(result.sanitized_config["rules"], Value::Array(vec![]));
        assert!(result.sanitized_config.get("external-controller").is_none());
        assert!(result.sanitized_config.get("proxy-providers").is_none());
        assert!(result.sanitized_config.get("rule-providers").is_none());
        assert_eq!(result.sanitized_config["listeners"][0]["port"], 17893);
        assert_eq!(result.sanitized_config["listeners"][0]["proxy"], "Claude");

        // Passes root helper independent validation
        let bytes = canonical_json_bytes(&result.sanitized_config).unwrap();
        let validated = validate_helper_config_payload(&bytes).unwrap();
        assert_eq!(validated.entry_group, "Claude");
    }

    // -----------------------------------------------------------------------
    // 3. PreviewStore: Max 2 Cap, 120s Monotonic TTL, One-Time Token,
    //    Digest Verification, Redaction, Zeroization
    // -----------------------------------------------------------------------

    #[test]
    fn preview_store_enforces_ttl_cap_one_time_token_redaction_and_zeroing() {
        let clock = Arc::new(VirtualClock::from_secs(1_000));
        let mut store = PreviewStore::new(clock.clone());

        let uri1 = format!(
            "vless://{TEST_UUID_A}@203.0.113.10:443?security=reality&sni=edge.example.com&fp=chrome&pbk={TEST_REALITY_PBK}&sid={TEST_REALITY_SID}#Node-1"
        );
        let uri2 = format!(
            "trojan://{TEST_TROJAN_PW}@198.51.100.20:443?sni=tr.example.com#Node-2"
        );
        let uri3 = format!(
            "vless://{TEST_UUID_B}@203.0.113.11:443?security=tls&sni=edge2.example.com#Node-3"
        );

        let imp1 = parse_node_uris(&uri1, &tier1_dns()).unwrap();
        let imp2 = parse_node_uris(&uri2, &tier1_dns()).unwrap();
        let imp3 = parse_node_uris(&uri3, &tier1_dns()).unwrap();

        let sum1 = store.insert(imp1).unwrap();
        assert_eq!(sum1.preview_token.len(), 64);
        assert_eq!(sum1.ttl_secs, 120);
        assert_eq!(sum1.expires_at_ns, (1_000 + 120) * NS_PER_SEC);
        assert_eq!(store.active_count(), 1);

        // Redacted summary MUST NEVER expose uuid, password, or reality-opts secrets!
        let sum1_json = serde_json::to_string(&sum1).unwrap();
        assert!(!sum1_json.contains(TEST_UUID_A));
        assert!(!sum1_json.contains(TEST_REALITY_PBK));
        assert!(!sum1_json.contains(TEST_REALITY_SID));
        assert_eq!(sum1.proxies[0].has_reality, true);
        assert_eq!(sum1.proxies[0].server_hint, "203.0.113.10:443");

        clock.advance_secs(10);
        let sum2 = store.insert(imp2).unwrap();
        assert_ne!(sum1.preview_token, sum2.preview_token);
        assert_eq!(store.active_count(), 2);
        let sum2_json = serde_json::to_string(&sum2).unwrap();
        assert!(!sum2_json.contains(TEST_TROJAN_PW));

        // Inserting a 3rd preview MUST evict the oldest (sum1) so store holds at most 2.
        clock.advance_secs(10);
        let sum3 = store.insert(imp3).unwrap();
        assert_eq!(store.active_count(), 2);
        assert_eq!(
            store
                .consume(&sum1.preview_token, &sum1.config_digest_v2)
                .unwrap_err(),
            ImportError::PreviewExpired
        );

        // Digest mismatch is rejected without leaking secrets.
        assert_eq!(
            store
                .consume(&sum2.preview_token, &"0".repeat(64))
                .unwrap_err(),
            ImportError::DigestMismatch
        );

        // Valid one-time consume succeeds at t = 1_129.999999999s (strictly < 1_130s expiry for sum2).
        clock.set_ns((1_010 + 120) * NS_PER_SEC - 1);
        let consumed2 = store
            .consume(&sum2.preview_token, &sum2.config_digest_v2)
            .unwrap();
        assert_eq!(consumed2.config_digest_v2, sum2.config_digest_v2);
        assert!(format!("{consumed2:?}").contains("[REDACTED]"));
        assert!(!format!("{consumed2:?}").contains(TEST_TROJAN_PW));
        validate_helper_config_payload(consumed2.config_json_bytes()).unwrap();

        // Reusing the one-time token MUST fail closed with PreviewExpired!
        assert_eq!(
            store
                .consume(&sum2.preview_token, &sum2.config_digest_v2)
                .unwrap_err(),
            ImportError::PreviewExpired
        );

        // Exact 120s TTL boundary for sum3 (created at t=1_020s, expires at t=1_140s exact).
        clock.set_ns((1_020 + 120) * NS_PER_SEC);
        assert_eq!(
            store
                .consume(&sum3.preview_token, &sum3.config_digest_v2)
                .unwrap_err(),
            ImportError::PreviewExpired
        );
        assert_eq!(store.active_count(), 0);
    }

    #[test]
    fn zeroizing_bytes_scrubs_buffer_on_zeroize() {
        let mut buf = ZeroizingBytes::new(b"secret-payload-bytes".to_vec());
        assert_eq!(format!("{buf:?}"), "[REDACTED]");
        assert_eq!(buf.as_slice(), b"secret-payload-bytes");
        buf.zeroize();
        assert!(buf.as_slice().is_empty());
    }

    #[test]
    fn direct_budgeted_canonical_seed_rejects_tags_duplicates_merges_and_non_string_keys() {
        let budget = ParseBudget::builtin_import();

        // Direct tag rejection through `visit_enum` (independent of pre-scanner).
        let mut tracker = BudgetTracker::new(&budget);
        let de = serde_yaml::Deserializer::from_slice(b"k: !secret_tag val\n");
        let res = BudgetedCanonicalSeed::new(&mut tracker).deserialize(de);
        assert!(res.is_err());
        assert_eq!(
            tracker.take_error(),
            Some(ImportError::CustomTagForbidden {
                tag: "!secret_tag".into()
            })
        );

        // Direct duplicate key rejection at nested level.
        let mut tracker2 = BudgetTracker::new(&budget);
        let de2 = serde_yaml::Deserializer::from_slice(b"outer:\n  dup: 1\n  dup: 2\n");
        let res2 = BudgetedCanonicalSeed::new(&mut tracker2).deserialize(de2);
        assert!(res2.is_err());
        assert_eq!(
            tracker2.take_error(),
            Some(ImportError::DuplicateKey { key: "dup".into() })
        );

        // Direct non-string boolean key rejection via `deserialize_any`.
        let mut tracker3 = BudgetTracker::new(&budget);
        let de3 = serde_yaml::Deserializer::from_slice(b"true: coerced_never\n");
        let res3 = BudgetedCanonicalSeed::new(&mut tracker3).deserialize(de3);
        assert!(res3.is_err());
        assert!(matches!(
            tracker3.take_error(),
            Some(ImportError::NonStringKey { .. })
        ));

        // Direct canonical key sorting & array order preservation.
        let mut tracker4 = BudgetTracker::new(&budget);
        let de4 =
            serde_yaml::Deserializer::from_slice(b"z: [3, 1, 2]\na:\n  y: 1\n  x: 2\n");
        let val = BudgetedCanonicalSeed::new(&mut tracker4)
            .deserialize(de4)
            .unwrap();
        let top_keys: Vec<&String> = val.as_object().unwrap().keys().collect();
        assert_eq!(top_keys, vec!["a", "z"]);
        let nested_keys: Vec<&String> = val["a"].as_object().unwrap().keys().collect();
        assert_eq!(nested_keys, vec!["x", "y"]);
        assert_eq!(val["z"], serde_json::json!([3, 1, 2]));
    }

    #[test]
    fn uri_parser_handles_ipv6_cjk_percent_decoding_dot_dns_and_rejects_unsafe_uris() {
        // IPv6 global literal + percent-encoded CJK fragment + Tier 2 DoT bootstrap DNS
        let ipv6_uri = format!(
            "vless://{TEST_UUID_A}@[2606:4700:4700::1111]:443?security=tls&sni=v6.example.com#%E6%97%A5%E6%9C%AC-01"
        );
        let dot_dns = BootstrapDnsChoice::explicit(["tls://1.1.1.1:853"]);
        let res = parse_node_uris(&ipv6_uri, &dot_dns).unwrap();
        assert_eq!(res.diagnostics.accepted_proxies[0].name, "日本-01");
        assert_eq!(
            res.diagnostics.accepted_proxies[0].server_hint.as_deref(),
            Some("[2606:4700:4700::1111]:443")
        );

        // Unsafe Tier 2 bootstrap DNS values MUST be rejected with E_DNS_BOOTSTRAP_REQUIRED
        for bad_dns in [
            BootstrapDnsChoice::explicit(["system"]),
            BootstrapDnsChoice::explicit(["1.1.1.1"]),
            BootstrapDnsChoice::explicit(["https://dns.google/dns-query"]),
            BootstrapDnsChoice::explicit(["https://127.0.0.1/dns-query"]),
            BootstrapDnsChoice::explicit(Vec::<String>::new()),
        ] {
            let err = parse_node_uris(&ipv6_uri, &bad_dns).unwrap_err();
            assert_eq!(err.code(), "E_DNS_BOOTSTRAP_REQUIRED");
        }

        // Plaintext VLESS (security=none), loopback server, and Trojan reality MUST be rejected
        let bad_uris = format!(
            "\
vless://{TEST_UUID_A}@203.0.113.10:443?security=none#Plain-VLESS
vless://{TEST_UUID_A}@127.0.0.1:443?security=tls&sni=local.example.com#Loopback-VLESS
trojan://{TEST_TROJAN_PW}@198.51.100.20:443?security=reality&sni=bad.example.com#Trojan-Reality
"
        );
        let err = parse_node_uris(&bad_uris, &tier1_dns()).unwrap_err();
        assert!(matches!(err, ImportError::NoValidNodes { .. }));
    }

    #[test]
    fn custom_yaml_backend_trait_enables_drop_in_m2b_swap() {
        struct StubBackend(Value);
        impl YamlBackend for StubBackend {
            fn parse_yaml_to_canonical(
                &self,
                _bytes: &[u8],
                _budget: &ParseBudget,
            ) -> Result<Value, ImportError> {
                Ok(self.0.clone())
            }
        }

        let stub = StubBackend(serde_json::json!({
            "proxies": [{
                "name": "Stub-Node",
                "type": "trojan",
                "server": "198.51.100.55",
                "port": 443,
                "password": TEST_TROJAN_PW,
                "sni": "stub.example.com"
            }]
        }));

        // Proxies-only YAML synthesizes a clean default select group.
        let res = parse_local_yaml_import_with_backend(&stub, b"ignored", &tier1_dns()).unwrap();
        assert_eq!(res.entry_group, "Proxy");
        assert_eq!(res.diagnostics.accepted_proxies.len(), 1);
        assert_eq!(res.diagnostics.accepted_groups.len(), 1);
    }

    #[test]
    fn preview_store_fails_closed_on_clock_rollback_and_purges_expired() {
        let clock = Arc::new(VirtualClock::from_secs(5_000));
        let mut store = PreviewStore::new(clock.clone());
        let uri = format!(
            "trojan://{TEST_TROJAN_PW}@198.51.100.20:443?sni=tr.example.com#Node-Clock"
        );
        let imp = parse_node_uris(&uri, &tier1_dns()).unwrap();
        let sum = store.insert(imp).unwrap();
        assert_eq!(store.len(), 1);

        // Simulated backward clock anomaly must fail closed and purge entry.
        clock.set_secs(4_999);
        assert_eq!(store.purge_expired(), 1);
        assert!(store.is_empty());
        assert_eq!(
            store
                .consume(&sum.preview_token, &sum.config_digest_v2)
                .unwrap_err(),
            ImportError::PreviewExpired
        );
    }

    #[test]
    fn review69_utf8_subscription_check_and_yaml_prescan_security_regressions() {
        // 1. Review 69 P0: multi-byte CJK UTF-8 strings MUST NOT panic on slice boundary!
        assert!(!is_http_subscription_url("中文节点订阅测试"));
        assert!(!is_http_subscription_url("🔥🚀✨"));
        assert!(is_http_subscription_url("HTTP://sub.example.com/clash.yaml"));
        assert!(is_http_subscription_url("https://sub.example.com/clash.yaml"));

        // 2. Interior UTF-8 BOM and Unicode line separators rejected by prescan.
        let interior_bom = format!("proxies:\u{FEFF}\n  - name: a\n");
        assert!(prescan_yaml(interior_bom.as_bytes(), &ParseBudget::default()).is_err());
        for sep in ["\u{0085}", "\u{2028}", "\u{2029}"] {
            let bad = format!("proxies:{sep}  - name: a\n");
            assert!(prescan_yaml(bad.as_bytes(), &ParseBudget::default()).is_err());
        }

        // 3. Mid-line quote inside plain scalar cannot desync prescan to hide a tag!
        let mid_quote_smuggle = "note: it's a trap\nsecret: !!binary aGVsbG8=\n";
        assert!(matches!(
            prescan_yaml(mid_quote_smuggle.as_bytes(), &ParseBudget::default()),
            Err(ImportError::CustomTagForbidden { .. })
        ));

        // 4. Block scalar under sequence-entry mapping key (`- k: |1`) properly closes before next key!
        let seq_block_smuggle = "- k: |\n    line\n  evil: !!binary aGVsbG8=\n";
        assert!(matches!(
            prescan_yaml(seq_block_smuggle.as_bytes(), &ParseBudget::default()),
            Err(ImportError::CustomTagForbidden { .. })
        ));

        // 5. JSON flow key closed before newline followed by `:!!binary` rejected!
        let json_eol_tag = "{\"a\"\n:!!binary aGVsbG8=}\n";
        assert!(matches!(
            prescan_yaml(json_eol_tag.as_bytes(), &ParseBudget::default()),
            Err(ImportError::CustomTagForbidden { .. })
        ));

        // 6. Nested anchor shadowing Billion Laughs rejected!
        let nested_laughs = "\
a0: &a0 [1, 2, 3, 4]
a1: &a1
  inner: &inner [*a0, *a0, *a0, *a0]
  more: [*inner, *inner, *inner, *inner]
a2: &a2 [*a1, *a1, *a1, *a1]
a3: &a3 [*a2, *a2, *a2, *a2]
a4: &a4 [*a3, *a3, *a3, *a3]
a5: [*a4, *a4, *a4, *a4]
";
        assert!(matches!(
            prescan_yaml(nested_laughs.as_bytes(), &ParseBudget::default()),
            Err(ImportError::AliasBombDetected { .. })
        ));

        // 7. Conflicting URI parameter aliases rejected strictly.
        let conflict_uri = format!(
            "vless://{TEST_UUID_A}@198.51.100.10:443?security=tls&sni=a.example.com&type=grpc&serviceName=a&grpc-service-name=b#Conflict"
        );
        assert!(parse_node_uris(&conflict_uri, &tier1_dns()).is_err());

        // 8. Cross-transport parameter (`path` on `type=tcp`) and `spx` on non-Reality rejected.
        let cross_transport = format!(
            "vless://{TEST_UUID_A}@198.51.100.10:443?security=tls&sni=a.example.com&type=tcp&path=/ws#Cross"
        );
        assert!(parse_node_uris(&cross_transport, &tier1_dns()).is_err());
        let spx_on_tls = format!(
            "vless://{TEST_UUID_A}@198.51.100.10:443?security=tls&sni=a.example.com&spx=/x#SpxTls"
        );
        assert!(parse_node_uris(&spx_on_tls, &tier1_dns()).is_err());
    }
}

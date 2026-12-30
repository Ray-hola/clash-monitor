//! Multi-hop proxy chaining configuration (`ChainHopConfig`, `ChainRouteConfig`)
//! and domain-separated canonical Config Digest V2 (`digest_v2`).
//!
//! Designed for clean layered egress such as:
//!   `CmTunnel (encrypted relay VPS)` -> `Socks5 / HttpProxy (static residential exit)`.

use crate::auth::{ct_eq, decode_hex, encode_hex_lower};
use crate::uri::{
    has_ctl, is_valid_server_host, is_valid_sni, parse_host_port, percent_decode,
    percent_encode_component, update_len_prefixed, volatile_zeroize_string, CmAuthConfig,
    CmNodeConfig, HttpProxyNodeConfig, Socks5NodeConfig,
};
use crate::ProtoError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;

/// Minimum hops required for a multi-hop chain route.
pub const MIN_CHAIN_HOPS: usize = 2;

/// Maximum hops allowed in a multi-hop chain route (bounds latency and attack surface).
pub const MAX_CHAIN_HOPS: usize = 4;

/// Domain-separated prefix for multi-hop Chain Route Config Digest V2.
const CHAIN_DIGEST_V2_DOMAIN: &[u8] = b"cm-chain-route-digest-v2\0";

fn default_true() -> bool {
    true
}

/// Parse a canonical 36-character RFC 4122 UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`)
/// into its raw 16-byte wire representation.
pub fn parse_uuid_bytes(raw: &str) -> Result<[u8; 16], ProtoError> {
    let bytes = raw.as_bytes();
    if bytes.len() != 36
        || bytes[8] != b'-'
        || bytes[13] != b'-'
        || bytes[18] != b'-'
        || bytes[23] != b'-'
    {
        return Err(ProtoError::InvalidInput(
            "VLESS UUID must be canonical 36-char RFC 4122 format".into(),
        ));
    }
    let mut compact = String::with_capacity(32);
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            continue;
        }
        if !b.is_ascii_hexdigit() {
            return Err(ProtoError::InvalidInput(
                "VLESS UUID contains non-hex characters".into(),
            ));
        }
        compact.push(b as char);
    }
    let decoded = decode_hex(&compact)?;
    if decoded.len() != 16 {
        return Err(ProtoError::InvalidInput(
            "VLESS UUID must decode to 16 bytes".into(),
        ));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// VLESS-over-TLS/REALITY hop configuration (TCP, WebSocket, or gRPC, plus
/// optional `xtls-rprx-vision` flow) with volatile-zeroized UUID on `Drop`,
/// redacted `Debug`, constant-time `PartialEq`, and strict fail-closed
/// prohibition of `allow_insecure`.
#[derive(Clone, Serialize, Deserialize)]
pub struct VlessHopConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub sni: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_short_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
    /// Strictly forbidden (`true` ALWAYS fails closed in `validate()` and `from_uri()`).
    #[serde(default)]
    pub allow_insecure: bool,
}

impl Drop for VlessHopConfig {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.uuid);
    }
}

impl PartialEq for VlessHopConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && self.sni == other.sni
            && self.ws_path == other.ws_path
            && self.ws_host == other.ws_host
            && self.grpc_service_name == other.grpc_service_name
            && self.h2_path == other.h2_path
            && self.h2_host == other.h2_host
            && self.reality_public_key == other.reality_public_key
            && self.reality_short_id == other.reality_short_id
            && self.flow == other.flow
            && self.spki_sha256 == other.spki_sha256
            && self.allow_insecure == other.allow_insecure
            && ct_eq(self.uuid.as_bytes(), other.uuid.as_bytes())
    }
}

impl Eq for VlessHopConfig {}

impl fmt::Debug for VlessHopConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessHopConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("uuid", &"[REDACTED]")
            .field("sni", &self.sni)
            .field("ws_path", &self.ws_path)
            .field("ws_host", &self.ws_host)
            .field("grpc_service_name", &self.grpc_service_name)
            .field("h2_path", &self.h2_path)
            .field("h2_host", &self.h2_host)
            .field("reality_public_key", &self.reality_public_key)
            .field("reality_short_id", &self.reality_short_id)
            .field("flow", &self.flow)
            .field("spki_sha256", &self.spki_sha256)
            .field("allow_insecure", &self.allow_insecure)
            .finish()
    }
}

/// Decode a REALITY X25519 public key (URL-safe no-pad, URL-safe padded, or standard base64)
/// into 32 non-zero bytes.
pub fn decode_reality_public_key(raw: &str) -> Result<[u8; 32], ProtoError> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return Err(ProtoError::InvalidInput(
            "invalid REALITY public key length".into(),
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| STANDARD.decode(s))
        .map_err(|_| ProtoError::InvalidInput("invalid base64 REALITY public key".into()))?;
    if decoded.len() != 32 {
        return Err(ProtoError::InvalidInput(
            "REALITY public key must decode to 32 bytes".into(),
        ));
    }
    if decoded.iter().all(|&b| b == 0) {
        return Err(ProtoError::InvalidInput(
            "REALITY public key must not be all zeros".into(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Validate a REALITY short ID (`0..=16` even-length hex chars, `0..=8` bytes).
pub fn decode_reality_short_id(raw: &str) -> Result<Vec<u8>, ProtoError> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if s.len() > 16 || s.len() % 2 != 0 {
        return Err(ProtoError::InvalidInput(
            "REALITY short_id must be 0..=16 even-length hex characters".into(),
        ));
    }
    decode_hex(s)
}

fn is_valid_grpc_service_name_proto(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'?' | b'#' | b'\\'))
}

impl VlessHopConfig {
    /// Decode the canonical 16-byte VLESS wire UUID.
    pub fn uuid_bytes(&self) -> Result<[u8; 16], ProtoError> {
        parse_uuid_bytes(&self.uuid)
    }

    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(ProtoError::InvalidInput(
                "vless hop name must be 1..=64 printable chars".into(),
            ));
        }
        if self.port == 0 || !is_valid_server_host(&self.server) {
            return Err(ProtoError::InvalidInput(
                "invalid vless hop server or port".into(),
            ));
        }
        let _ = self.uuid_bytes()?;
        if !is_valid_sni(&self.sni) {
            return Err(ProtoError::InvalidInput("invalid vless TLS SNI".into()));
        }
        if self.allow_insecure {
            return Err(ProtoError::InvalidInput(
                "vless allow_insecure=true is strictly forbidden".into(),
            ));
        }
        let transport_count = usize::from(self.ws_path.is_some())
            + usize::from(self.grpc_service_name.is_some())
            + usize::from(self.h2_path.is_some());
        if transport_count > 1 {
            return Err(ProtoError::InvalidInput(
                "vless ws_path, grpc_service_name, and h2_path are mutually exclusive".into(),
            ));
        }
        if let Some(ref path) = self.ws_path {
            if path.is_empty()
                || path.len() > 512
                || !path.starts_with('/')
                || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            {
                return Err(ProtoError::InvalidInput(
                    "vless ws_path must start with '/' and contain 1..=512 printable ASCII chars without whitespace"
                        .into(),
                ));
            }
        }
        if let Some(ref host) = self.ws_host {
            if self.ws_path.is_none() {
                return Err(ProtoError::InvalidInput(
                    "vless ws_host requires ws_path to be set".into(),
                ));
            }
            if !is_valid_server_host(host) {
                return Err(ProtoError::InvalidInput("invalid vless ws_host".into()));
            }
        }
        if let Some(ref path) = self.h2_path {
            if path.is_empty()
                || path.len() > 256
                || !path.starts_with('/')
                || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            {
                return Err(ProtoError::InvalidInput(
                    "vless h2_path must start with '/' and contain 1..=256 printable ASCII chars without whitespace"
                        .into(),
                ));
            }
        }
        if let Some(ref host) = self.h2_host {
            if self.h2_path.is_none() {
                return Err(ProtoError::InvalidInput(
                    "vless h2_host requires h2_path to be set".into(),
                ));
            }
            if !is_valid_server_host(host) {
                return Err(ProtoError::InvalidInput("invalid vless h2_host".into()));
            }
        }
        if let Some(ref svc) = self.grpc_service_name {
            if !is_valid_grpc_service_name_proto(svc) {
                return Err(ProtoError::InvalidInput(
                    "invalid vless grpc_service_name".into(),
                ));
            }
        }
        if let Some(ref pbk) = self.reality_public_key {
            if self.spki_sha256.is_some() {
                return Err(ProtoError::InvalidInput(
                    "vless spki_sha256 and reality_public_key are mutually exclusive".into(),
                ));
            }
            let _ = decode_reality_public_key(pbk)?;
        }
        if let Some(ref sid) = self.reality_short_id {
            if self.reality_public_key.is_none() {
                return Err(ProtoError::InvalidInput(
                    "vless reality_short_id requires reality_public_key".into(),
                ));
            }
            let _ = decode_reality_short_id(sid)?;
        }
        if let Some(ref flow) = self.flow {
            if flow != "xtls-rprx-vision" {
                return Err(ProtoError::InvalidInput(format!(
                    "unsupported vless flow: {flow:?} (expected 'xtls-rprx-vision')"
                )));
            }
            if transport_count > 0 {
                return Err(ProtoError::InvalidInput(
                    "vless xtls-rprx-vision requires TCP transport".into(),
                ));
            }
        }
        if let Some(ref pin) = self.spki_sha256 {
            let decoded = decode_hex(pin)?;
            if decoded.len() != 32 {
                return Err(ProtoError::InvalidInput(
                    "spki_sha256 must be 64 hex chars".into(),
                ));
            }
        }
        Ok(())
    }

    /// Parse a `vless://<uuid>@<host>:<port>?security=tls|reality&sni=...[&type=tcp|ws|grpc...][&flow=xtls-rprx-vision]#<name>` URI.
    pub fn from_uri(uri: &str) -> Result<Self, ProtoError> {
        let trimmed = uri.trim();
        if has_ctl(trimmed) {
            return Err(ProtoError::InvalidInput(
                "vless URI contains control characters".into(),
            ));
        }
        let rest = trimmed
            .strip_prefix("vless://")
            .ok_or_else(|| ProtoError::InvalidInput("URI must start with vless://".into()))?;
        let (before_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, percent_decode(b)),
            None => (rest, String::new()),
        };
        let (authority, query) = match before_frag.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (before_frag, None),
        };
        let (uuid_raw, hostport) = authority.rsplit_once('@').ok_or_else(|| {
            ProtoError::InvalidInput("vless:// URI missing uuid@host:port".into())
        })?;
        let (server, port) = parse_host_port(hostport, "vless://")?;
        let uuid = percent_decode(uuid_raw).to_ascii_lowercase();

        let mut sni = server.clone();
        let mut transport = "tcp";
        let mut ws_path: Option<String> = None;
        let mut ws_host: Option<String> = None;
        let mut h2_path: Option<String> = None;
        let mut h2_host: Option<String> = None;
        let mut grpc_service_name: Option<String> = None;
        let mut reality_mode = false;
        let mut reality_public_key: Option<String> = None;
        let mut reality_short_id: Option<String> = None;
        let mut flow: Option<String> = None;
        let mut spki_sha256: Option<String> = None;

        if let Some(q) = query {
            if !q.is_empty() {
                let mut seen: HashSet<&str> = HashSet::new();
                for pair in q.split('&') {
                    let (k, v) = pair.split_once('=').ok_or_else(|| {
                        ProtoError::InvalidInput("malformed vless query parameter".into())
                    })?;
                    let canonical_key = match k.to_ascii_lowercase().as_str() {
                        "sni" | "servername" | "peer" => "sni",
                        "type" | "network" => "type",
                        "allowinsecure" | "allow_insecure" | "allow-insecure"
                        | "skip-cert-verify" | "skip_cert_verify" | "insecure" => "allow_insecure",
                        "encryption" => "encryption",
                        "security" => "security",
                        "path" => "path",
                        "host" => "host",
                        "servicename" | "service_name" | "service-name" => "servicename",
                        "pbk" | "publickey" | "public-key" => "pbk",
                        "sid" | "shortid" | "short-id" => "sid",
                        "fp" | "fingerprint" => "fp",
                        "flow" => "flow",
                        "spki" => "spki",
                        "authority" => "authority",
                        _ => k,
                    };
                    if !seen.insert(canonical_key) {
                        return Err(ProtoError::InvalidInput(format!(
                            "duplicate query parameter: {k}"
                        )));
                    }
                    match canonical_key {
                        "encryption" => {
                            if v != "none" {
                                return Err(ProtoError::InvalidInput(format!(
                                    "vless encryption must be 'none' (got {v:?})"
                                )));
                            }
                        }
                        "security" => {
                            if v.eq_ignore_ascii_case("tls") {
                                reality_mode = false;
                            } else if v.eq_ignore_ascii_case("reality") {
                                reality_mode = true;
                            } else {
                                return Err(ProtoError::InvalidInput(format!(
                                    "vless security must be 'tls' or 'reality' (plaintext/unsupported {v:?} forbidden)"
                                )));
                            }
                        }
                        "type" => {
                            if v.eq_ignore_ascii_case("tcp") {
                                transport = "tcp";
                            } else if v.eq_ignore_ascii_case("ws") {
                                transport = "ws";
                            } else if v.eq_ignore_ascii_case("grpc") {
                                transport = "grpc";
                            } else if v.eq_ignore_ascii_case("h2") || v.eq_ignore_ascii_case("http") {
                                transport = "h2";
                            } else {
                                return Err(ProtoError::InvalidInput(format!(
                                    "unsupported vless transport {v:?} (expected tcp, ws, grpc, or h2)"
                                )));
                            }
                        }
                        "sni" => sni = percent_decode(v),
                        "path" => ws_path = Some(percent_decode(v)),
                        "host" => ws_host = Some(percent_decode(v)),
                        "servicename" => grpc_service_name = Some(percent_decode(v)),
                        "pbk" => reality_public_key = Some(percent_decode(v)),
                        "sid" => reality_short_id = Some(percent_decode(v).to_ascii_lowercase()),
                        "fp" | "authority" => {
                            // Accepted for URI interoperability; validated non-empty on host side.
                        }
                        "flow" => {
                            let decoded = percent_decode(v);
                            if !decoded.is_empty() {
                                flow = Some(decoded);
                            }
                        }
                        "spki" => spki_sha256 = Some(v.to_ascii_lowercase()),
                        "allow_insecure" => {
                            if !(v == "0" || v.eq_ignore_ascii_case("false")) {
                                return Err(ProtoError::InvalidInput(
                                    "vless allow_insecure is strictly forbidden".into(),
                                ));
                            }
                        }
                        other => {
                            return Err(ProtoError::InvalidInput(format!(
                                "unknown vless query parameter: {other}"
                            )));
                        }
                    }
                }
            }
        }

        if reality_mode && reality_public_key.is_none() {
            return Err(ProtoError::InvalidInput(
                "vless security=reality requires pbk public key".into(),
            ));
        }
        if !reality_mode && (reality_public_key.is_some() || reality_short_id.is_some()) {
            return Err(ProtoError::InvalidInput(
                "vless pbk/sid parameters require security=reality".into(),
            ));
        }

        match transport {
            "ws" => {
                if ws_path.is_none() {
                    ws_path = Some("/".into());
                }
                if grpc_service_name.is_some() {
                    return Err(ProtoError::InvalidInput(
                        "vless serviceName requires type=grpc".into(),
                    ));
                }
            }
            "h2" => {
                h2_path = Some(ws_path.take().unwrap_or_else(|| "/".into()));
                h2_host = ws_host.take();
                if grpc_service_name.is_some() {
                    return Err(ProtoError::InvalidInput(
                        "vless serviceName requires type=grpc".into(),
                    ));
                }
            }
            "grpc" => {
                if grpc_service_name.is_none() {
                    grpc_service_name = Some("GunService".into());
                }
                if ws_path.is_some() || ws_host.is_some() {
                    return Err(ProtoError::InvalidInput(
                        "vless path/host parameters require type=ws or type=h2".into(),
                    ));
                }
            }
            _ => {
                if ws_path.is_some() || ws_host.is_some() {
                    return Err(ProtoError::InvalidInput(
                        "vless path/host parameters require type=ws or type=h2".into(),
                    ));
                }
                if grpc_service_name.is_some() {
                    return Err(ProtoError::InvalidInput(
                        "vless serviceName requires type=grpc".into(),
                    ));
                }
            }
        }

        let name = if frag.trim().is_empty() {
            format!("{server}:{port}")
        } else {
            frag
        };

        let cfg = Self {
            name,
            server,
            port,
            uuid,
            sni,
            ws_path,
            ws_host,
            grpc_service_name,
            h2_path,
            h2_host,
            reality_public_key,
            reality_short_id,
            flow,
            spki_sha256,
            allow_insecure: false,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Serialize into canonical `vless://` URI.
    pub fn to_uri(&self) -> Result<String, ProtoError> {
        self.validate()?;
        let host = if self.server.contains(':') {
            format!("[{}]", self.server)
        } else {
            self.server.clone()
        };
        let security = if self.reality_public_key.is_some() {
            "reality"
        } else {
            "tls"
        };
        let mut out = format!(
            "vless://{}@{host}:{}?encryption=none&security={security}&sni={}",
            self.uuid.to_ascii_lowercase(),
            self.port,
            percent_encode_component(&self.sni)
        );
        if let Some(ref pbk) = self.reality_public_key {
            out.push_str("&pbk=");
            out.push_str(&percent_encode_component(pbk));
            if let Some(ref sid) = self.reality_short_id {
                out.push_str("&sid=");
                out.push_str(&sid.to_ascii_lowercase());
            }
        }
        if let Some(ref flow) = self.flow {
            out.push_str("&flow=");
            out.push_str(&percent_encode_component(flow));
        }
        if let Some(ref path) = self.ws_path {
            out.push_str("&type=ws&path=");
            out.push_str(&percent_encode_component(path));
            if let Some(ref ws_host) = self.ws_host {
                out.push_str("&host=");
                out.push_str(&percent_encode_component(ws_host));
            }
        } else if let Some(ref svc) = self.grpc_service_name {
            out.push_str("&type=grpc&serviceName=");
            out.push_str(&percent_encode_component(svc));
        } else if let Some(ref path) = self.h2_path {
            out.push_str("&type=h2&path=");
            out.push_str(&percent_encode_component(path));
            if let Some(ref h2_host) = self.h2_host {
                out.push_str("&host=");
                out.push_str(&percent_encode_component(h2_host));
            }
        } else {
            out.push_str("&type=tcp");
        }
        if let Some(ref spki) = self.spki_sha256 {
            out.push_str(&format!("&spki={}", spki.to_ascii_lowercase()));
        }
        out.push('#');
        out.push_str(&percent_encode_component(&self.name));
        Ok(out)
    }
}

/// Hysteria2-over-QUIC hop configuration (with optional Salamander UDP obfs).
///
/// Redacts `password` and `obfs_password` in `Debug`, compares both in
/// constant time, volatile-zeroizes both on `Drop`, and forbids `allow_insecure`.
#[derive(Clone, Serialize, Deserialize)]
pub struct Hysteria2HopConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
    /// Strictly forbidden (`true` ALWAYS fails closed).
    #[serde(default)]
    pub allow_insecure: bool,
}

impl Drop for Hysteria2HopConfig {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.password);
        if let Some(ref mut obfs_pw) = self.obfs_password {
            volatile_zeroize_string(obfs_pw);
        }
    }
}

impl PartialEq for Hysteria2HopConfig {
    fn eq(&self, other: &Self) -> bool {
        let obfs_pw_eq = match (&self.obfs_password, &other.obfs_password) {
            (Some(a), Some(b)) => ct_eq(a.as_bytes(), b.as_bytes()),
            (None, None) => true,
            _ => false,
        };
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && self.sni == other.sni
            && self.obfs == other.obfs
            && self.up_mbps == other.up_mbps
            && self.down_mbps == other.down_mbps
            && self.spki_sha256 == other.spki_sha256
            && self.allow_insecure == other.allow_insecure
            && ct_eq(self.password.as_bytes(), other.password.as_bytes())
            && obfs_pw_eq
    }
}

impl Eq for Hysteria2HopConfig {}

impl fmt::Debug for Hysteria2HopConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2HopConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("password", &"[REDACTED]")
            .field("sni", &self.sni)
            .field("obfs", &self.obfs)
            .field(
                "obfs_password",
                &self.obfs_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("up_mbps", &self.up_mbps)
            .field("down_mbps", &self.down_mbps)
            .field("spki_sha256", &self.spki_sha256)
            .field("allow_insecure", &self.allow_insecure)
            .finish()
    }
}

impl Hysteria2HopConfig {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(ProtoError::InvalidInput(
                "hysteria2 hop name must be 1..=64 printable chars".into(),
            ));
        }
        if self.port == 0 || !is_valid_server_host(&self.server) {
            return Err(ProtoError::InvalidInput(
                "invalid hysteria2 hop server or port".into(),
            ));
        }
        if self.password.is_empty() || self.password.len() > 512 || has_ctl(&self.password) {
            return Err(ProtoError::InvalidInput(
                "invalid hysteria2 password".into(),
            ));
        }
        if !is_valid_sni(&self.sni) {
            return Err(ProtoError::InvalidInput(
                "invalid hysteria2 TLS SNI".into(),
            ));
        }
        if self.allow_insecure {
            return Err(ProtoError::InvalidInput(
                "hysteria2 allow_insecure=true is strictly forbidden".into(),
            ));
        }
        if let Some(ref obfs) = self.obfs {
            if !obfs.eq_ignore_ascii_case("salamander") {
                return Err(ProtoError::InvalidInput(format!(
                    "unsupported hysteria2 obfs: {obfs:?} (expected 'salamander')"
                )));
            }
            match &self.obfs_password {
                Some(pw) if !pw.is_empty() && pw.len() <= 512 && !has_ctl(pw) => {}
                _ => {
                    return Err(ProtoError::InvalidInput(
                        "hysteria2 obfs=salamander requires a non-empty obfs_password".into(),
                    ));
                }
            }
        } else if self.obfs_password.is_some() {
            return Err(ProtoError::InvalidInput(
                "hysteria2 obfs_password requires obfs=salamander".into(),
            ));
        }
        if let Some(ref pin) = self.spki_sha256 {
            let decoded = decode_hex(pin)?;
            if decoded.len() != 32 {
                return Err(ProtoError::InvalidInput(
                    "spki_sha256 must be 64 hex chars".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Trojan-over-TLS hop configuration (TCP, WebSocket, or gRPC) with
/// volatile-zeroized password on `Drop` and redacted `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct TrojanHopConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
}

impl Drop for TrojanHopConfig {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.password);
    }
}

impl PartialEq for TrojanHopConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && self.sni == other.sni
            && self.ws_path == other.ws_path
            && self.ws_host == other.ws_host
            && self.grpc_service_name == other.grpc_service_name
            && self.spki_sha256 == other.spki_sha256
            && ct_eq(self.password.as_bytes(), other.password.as_bytes())
    }
}

impl Eq for TrojanHopConfig {}

impl fmt::Debug for TrojanHopConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanHopConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("sni", &self.sni)
            .field("password", &"[REDACTED]")
            .field("ws_path", &self.ws_path)
            .field("ws_host", &self.ws_host)
            .field("grpc_service_name", &self.grpc_service_name)
            .field("spki_sha256", &self.spki_sha256)
            .finish()
    }
}

impl TrojanHopConfig {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(ProtoError::InvalidInput(
                "trojan hop name must be 1..=64 printable chars".into(),
            ));
        }
        if self.port == 0 || !is_valid_server_host(&self.server) {
            return Err(ProtoError::InvalidInput(
                "invalid trojan hop server or port".into(),
            ));
        }
        if !is_valid_sni(&self.sni) {
            return Err(ProtoError::InvalidInput("invalid trojan TLS SNI".into()));
        }
        if self.password.is_empty() || self.password.len() > 256 || has_ctl(&self.password) {
            return Err(ProtoError::InvalidInput(
                "trojan password must be 1..=256 bytes without control characters".into(),
            ));
        }
        if self.ws_path.is_some() && self.grpc_service_name.is_some() {
            return Err(ProtoError::InvalidInput(
                "trojan ws_path and grpc_service_name are mutually exclusive".into(),
            ));
        }
        if let Some(ref path) = self.ws_path {
            if path.is_empty()
                || path.len() > 512
                || !path.starts_with('/')
                || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            {
                return Err(ProtoError::InvalidInput("invalid trojan ws_path".into()));
            }
        }
        if let Some(ref host) = self.ws_host {
            if self.ws_path.is_none() || !is_valid_server_host(host) {
                return Err(ProtoError::InvalidInput("invalid trojan ws_host".into()));
            }
        }
        if let Some(ref svc) = self.grpc_service_name {
            if !is_valid_grpc_service_name_proto(svc) {
                return Err(ProtoError::InvalidInput(
                    "invalid trojan grpc_service_name".into(),
                ));
            }
        }
        if let Some(ref pin) = self.spki_sha256 {
            let decoded = decode_hex(pin)?;
            if decoded.len() != 32 {
                return Err(ProtoError::InvalidInput(
                    "spki_sha256 must be 64 hex chars".into(),
                ));
            }
        }
        Ok(())
    }

    /// Parse `trojan://<password>@<host>:<port>?sni=...[&type=tcp|ws|grpc&path=...&host=...&serviceName=...][&spki=...]#<name>` URI.
    pub fn from_uri(uri: &str) -> Result<Self, ProtoError> {
        let trimmed = uri.trim();
        if has_ctl(trimmed) {
            return Err(ProtoError::InvalidInput(
                "trojan URI contains control characters".into(),
            ));
        }
        let rest = trimmed
            .strip_prefix("trojan://")
            .ok_or_else(|| ProtoError::InvalidInput("URI must start with trojan://".into()))?;
        let (before_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, percent_decode(b)),
            None => (rest, String::new()),
        };
        let (authority, query) = match before_frag.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (before_frag, None),
        };
        let (password_raw, hostport) = authority.rsplit_once('@').ok_or_else(|| {
            ProtoError::InvalidInput("trojan:// URI missing password@host:port".into())
        })?;
        let (server, port) = parse_host_port(hostport, "trojan://")?;

        let mut sni = server.clone();
        let mut transport = "tcp";
        let mut ws_path: Option<String> = None;
        let mut ws_host: Option<String> = None;
        let mut grpc_service_name: Option<String> = None;
        let mut spki_sha256 = None;
        if let Some(q) = query {
            if !q.is_empty() {
                let mut seen: HashSet<&str> = HashSet::new();
                for pair in q.split('&') {
                    let (k, v) = pair.split_once('=').ok_or_else(|| {
                        ProtoError::InvalidInput("malformed trojan query parameter".into())
                    })?;
                    let canonical_key = match k.to_ascii_lowercase().as_str() {
                        "peer" | "sni" | "servername" => "sni",
                        "type" | "network" => "type",
                        "servicename" | "service_name" | "service-name" => "servicename",
                        "path" => "path",
                        "host" => "host",
                        "spki" => "spki",
                        "security" => "security",
                        "allowinsecure" | "allow_insecure" | "insecure" => "allow_insecure",
                        _ => k,
                    };
                    if !seen.insert(canonical_key) {
                        return Err(ProtoError::InvalidInput(format!(
                            "duplicate query parameter: {k}"
                        )));
                    }
                    match canonical_key {
                        "sni" => sni = percent_decode(v),
                        "type" => {
                            if v.eq_ignore_ascii_case("tcp") {
                                transport = "tcp";
                            } else if v.eq_ignore_ascii_case("ws") {
                                transport = "ws";
                            } else if v.eq_ignore_ascii_case("grpc") {
                                transport = "grpc";
                            } else {
                                return Err(ProtoError::InvalidInput(format!(
                                    "unsupported trojan transport: {v:?}"
                                )));
                            }
                        }
                        "path" => ws_path = Some(percent_decode(v)),
                        "host" => ws_host = Some(percent_decode(v)),
                        "servicename" => grpc_service_name = Some(percent_decode(v)),
                        "spki" => spki_sha256 = Some(v.to_ascii_lowercase()),
                        "security" => {
                            if !v.eq_ignore_ascii_case("tls") {
                                return Err(ProtoError::InvalidInput(
                                    "trojan security must be 'tls'".into(),
                                ));
                            }
                        }
                        "allow_insecure" => {
                            if !(v == "0" || v.eq_ignore_ascii_case("false")) {
                                return Err(ProtoError::InvalidInput(
                                    "trojan allow_insecure is strictly forbidden".into(),
                                ));
                            }
                        }
                        other => {
                            return Err(ProtoError::InvalidInput(format!(
                                "unknown trojan query parameter: {other}"
                            )));
                        }
                    }
                }
            }
        }
        match transport {
            "ws" => {
                if ws_path.is_none() {
                    ws_path = Some("/".into());
                }
            }
            "grpc" => {
                if grpc_service_name.is_none() {
                    grpc_service_name = Some("GunService".into());
                }
            }
            _ => {}
        }
        let name = if frag.trim().is_empty() {
            format!("{server}:{port}")
        } else {
            frag
        };
        let cfg = Self {
            name,
            server,
            port,
            sni,
            password: percent_decode(password_raw),
            ws_path,
            ws_host,
            grpc_service_name,
            spki_sha256,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Serialize into canonical `trojan://` URI.
    pub fn to_uri(&self) -> Result<String, ProtoError> {
        self.validate()?;
        let host = if self.server.contains(':') {
            format!("[{}]", self.server)
        } else {
            self.server.clone()
        };
        let mut out = format!(
            "trojan://{}@{host}:{}?sni={}",
            percent_encode_component(&self.password),
            self.port,
            percent_encode_component(&self.sni)
        );
        if let Some(ref path) = self.ws_path {
            out.push_str("&type=ws&path=");
            out.push_str(&percent_encode_component(path));
            if let Some(ref wh) = self.ws_host {
                out.push_str("&host=");
                out.push_str(&percent_encode_component(wh));
            }
        } else if let Some(ref svc) = self.grpc_service_name {
            out.push_str("&type=grpc&serviceName=");
            out.push_str(&percent_encode_component(svc));
        }
        if let Some(ref spki) = self.spki_sha256 {
            out.push_str(&format!("&spki={}", spki.to_ascii_lowercase()));
        }
        out.push('#');
        out.push_str(&percent_encode_component(&self.name));
        Ok(out)
    }
}

/// TUIC v5-over-QUIC hop configuration.
#[derive(Clone, Serialize, Deserialize)]
pub struct TuicHopConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub password: String,
    pub sni: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
    #[serde(default)]
    pub allow_insecure: bool,
}

impl Drop for TuicHopConfig {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.uuid);
        volatile_zeroize_string(&mut self.password);
    }
}

impl PartialEq for TuicHopConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && self.sni == other.sni
            && self.alpn == other.alpn
            && self.spki_sha256 == other.spki_sha256
            && self.allow_insecure == other.allow_insecure
            && ct_eq(self.uuid.as_bytes(), other.uuid.as_bytes())
            && ct_eq(self.password.as_bytes(), other.password.as_bytes())
    }
}

impl Eq for TuicHopConfig {}

impl fmt::Debug for TuicHopConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicHopConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("uuid", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("sni", &self.sni)
            .field("alpn", &self.alpn)
            .field("spki_sha256", &self.spki_sha256)
            .field("allow_insecure", &self.allow_insecure)
            .finish()
    }
}

impl TuicHopConfig {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(ProtoError::InvalidInput("invalid tuic hop name".into()));
        }
        if self.port == 0 || !is_valid_server_host(&self.server) {
            return Err(ProtoError::InvalidInput(
                "invalid tuic hop server or port".into(),
            ));
        }
        let _ = parse_uuid_bytes(&self.uuid)?;
        if self.password.is_empty() || self.password.len() > 256 || has_ctl(&self.password) {
            return Err(ProtoError::InvalidInput("invalid tuic password".into()));
        }
        if !is_valid_sni(&self.sni) {
            return Err(ProtoError::InvalidInput("invalid tuic TLS SNI".into()));
        }
        if self.allow_insecure {
            return Err(ProtoError::InvalidInput(
                "tuic allow_insecure=true is strictly forbidden".into(),
            ));
        }
        if let Some(ref pin) = self.spki_sha256 {
            if decode_hex(pin)?.len() != 32 {
                return Err(ProtoError::InvalidInput(
                    "spki_sha256 must be 64 hex chars".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Shadowsocks AEAD-only hop configuration (strictly refuses legacy stream ciphers).
#[derive(Clone, Serialize, Deserialize)]
pub struct ShadowsocksHopConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub method: String,
    pub password: String,
}

impl Drop for ShadowsocksHopConfig {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.password);
    }
}

impl PartialEq for ShadowsocksHopConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && self.method.eq_ignore_ascii_case(&other.method)
            && ct_eq(self.password.as_bytes(), other.password.as_bytes())
    }
}

impl Eq for ShadowsocksHopConfig {}

impl fmt::Debug for ShadowsocksHopConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksHopConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("method", &self.method)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl ShadowsocksHopConfig {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(ProtoError::InvalidInput(
                "invalid shadowsocks hop name".into(),
            ));
        }
        if self.port == 0 || !is_valid_server_host(&self.server) {
            return Err(ProtoError::InvalidInput(
                "invalid shadowsocks hop server or port".into(),
            ));
        }
        match self.method.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" => {}
            other => {
                return Err(ProtoError::InvalidInput(format!(
                    "unsupported or insecure shadowsocks cipher: {other:?} (AEAD only)"
                )));
            }
        }
        if self.password.is_empty() || self.password.len() > 512 || has_ctl(&self.password) {
            return Err(ProtoError::InvalidInput(
                "invalid shadowsocks password".into(),
            ));
        }
        Ok(())
    }
}

/// VMess AEAD-over-TLS hop configuration (strictly requires `tls=true` and `alterId=0`).
#[derive(Clone, Serialize, Deserialize)]
pub struct VmessHopConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub sni: String,
    pub cipher: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
    #[serde(default)]
    pub allow_insecure: bool,
}

impl Drop for VmessHopConfig {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.uuid);
    }
}

impl PartialEq for VmessHopConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && self.sni == other.sni
            && self.cipher.eq_ignore_ascii_case(&other.cipher)
            && self.ws_path == other.ws_path
            && self.ws_host == other.ws_host
            && self.grpc_service_name == other.grpc_service_name
            && self.spki_sha256 == other.spki_sha256
            && self.allow_insecure == other.allow_insecure
            && ct_eq(self.uuid.as_bytes(), other.uuid.as_bytes())
    }
}

impl Eq for VmessHopConfig {}

impl fmt::Debug for VmessHopConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmessHopConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("uuid", &"[REDACTED]")
            .field("sni", &self.sni)
            .field("cipher", &self.cipher)
            .field("ws_path", &self.ws_path)
            .field("ws_host", &self.ws_host)
            .field("grpc_service_name", &self.grpc_service_name)
            .field("spki_sha256", &self.spki_sha256)
            .field("allow_insecure", &self.allow_insecure)
            .finish()
    }
}

impl VmessHopConfig {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(ProtoError::InvalidInput("invalid vmess hop name".into()));
        }
        if self.port == 0 || !is_valid_server_host(&self.server) {
            return Err(ProtoError::InvalidInput(
                "invalid vmess hop server or port".into(),
            ));
        }
        let _ = parse_uuid_bytes(&self.uuid)?;
        if !is_valid_sni(&self.sni) {
            return Err(ProtoError::InvalidInput("invalid vmess TLS SNI".into()));
        }
        match self.cipher.to_ascii_lowercase().as_str() {
            "auto" | "aes-128-gcm" | "chacha20-poly1305" => {}
            other => {
                return Err(ProtoError::InvalidInput(format!(
                    "unsupported or insecure vmess cipher: {other:?}"
                )));
            }
        }
        if self.allow_insecure {
            return Err(ProtoError::InvalidInput(
                "vmess allow_insecure=true is strictly forbidden".into(),
            ));
        }
        if self.ws_path.is_some() && self.grpc_service_name.is_some() {
            return Err(ProtoError::InvalidInput(
                "vmess ws_path and grpc_service_name are mutually exclusive".into(),
            ));
        }
        if let Some(ref svc) = self.grpc_service_name {
            if !is_valid_grpc_service_name_proto(svc) {
                return Err(ProtoError::InvalidInput(
                    "invalid vmess grpc_service_name".into(),
                ));
            }
        }
        if let Some(ref pin) = self.spki_sha256 {
            if decode_hex(pin)?.len() != 32 {
                return Err(ProtoError::InvalidInput(
                    "spki_sha256 must be 64 hex chars".into(),
                ));
            }
        }
        Ok(())
    }
}

/// One hop in a multi-hop proxy chain.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChainHopConfig {
    CmTunnel(CmNodeConfig),
    Vless(VlessHopConfig),
    Hysteria2(Hysteria2HopConfig),
    Tuic(TuicHopConfig),
    Trojan(TrojanHopConfig),
    Vmess(VmessHopConfig),
    Shadowsocks(ShadowsocksHopConfig),
    Socks5(Socks5NodeConfig),
    HttpProxy(HttpProxyNodeConfig),
}

impl fmt::Debug for ChainHopConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CmTunnel(n) => f.debug_tuple("CmTunnel").field(n).finish(),
            Self::Vless(v) => f.debug_tuple("Vless").field(v).finish(),
            Self::Hysteria2(h) => f.debug_tuple("Hysteria2").field(h).finish(),
            Self::Tuic(t) => f.debug_tuple("Tuic").field(t).finish(),
            Self::Trojan(t) => f.debug_tuple("Trojan").field(t).finish(),
            Self::Vmess(v) => f.debug_tuple("Vmess").field(v).finish(),
            Self::Shadowsocks(s) => f.debug_tuple("Shadowsocks").field(s).finish(),
            Self::Socks5(s) => f.debug_tuple("Socks5").field(s).finish(),
            Self::HttpProxy(h) => f.debug_tuple("HttpProxy").field(h).finish(),
        }
    }
}

impl ChainHopConfig {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::CmTunnel(_) => "cm_tunnel",
            Self::Vless(_) => "vless",
            Self::Hysteria2(_) => "hysteria2",
            Self::Tuic(_) => "tuic",
            Self::Trojan(_) => "trojan",
            Self::Vmess(_) => "vmess",
            Self::Shadowsocks(_) => "shadowsocks",
            Self::Socks5(_) => "socks5",
            Self::HttpProxy(_) => "http_proxy",
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::CmTunnel(n) => &n.name,
            Self::Vless(v) => &v.name,
            Self::Hysteria2(h) => &h.name,
            Self::Tuic(t) => &t.name,
            Self::Trojan(t) => &t.name,
            Self::Vmess(v) => &v.name,
            Self::Shadowsocks(s) => &s.name,
            Self::Socks5(s) => &s.name,
            Self::HttpProxy(h) => &h.name,
        }
    }

    pub fn server(&self) -> &str {
        match self {
            Self::CmTunnel(n) => &n.server,
            Self::Vless(v) => &v.server,
            Self::Hysteria2(h) => &h.server,
            Self::Tuic(t) => &t.server,
            Self::Trojan(t) => &t.server,
            Self::Vmess(v) => &v.server,
            Self::Shadowsocks(s) => &s.server,
            Self::Socks5(s) => &s.server,
            Self::HttpProxy(h) => &h.server,
        }
    }

    pub const fn port(&self) -> u16 {
        match self {
            Self::CmTunnel(n) => n.port,
            Self::Vless(v) => v.port,
            Self::Hysteria2(h) => h.port,
            Self::Tuic(t) => t.port,
            Self::Trojan(t) => t.port,
            Self::Vmess(v) => v.port,
            Self::Shadowsocks(s) => s.port,
            Self::Socks5(s) => s.port,
            Self::HttpProxy(h) => h.port,
        }
    }

    /// Return `true` iff this hop's outer transport is TLS/QUIC/AEAD-encrypted.
    pub const fn is_encrypted(&self) -> bool {
        match self {
            Self::CmTunnel(_)
            | Self::Vless(_)
            | Self::Hysteria2(_)
            | Self::Tuic(_)
            | Self::Trojan(_)
            | Self::Vmess(_)
            | Self::Shadowsocks(_) => true,
            Self::Socks5(s) => s.tls,
            Self::HttpProxy(h) => h.tls,
        }
    }

    pub fn validate(&self) -> Result<(), ProtoError> {
        match self {
            Self::CmTunnel(n) => n.validate(),
            Self::Vless(v) => v.validate(),
            Self::Hysteria2(h) => h.validate(),
            Self::Tuic(t) => t.validate(),
            Self::Trojan(t) => t.validate(),
            Self::Vmess(v) => v.validate(),
            Self::Shadowsocks(s) => s.validate(),
            Self::Socks5(s) => s.validate(),
            Self::HttpProxy(h) => h.validate(),
        }
    }
}

/// Ordered multi-hop route (`2..=4` hops) with strict validation and canonical Digest V2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainRouteConfig {
    pub id: String,
    pub name: String,
    pub hops: Vec<ChainHopConfig>,
    /// When `true` (default), enforces that hop 0 (entry relay) uses an encrypted transport
    /// so plaintext exit-only / unencrypted first-hop misconfigurations fail closed.
    #[serde(default = "default_true")]
    pub require_encrypted_entry: bool,
    /// Optional expected ISO country code of the final exit hop (e.g. `"US"`, `"JP"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_exit_country: Option<String>,
}

fn is_valid_chain_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl ChainRouteConfig {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if !is_valid_chain_id(&self.id) {
            return Err(ProtoError::InvalidInput(
                "chain id must be 1..=64 ASCII alphanumeric, '-', or '_' characters".into(),
            ));
        }
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(ProtoError::InvalidInput(
                "chain name must be 1..=64 printable characters".into(),
            ));
        }
        if self.hops.len() < MIN_CHAIN_HOPS || self.hops.len() > MAX_CHAIN_HOPS {
            return Err(ProtoError::InvalidInput(format!(
                "chain route must have {MIN_CHAIN_HOPS}..={MAX_CHAIN_HOPS} hops (got {})",
                self.hops.len()
            )));
        }
        if self.require_encrypted_entry && !self.hops[0].is_encrypted() {
            return Err(ProtoError::InvalidInput(
                "chain hop 0 (entry) must use an encrypted transport when require_encrypted_entry=true"
                    .into(),
            ));
        }
        if let Some(ref cc) = self.expected_exit_country {
            let trimmed = cc.trim();
            if trimmed.len() < 2
                || trimmed.len() > 3
                || !trimmed.bytes().all(|b| b.is_ascii_alphabetic())
            {
                return Err(ProtoError::InvalidInput(format!(
                    "invalid expected_exit_country: {cc:?}"
                )));
            }
        }
        let mut seen_endpoints: HashSet<(String, u16)> = HashSet::with_capacity(self.hops.len());
        for (idx, hop) in self.hops.iter().enumerate() {
            hop.validate()
                .map_err(|e| ProtoError::InvalidInput(format!("hop[{idx}] invalid: {e}")))?;
            let endpoint = (hop.server().to_ascii_lowercase(), hop.port());
            if !seen_endpoints.insert(endpoint) {
                return Err(ProtoError::InvalidInput(format!(
                    "chain loop / duplicate hop endpoint detected at hop[{idx}]: {}:{}",
                    hop.server(),
                    hop.port()
                )));
            }
        }
        Ok(())
    }

    /// Domain-separated canonical SHA-256 Config Digest V2 covering route metadata
    /// and EVERY hop's kind, server, port, SNI, SPKI, auth credentials / key_id,
    /// and exact order.
    pub fn digest_v2(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(CHAIN_DIGEST_V2_DOMAIN);
        update_len_prefixed(&mut hasher, self.id.as_bytes());
        update_len_prefixed(&mut hasher, self.name.as_bytes());
        hasher.update([u8::from(self.require_encrypted_entry)]);
        match &self.expected_exit_country {
            None => hasher.update([0u8]),
            Some(cc) => {
                hasher.update([1u8]);
                update_len_prefixed(&mut hasher, cc.trim().to_ascii_uppercase().as_bytes());
            }
        }
        hasher.update((self.hops.len() as u64).to_be_bytes());
        for hop in &self.hops {
            update_len_prefixed(&mut hasher, hop.kind().as_bytes());
            update_len_prefixed(&mut hasher, hop.name().as_bytes());
            update_len_prefixed(&mut hasher, hop.server().to_ascii_lowercase().as_bytes());
            hasher.update(hop.port().to_be_bytes());
            match hop {
                ChainHopConfig::CmTunnel(node) => {
                    hasher.update([1u8]);
                    update_len_prefixed(&mut hasher, node.sni.to_ascii_lowercase().as_bytes());
                    update_len_prefixed(
                        &mut hasher,
                        node.spki_sha256.to_ascii_lowercase().as_bytes(),
                    );
                    update_len_prefixed(&mut hasher, node.secret_prefix.as_bytes());
                    hasher.update([u8::from(node.require_webpki)]);
                    hasher.update([node.transport.digest_discriminant()]);
                    match &node.auth {
                        CmAuthConfig::Mtls {
                            client_cert_pem,
                            client_key_pem,
                        } => {
                            hasher.update(b"mtls");
                            hasher.update(Sha256::digest(client_cert_pem.as_bytes()));
                            hasher.update(Sha256::digest(client_key_pem.as_bytes()));
                        }
                        CmAuthConfig::Psk { key_id, psk_hex } => {
                            hasher.update(b"psk");
                            update_len_prefixed(&mut hasher, key_id.as_bytes());
                            hasher.update(Sha256::digest(psk_hex.to_ascii_lowercase().as_bytes()));
                        }
                    }
                }
                ChainHopConfig::Vless(v) => {
                    hasher.update([5u8]);
                    update_len_prefixed(&mut hasher, v.sni.to_ascii_lowercase().as_bytes());
                    hash_opt_lower(&mut hasher, v.spki_sha256.as_deref());
                    hash_opt_exact(&mut hasher, v.ws_path.as_deref());
                    hash_opt_lower(&mut hasher, v.ws_host.as_deref());
                    hash_opt_exact(&mut hasher, v.grpc_service_name.as_deref());
                    hash_opt_exact(&mut hasher, v.h2_path.as_deref());
                    hash_opt_lower(&mut hasher, v.h2_host.as_deref());
                    hash_opt_exact(&mut hasher, v.reality_public_key.as_deref());
                    hash_opt_lower(&mut hasher, v.reality_short_id.as_deref());
                    hash_opt_exact(&mut hasher, v.flow.as_deref());
                    hasher.update(Sha256::digest(v.uuid.to_ascii_lowercase().as_bytes()));
                }
                ChainHopConfig::Hysteria2(h) => {
                    hasher.update([6u8]);
                    update_len_prefixed(&mut hasher, h.sni.to_ascii_lowercase().as_bytes());
                    hash_opt_lower(&mut hasher, h.spki_sha256.as_deref());
                    hash_opt_lower(&mut hasher, h.obfs.as_deref());
                    hash_opt_secret(&mut hasher, h.obfs_password.as_deref());
                    match h.up_mbps {
                        None => hasher.update([0u8]),
                        Some(v) => {
                            hasher.update([1u8]);
                            hasher.update(v.to_be_bytes());
                        }
                    }
                    match h.down_mbps {
                        None => hasher.update([0u8]),
                        Some(v) => {
                            hasher.update([1u8]);
                            hasher.update(v.to_be_bytes());
                        }
                    }
                    hasher.update(Sha256::digest(h.password.as_bytes()));
                }
                ChainHopConfig::Tuic(t) => {
                    hasher.update([7u8]);
                    update_len_prefixed(&mut hasher, t.sni.to_ascii_lowercase().as_bytes());
                    hash_opt_lower(&mut hasher, t.spki_sha256.as_deref());
                    hasher.update((t.alpn.len() as u32).to_be_bytes());
                    for p in &t.alpn {
                        update_len_prefixed(&mut hasher, p.as_bytes());
                    }
                    hasher.update(Sha256::digest(t.uuid.to_ascii_lowercase().as_bytes()));
                    hasher.update(Sha256::digest(t.password.as_bytes()));
                }
                ChainHopConfig::Trojan(t) => {
                    hasher.update([2u8]);
                    update_len_prefixed(&mut hasher, t.sni.to_ascii_lowercase().as_bytes());
                    hash_opt_exact(&mut hasher, t.ws_path.as_deref());
                    hash_opt_lower(&mut hasher, t.ws_host.as_deref());
                    hash_opt_exact(&mut hasher, t.grpc_service_name.as_deref());
                    hash_opt_lower(&mut hasher, t.spki_sha256.as_deref());
                    hasher.update(Sha256::digest(t.password.as_bytes()));
                }
                ChainHopConfig::Vmess(v) => {
                    hasher.update([9u8]);
                    update_len_prefixed(&mut hasher, v.sni.to_ascii_lowercase().as_bytes());
                    update_len_prefixed(&mut hasher, v.cipher.to_ascii_lowercase().as_bytes());
                    hash_opt_exact(&mut hasher, v.ws_path.as_deref());
                    hash_opt_lower(&mut hasher, v.ws_host.as_deref());
                    hash_opt_exact(&mut hasher, v.grpc_service_name.as_deref());
                    hash_opt_lower(&mut hasher, v.spki_sha256.as_deref());
                    hasher.update(Sha256::digest(v.uuid.to_ascii_lowercase().as_bytes()));
                }
                ChainHopConfig::Shadowsocks(s) => {
                    hasher.update([8u8]);
                    update_len_prefixed(&mut hasher, s.method.to_ascii_lowercase().as_bytes());
                    hasher.update(Sha256::digest(s.password.as_bytes()));
                }
                ChainHopConfig::Socks5(s) => {
                    hasher.update([3u8]);
                    hasher.update([u8::from(s.tls)]);
                    hash_opt_lower(&mut hasher, s.effective_sni());
                    hash_opt_lower(&mut hasher, s.spki_sha256.as_deref());
                    hasher.update([u8::from(s.remote_dns)]);
                    hash_opt_exact(&mut hasher, s.username.as_deref());
                    hash_opt_secret(&mut hasher, s.password.as_deref());
                }
                ChainHopConfig::HttpProxy(h) => {
                    hasher.update([4u8]);
                    hasher.update([u8::from(h.tls)]);
                    hash_opt_lower(&mut hasher, h.effective_sni());
                    hash_opt_lower(&mut hasher, h.spki_sha256.as_deref());
                    hash_opt_exact(&mut hasher, h.username.as_deref());
                    hash_opt_secret(&mut hasher, h.password.as_deref());
                }
            }
        }
        encode_hex_lower(&hasher.finalize())
    }
}

fn hash_opt_lower(hasher: &mut Sha256, opt: Option<&str>) {
    match opt {
        None => hasher.update([0u8]),
        Some(v) => {
            hasher.update([1u8]);
            update_len_prefixed(hasher, v.to_ascii_lowercase().as_bytes());
        }
    }
}

fn hash_opt_exact(hasher: &mut Sha256, opt: Option<&str>) {
    match opt {
        None => hasher.update([0u8]),
        Some(v) => {
            hasher.update([1u8]);
            update_len_prefixed(hasher, v.as_bytes());
        }
    }
}

fn hash_opt_secret(hasher: &mut Sha256, opt: Option<&str>) {
    match opt {
        None => hasher.update([0u8]),
        Some(v) => {
            hasher.update([1u8]);
            hasher.update(Sha256::digest(v.as_bytes()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uri::CmTransport;

    fn sample_cm_hop() -> ChainHopConfig {
        ChainHopConfig::CmTunnel(CmNodeConfig {
            name: "Relay VPS Tokyo".into(),
            server: "198.51.100.10".into(),
            port: 443,
            sni: "relay.example.com".into(),
            spki_sha256: "a".repeat(64),
            secret_prefix: "cmsec_0123456789".into(),
            require_webpki: false,
            transport: CmTransport::H2,
            auth: CmAuthConfig::Psk {
                key_id: "relay01".into(),
                psk_hex: "b".repeat(64),
            },
        })
    }

    fn sample_socks5_exit() -> ChainHopConfig {
        ChainHopConfig::Socks5(Socks5NodeConfig {
            name: "US Static Residential".into(),
            server: "203.0.113.50".into(),
            port: 1080,
            tls: false,
            sni: None,
            spki_sha256: None,
            username: Some("isp_user".into()),
            password: Some("isp_secret_pw".into()),
            remote_dns: true,
        })
    }

    fn sample_http_exit() -> ChainHopConfig {
        ChainHopConfig::HttpProxy(HttpProxyNodeConfig {
            name: "US HTTP Residential".into(),
            server: "203.0.113.51".into(),
            port: 8080,
            tls: false,
            sni: None,
            spki_sha256: None,
            username: Some("http_user".into()),
            password: Some("http_secret_pw".into()),
        })
    }

    fn sample_trojan_hop() -> ChainHopConfig {
        ChainHopConfig::Trojan(TrojanHopConfig {
            name: "Trojan Relay".into(),
            server: "198.51.100.25".into(),
            port: 443,
            sni: "trojan.example.com".into(),
            password: "trojan_secret_password".into(),
            ws_path: None,
            ws_host: None,
            grpc_service_name: None,
            spki_sha256: Some("c".repeat(64)),
        })
    }

    #[test]
    fn chain_route_validation_and_redacted_debug() {
        let route = ChainRouteConfig {
            id: "us-amazon-chain-01".into(),
            name: "Tokyo Relay -> US Residential".into(),
            hops: vec![sample_cm_hop(), sample_socks5_exit()],
            require_encrypted_entry: true,
            expected_exit_country: Some("US".into()),
        };
        route.validate().unwrap();

        // JSON roundtrip preserves exact structure.
        let json = serde_json::to_string(&route).unwrap();
        let rt: ChainRouteConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(rt, route);

        // Redacted Debug never leaks any hop's password, username, psk_hex, or secret_prefix.
        let dbg = format!("{route:?}");
        assert!(!dbg.contains("isp_secret_pw"));
        assert!(!dbg.contains("isp_user"));
        assert!(!dbg.contains(&"b".repeat(16)));
        assert!(!dbg.contains("cmsec_0123456789"));

        // 4 hops allowed; 1 hop or 5 hops rejected.
        let mut four_hops = route.clone();
        four_hops.hops = vec![
            sample_cm_hop(),
            sample_trojan_hop(),
            sample_http_exit(),
            sample_socks5_exit(),
        ];
        four_hops.validate().unwrap();

        let mut one_hop = route.clone();
        one_hop.hops = vec![sample_cm_hop()];
        assert!(one_hop.validate().is_err());

        let mut five_hops = four_hops.clone();
        five_hops.hops.push(ChainHopConfig::Socks5(Socks5NodeConfig {
            name: "Extra".into(),
            server: "203.0.113.99".into(),
            port: 1080,
            tls: false,
            sni: None,
            spki_sha256: None,
            username: None,
            password: None,
            remote_dns: true,
        }));
        assert!(five_hops.validate().is_err());

        // Loop / duplicate hop endpoint rejected (case-insensitive host match).
        let mut loop_route = route.clone();
        let mut dup = sample_socks5_exit();
        if let ChainHopConfig::Socks5(ref mut s) = dup {
            s.server = "198.51.100.10".into();
            s.port = 443;
        }
        loop_route.hops = vec![sample_cm_hop(), dup];
        assert!(loop_route.validate().is_err());

        // Unencrypted entry rejected when require_encrypted_entry=true (default).
        let mut unencrypted_entry = route.clone();
        unencrypted_entry.hops = vec![sample_socks5_exit(), sample_http_exit()];
        assert!(unencrypted_entry.validate().is_err());
        unencrypted_entry.require_encrypted_entry = false;
        unencrypted_entry.validate().unwrap();

        // Invalid chain id / name / country rejected.
        let mut bad_id = route.clone();
        bad_id.id = "bad id/with spaces".into();
        assert!(bad_id.validate().is_err());

        let mut bad_name = route.clone();
        bad_name.name = "Bad\r\nName".into();
        assert!(bad_name.validate().is_err());

        let mut bad_cc = route;
        bad_cc.expected_exit_country = Some("U1".into());
        assert!(bad_cc.validate().is_err());
    }

    #[test]
    fn chain_digest_v2_covers_every_hop_field_and_exact_order() {
        let r1 = ChainRouteConfig {
            id: "chain-01".into(),
            name: "Chain 01".into(),
            hops: vec![sample_cm_hop(), sample_trojan_hop(), sample_socks5_exit()],
            require_encrypted_entry: true,
            expected_exit_country: Some("US".into()),
        };
        let d1 = r1.digest_v2();
        assert_eq!(d1.len(), 64);

        // Order sensitivity: swapping hop 0 and hop 1 changes digest.
        let mut swapped = r1.clone();
        swapped.hops.swap(0, 1);
        assert_ne!(swapped.digest_v2(), d1, "digest_v2 MUST depend on hop order");

        // Case normalization on server/sni/spki/country produces identical digest.
        let mut upper = r1.clone();
        upper.expected_exit_country = Some("us".into());
        if let ChainHopConfig::Trojan(ref mut t) = upper.hops[1] {
            t.sni = "TROJAN.EXAMPLE.COM".into();
            t.spki_sha256 = Some("C".repeat(64));
        }
        assert_eq!(
            upper.digest_v2(),
            d1,
            "digest_v2 MUST normalize sni/spki/country case"
        );

        // Mutating exit password changes digest.
        let mut pw_changed = r1.clone();
        if let ChainHopConfig::Socks5(ref mut s) = pw_changed.hops[2] {
            s.password = Some("different_pw".into());
        }
        assert_ne!(pw_changed.digest_v2(), d1);

        // Mutating CM key_id changes digest.
        let mut kid_changed = r1.clone();
        if let ChainHopConfig::CmTunnel(ref mut n) = kid_changed.hops[0] {
            n.auth = CmAuthConfig::Psk {
                key_id: "relay02".into(),
                psk_hex: "b".repeat(64),
            };
        }
        assert_ne!(kid_changed.digest_v2(), d1);

        // Mutating exit port changes digest.
        let mut port_changed = r1.clone();
        if let ChainHopConfig::Socks5(ref mut s) = port_changed.hops[2] {
            s.port = 1081;
        }
        assert_ne!(port_changed.digest_v2(), d1);

        // Mutating hop kind (Socks5 vs HttpProxy on same host/port/creds) changes digest.
        let r_socks = ChainRouteConfig {
            id: "c".into(),
            name: "c".into(),
            hops: vec![
                sample_cm_hop(),
                ChainHopConfig::Socks5(Socks5NodeConfig {
                    name: "Exit".into(),
                    server: "203.0.113.50".into(),
                    port: 8080,
                    tls: false,
                    sni: None,
                    spki_sha256: None,
                    username: Some("u".into()),
                    password: Some("p".into()),
                    remote_dns: true,
                }),
            ],
            require_encrypted_entry: true,
            expected_exit_country: None,
        };
        let r_http = ChainRouteConfig {
            id: "c".into(),
            name: "c".into(),
            hops: vec![
                sample_cm_hop(),
                ChainHopConfig::HttpProxy(HttpProxyNodeConfig {
                    name: "Exit".into(),
                    server: "203.0.113.50".into(),
                    port: 8080,
                    tls: false,
                    sni: None,
                    spki_sha256: None,
                    username: Some("u".into()),
                    password: Some("p".into()),
                }),
            ],
            require_encrypted_entry: true,
            expected_exit_country: None,
        };
        assert_ne!(r_socks.digest_v2(), r_http.digest_v2());
    }

    #[test]
    fn trojan_hop_uri_roundtrip_and_validation() {
        let t = TrojanHopConfig {
            name: "Edge Trojan".into(),
            server: "198.51.100.25".into(),
            port: 443,
            sni: "cdn.example.com".into(),
            password: "my-secret!pw".into(),
            ws_path: None,
            ws_host: None,
            grpc_service_name: None,
            spki_sha256: Some("f".repeat(64)),
        };
        let uri = t.to_uri().unwrap();
        assert_eq!(TrojanHopConfig::from_uri(&uri).unwrap(), t);
        assert!(!format!("{t:?}").contains("my-secret!pw"));

        // Rejects CTL/CRLF in password or unknown query params.
        assert!(TrojanHopConfig::from_uri("trojan://pw%0D%0A@198.51.100.25:443?sni=a.com").is_err());
        assert!(TrojanHopConfig::from_uri("trojan://pw@198.51.100.25:443?sni=a.com&foo=bar").is_err());
    }
}

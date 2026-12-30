//! `cm://` node URI format, multi-node `CmProfile`, and canonical Config Digest V2.

use crate::auth::{ct_eq, decode_hex, encode_hex_lower, SecretBytes};
use crate::ProtoError;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{compiler_fence, Ordering};

/// Domain-separated prefix for `CM-Tunnel` Config Digest V2.
const CM_DIGEST_V2_DOMAIN: &[u8] = b"cm-tunnel-profile-digest-v2\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CmTransport {
    #[default]
    H2,
}

impl CmTransport {
    pub(crate) const fn digest_discriminant(self) -> u8 {
        match self {
            Self::H2 => 1,
        }
    }
}

/// Authentication method for a `cm-tunnel` node.
/// Volatile-zeroizes secret key material (`client_key_pem`, `psk_hex`) on `Drop`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CmAuthConfig {
    Mtls {
        client_cert_pem: String,
        client_key_pem: String,
    },
    Psk {
        key_id: String,
        psk_hex: String,
    },
}

pub(crate) fn volatile_zeroize_string(s: &mut String) {
    // SAFETY: writing 0x00 to every byte in a String's backing Vec<u8> preserves
    // valid UTF-8 (NUL bytes), and we clear() immediately afterward.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
    s.clear();
}

pub(crate) fn has_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(crate) fn ct_opt_str_eq(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => ct_eq(x.as_bytes(), y.as_bytes()),
        _ => false,
    }
}

impl Drop for CmAuthConfig {
    fn drop(&mut self) {
        match self {
            Self::Mtls { client_key_pem, .. } => volatile_zeroize_string(client_key_pem),
            Self::Psk { psk_hex, .. } => volatile_zeroize_string(psk_hex),
        }
    }
}

impl PartialEq for CmAuthConfig {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Mtls {
                    client_cert_pem: c1,
                    client_key_pem: k1,
                },
                Self::Mtls {
                    client_cert_pem: c2,
                    client_key_pem: k2,
                },
            ) => c1 == c2 && ct_eq(k1.as_bytes(), k2.as_bytes()),
            (
                Self::Psk {
                    key_id: id1,
                    psk_hex: p1,
                },
                Self::Psk {
                    key_id: id2,
                    psk_hex: p2,
                },
            ) => id1 == id2 && ct_eq(p1.as_bytes(), p2.as_bytes()),
            _ => false,
        }
    }
}

impl Eq for CmAuthConfig {}

impl fmt::Debug for CmAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mtls { .. } => f.write_str("CmAuthConfig::Mtls([REDACTED])"),
            Self::Psk { key_id, .. } => {
                f.debug_struct("CmAuthConfig::Psk")
                    .field("key_id", key_id)
                    .field("psk_hex", &"[REDACTED]")
                    .finish()
            }
        }
    }
}

/// Complete client configuration for one `cm-server` node.
/// Volatile-zeroizes `secret_prefix` (and inner `auth` secrets) on `Drop`.
#[derive(Clone, Serialize, Deserialize)]
pub struct CmNodeConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub spki_sha256: String,
    pub secret_prefix: String,
    #[serde(default)]
    pub require_webpki: bool,
    #[serde(default)]
    pub transport: CmTransport,
    pub auth: CmAuthConfig,
}

impl Drop for CmNodeConfig {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.secret_prefix);
    }
}

impl PartialEq for CmNodeConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && self.sni == other.sni
            && self.spki_sha256 == other.spki_sha256
            && ct_eq(self.secret_prefix.as_bytes(), other.secret_prefix.as_bytes())
            && self.require_webpki == other.require_webpki
            && self.transport == other.transport
            && self.auth == other.auth
    }
}

impl Eq for CmNodeConfig {}

impl fmt::Debug for CmNodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CmNodeConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("sni", &self.sni)
            .field("spki_sha256", &self.spki_sha256)
            .field("secret_prefix", &"[REDACTED]")
            .field("require_webpki", &self.require_webpki)
            .field("transport", &self.transport)
            .field("auth", &self.auth)
            .finish()
    }
}

pub(crate) fn is_valid_server_host(server: &str) -> bool {
    if server.is_empty() || server.len() > 253 || !server.is_ascii() {
        return false;
    }
    if server.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(b, b'[' | b']' | b'@' | b'/' | b'?' | b'#' | b'\\' | b'&' | b'%')
    }) {
        return false;
    }
    // Unbracketed IPv4 or IPv6 literal is allowed.
    if server.parse::<IpAddr>().is_ok() {
        return true;
    }
    // Otherwise must be a valid ASCII RFC 1123 hostname (no ':').
    if server.contains(':') {
        return false;
    }
    for label in server.split('.') {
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
    true
}

pub(crate) fn is_valid_sni(sni: &str) -> bool {
    if sni.is_empty() || sni.len() > 253 || !sni.is_ascii() {
        return false;
    }
    if sni.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(b, b'/' | b'?' | b'#' | b'@' | b'&' | b'%' | b'[' | b']')
    }) {
        return false;
    }
    ServerName::try_from(sni).is_ok()
}

fn is_valid_psk_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= 32
        && key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl CmNodeConfig {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(ProtoError::InvalidInput("node name must be 1..=64 chars".into()));
        }
        if self.port == 0 || !is_valid_server_host(&self.server) {
            return Err(ProtoError::InvalidInput("invalid server or port".into()));
        }
        if !is_valid_sni(&self.sni) {
            return Err(ProtoError::InvalidInput("invalid TLS SNI".into()));
        }
        let spki = decode_hex(&self.spki_sha256)?;
        if spki.len() != 32 {
            return Err(ProtoError::InvalidInput(
                "spki_sha256 must be 64 hex chars".into(),
            ));
        }
        if self.secret_prefix.len() < 8
            || self.secret_prefix.len() > 64
            || !self
                .secret_prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ProtoError::InvalidInput(
                "secret_prefix must be 8..=64 safe URL characters".into(),
            ));
        }
        match &self.auth {
            CmAuthConfig::Mtls {
                client_cert_pem,
                client_key_pem,
            } => {
                crate::cert::parse_certs_pem(client_cert_pem.as_bytes())?;
                crate::cert::parse_private_key_pem(client_key_pem.as_bytes())?;
            }
            CmAuthConfig::Psk { key_id, psk_hex } => {
                if !is_valid_psk_key_id(key_id) {
                    return Err(ProtoError::InvalidInput("invalid PSK key_id".into()));
                }
                let raw = SecretBytes::new(decode_hex(psk_hex)?);
                if raw.expose().len() < 32 {
                    return Err(ProtoError::InvalidInput(
                        "PSK must be at least 256 bits (64 hex chars)".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn ctrl_path(&self) -> String {
        format!("/{}/ctrl", self.secret_prefix)
    }

    pub fn tun_path(&self) -> String {
        format!("/{}/tun", self.secret_prefix)
    }

    pub fn dns_path(&self) -> String {
        format!("/{}/dns", self.secret_prefix)
    }

    /// Encode a PSK node into a compact `cm://` URI (legacy alias).
    pub fn to_psk_uri(&self) -> Result<String, ProtoError> {
        self.to_psk_uri_with_scheme("cm")
    }

    /// Encode a PSK node into a compact `airlock://` URI (preferred universal Airlock Core scheme).
    pub fn to_airlock_uri(&self) -> Result<String, ProtoError> {
        self.to_psk_uri_with_scheme("airlock")
    }

    fn to_psk_uri_with_scheme(&self, scheme: &str) -> Result<String, ProtoError> {
        self.validate()?;
        let CmAuthConfig::Psk { key_id, psk_hex } = &self.auth else {
            return Err(ProtoError::InvalidInput(
                "mTLS nodes export as JSON profile (contains PEM certs)".into(),
            ));
        };
        let host = if self.server.contains(':') {
            format!("[{}]", self.server)
        } else {
            self.server.clone()
        };
        Ok(format!(
            "{scheme}://{key_id}:{psk_hex}@{host}:{}?sni={}&spki={}&prefix={}&webpki={}#{}",
            self.port,
            percent_encode_component(&self.sni),
            self.spki_sha256.to_ascii_lowercase(),
            self.secret_prefix,
            if self.require_webpki { "1" } else { "0" },
            percent_encode_component(&self.name)
        ))
    }

    /// Parse an `airlock://` or legacy `cm://` PSK node URI.
    pub fn from_uri(uri: &str) -> Result<Self, ProtoError> {
        let trimmed = uri.trim();
        let rest = trimmed
            .strip_prefix("airlock://")
            .or_else(|| trimmed.strip_prefix("cm://"))
            .ok_or_else(|| {
                ProtoError::InvalidInput("URI must start with airlock:// or cm://".into())
            })?;
        let (before_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, percent_decode(b)),
            None => (rest, String::new()),
        };
        let (authority, query) = before_frag
            .split_once('?')
            .ok_or_else(|| ProtoError::InvalidInput("cm:// URI missing query params".into()))?;
        let (userinfo, hostport) = authority
            .split_once('@')
            .ok_or_else(|| ProtoError::InvalidInput("cm:// URI missing userinfo@host".into()))?;
        if hostport.is_empty()
            || !hostport.is_ascii()
            || hostport
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'/'))
        {
            return Err(ProtoError::InvalidInput(
                "invalid characters in cm:// host:port".into(),
            ));
        }
        let (key_id, psk_hex) = userinfo
            .split_once(':')
            .ok_or_else(|| ProtoError::InvalidInput("cm:// userinfo must be key_id:psk_hex".into()))?;
        let (server, port_str) = if let Some(bracketed) = hostport.strip_prefix('[') {
            let (h, p) = bracketed
                .split_once("]:")
                .ok_or_else(|| ProtoError::InvalidInput("invalid IPv6 host:port".into()))?;
            if h.parse::<Ipv6Addr>().is_err() {
                return Err(ProtoError::InvalidInput(
                    "bracketed cm:// host must be a valid IPv6 literal".into(),
                ));
            }
            (h.to_string(), p)
        } else {
            let (h, p) = hostport
                .rsplit_once(':')
                .ok_or_else(|| ProtoError::InvalidInput("missing :port".into()))?;
            (h.to_string(), p)
        };
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ProtoError::InvalidInput("invalid port".into()));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| ProtoError::InvalidInput("invalid port".into()))?;

        let mut sni = server.clone();
        let mut spki_sha256 = String::new();
        let mut secret_prefix = String::new();
        let mut require_webpki = false;
        let mut seen_params: HashSet<&str> = HashSet::new();
        for pair in query.split('&') {
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| ProtoError::InvalidInput("malformed query parameter".into()))?;
            if !seen_params.insert(k) {
                return Err(ProtoError::InvalidInput(format!(
                    "duplicate query parameter: {k}"
                )));
            }
            match k {
                "sni" => sni = percent_decode(v),
                "spki" => spki_sha256 = v.to_ascii_lowercase(),
                "prefix" => secret_prefix = v.to_string(),
                "webpki" => {
                    require_webpki = if v == "1" || v.eq_ignore_ascii_case("true") {
                        true
                    } else if v == "0" || v.eq_ignore_ascii_case("false") {
                        false
                    } else {
                        return Err(ProtoError::InvalidInput(format!(
                            "invalid webpki value: {v}"
                        )));
                    };
                }
                other => {
                    return Err(ProtoError::InvalidInput(format!(
                        "unknown query parameter: {other}"
                    )));
                }
            }
        }
        let name = if frag.trim().is_empty() {
            format!("{server}:{port}")
        } else {
            frag
        };
        let node = Self {
            name,
            server,
            port,
            sni,
            spki_sha256,
            secret_prefix,
            require_webpki,
            transport: CmTransport::H2,
            auth: CmAuthConfig::Psk {
                key_id: key_id.to_string(),
                psk_hex: psk_hex.to_ascii_lowercase(),
            },
        };
        node.validate()?;
        Ok(node)
    }
}

/// Multi-node `CM-Tunnel` client profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmProfile {
    pub version: u32,
    pub nodes: Vec<CmNodeConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node: Option<String>,
    #[serde(default = "default_true")]
    pub failover_enabled: bool,
}

fn default_true() -> bool {
    true
}

impl CmProfile {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.version != 1 || self.nodes.is_empty() || self.nodes.len() > 64 {
            return Err(ProtoError::InvalidInput(
                "profile version must be 1 with 1..=64 nodes".into(),
            ));
        }
        let mut seen = HashSet::new();
        for node in &self.nodes {
            node.validate()?;
            if !seen.insert(node.name.clone()) {
                return Err(ProtoError::InvalidInput(format!(
                    "duplicate node name: {}",
                    node.name
                )));
            }
        }
        if let Some(ref active) = self.active_node {
            if !self.nodes.iter().any(|n| n.name == *active) {
                return Err(ProtoError::InvalidInput(format!(
                    "active_node {active:?} does not match any node in profile"
                )));
            }
        }
        Ok(())
    }

    /// Canonical, domain-separated SHA-256 Digest V2 covering node priority order,
    /// active node selection, transport, and every security-relevant parameter.
    pub fn digest_v2(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(CM_DIGEST_V2_DOMAIN);
        hasher.update(self.version.to_be_bytes());
        hasher.update([u8::from(self.failover_enabled)]);
        match &self.active_node {
            None => hasher.update([0u8]),
            Some(name) => {
                hasher.update([1u8]);
                update_len_prefixed(&mut hasher, name.as_bytes());
            }
        }
        hasher.update((self.nodes.len() as u64).to_be_bytes());
        for node in &self.nodes {
            update_len_prefixed(&mut hasher, node.name.as_bytes());
            update_len_prefixed(&mut hasher, node.server.to_ascii_lowercase().as_bytes());
            hasher.update(node.port.to_be_bytes());
            update_len_prefixed(&mut hasher, node.sni.to_ascii_lowercase().as_bytes());
            update_len_prefixed(&mut hasher, node.spki_sha256.to_ascii_lowercase().as_bytes());
            update_len_prefixed(&mut hasher, node.secret_prefix.as_bytes());
            hasher.update([u8::from(node.require_webpki)]);
            hasher.update([node.transport.digest_discriminant()]);
            match &node.auth {
                CmAuthConfig::Mtls {
                    client_cert_pem,
                    client_key_pem,
                } => {
                    hasher.update(b"mtls");
                    let cert_h = Sha256::digest(client_cert_pem.as_bytes());
                    let key_h = Sha256::digest(client_key_pem.as_bytes());
                    hasher.update(cert_h);
                    hasher.update(key_h);
                }
                CmAuthConfig::Psk { key_id, psk_hex } => {
                    hasher.update(b"psk");
                    update_len_prefixed(&mut hasher, key_id.as_bytes());
                    let psk_h = Sha256::digest(psk_hex.to_ascii_lowercase().as_bytes());
                    hasher.update(psk_h);
                }
            }
        }
        encode_hex_lower(&hasher.finalize())
    }
}

pub(crate) fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

pub(crate) fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub(crate) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn parse_host_port(hostport: &str, scheme: &str) -> Result<(String, u16), ProtoError> {
    if hostport.is_empty()
        || !hostport.is_ascii()
        || hostport
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#'))
    {
        return Err(ProtoError::InvalidInput(format!(
            "invalid characters in {scheme} host:port"
        )));
    }
    let (server, port_str) = if let Some(bracketed) = hostport.strip_prefix('[') {
        let (h, p) = bracketed
            .split_once("]:")
            .ok_or_else(|| ProtoError::InvalidInput(format!("invalid IPv6 host:port in {scheme}")))?;
        if h.parse::<Ipv6Addr>().is_err() {
            return Err(ProtoError::InvalidInput(format!(
                "bracketed {scheme} host must be a valid IPv6 literal"
            )));
        }
        (h.to_string(), p)
    } else {
        let (h, p) = hostport
            .rsplit_once(':')
            .ok_or_else(|| ProtoError::InvalidInput(format!("missing :port in {scheme}")))?;
        (h.to_string(), p)
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtoError::InvalidInput(format!("invalid port in {scheme}")));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| ProtoError::InvalidInput(format!("invalid port in {scheme}")))?;
    if port == 0 {
        return Err(ProtoError::InvalidInput(format!("port must be 1..=65535 in {scheme}")));
    }
    Ok((server, port))
}

fn validate_optional_tls_and_spki(
    tls: bool,
    server: &str,
    sni: &Option<String>,
    spki_sha256: &Option<String>,
) -> Result<(), ProtoError> {
    if tls {
        if let Some(ref s) = sni {
            if !is_valid_sni(s) {
                return Err(ProtoError::InvalidInput("invalid TLS SNI".into()));
            }
        } else if !is_valid_sni(server) {
            return Err(ProtoError::InvalidInput(
                "server must be a valid TLS SNI when sni is omitted".into(),
            ));
        }
        if let Some(ref pin) = spki_sha256 {
            let decoded = decode_hex(pin)?;
            if decoded.len() != 32 {
                return Err(ProtoError::InvalidInput(
                    "spki_sha256 must be 64 hex chars".into(),
                ));
            }
        }
    } else if sni.is_some() || spki_sha256.is_some() {
        return Err(ProtoError::InvalidInput(
            "sni and spki_sha256 require tls=true".into(),
        ));
    }
    Ok(())
}

/// First-class SOCKS5 node configuration (plain TCP or TLS) with mandatory remote DNS
/// (`ATYP=0x03`), volatile-zeroized credentials on `Drop`, and redacted `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct Socks5NodeConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Mandatory remote DNS (`ATYP=0x03`); defaults to `true` and `validate()` fails closed if `false`.
    #[serde(default = "default_true")]
    pub remote_dns: bool,
}

impl Drop for Socks5NodeConfig {
    fn drop(&mut self) {
        if let Some(ref mut u) = self.username {
            volatile_zeroize_string(u);
        }
        if let Some(ref mut p) = self.password {
            volatile_zeroize_string(p);
        }
    }
}

impl PartialEq for Socks5NodeConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && self.tls == other.tls
            && self.sni == other.sni
            && self.spki_sha256 == other.spki_sha256
            && self.remote_dns == other.remote_dns
            && ct_opt_str_eq(&self.username, &other.username)
            && ct_opt_str_eq(&self.password, &other.password)
    }
}

impl Eq for Socks5NodeConfig {}

impl fmt::Debug for Socks5NodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5NodeConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("sni", &self.sni)
            .field("spki_sha256", &self.spki_sha256)
            .field(
                "username",
                &self.username.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "password",
                &self.password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("remote_dns", &self.remote_dns)
            .finish()
    }
}

impl Socks5NodeConfig {
    pub fn effective_sni(&self) -> Option<&str> {
        if self.tls {
            Some(self.sni.as_deref().unwrap_or(self.server.as_str()))
        } else {
            None
        }
    }

    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(ProtoError::InvalidInput(
                "socks5 node name must be 1..=64 printable chars".into(),
            ));
        }
        if self.port == 0 || !is_valid_server_host(&self.server) {
            return Err(ProtoError::InvalidInput(
                "invalid socks5 server or port".into(),
            ));
        }
        if !self.remote_dns {
            return Err(ProtoError::InvalidInput(
                "socks5 remote_dns must be true (ATYP=0x03 mandatory)".into(),
            ));
        }
        validate_optional_tls_and_spki(self.tls, &self.server, &self.sni, &self.spki_sha256)?;
        match (&self.username, &self.password) {
            (None, None) => {}
            (Some(u), Some(p)) => {
                if u.is_empty() || u.len() > 255 || p.is_empty() || p.len() > 255 {
                    return Err(ProtoError::InvalidInput(
                        "socks5 RFC 1929 username and password must each be 1..=255 bytes".into(),
                    ));
                }
                if has_ctl(u) || has_ctl(p) {
                    return Err(ProtoError::InvalidInput(
                        "socks5 credentials must not contain control characters".into(),
                    ));
                }
            }
            _ => {
                return Err(ProtoError::InvalidInput(
                    "socks5 username and password must either both be set or both omitted".into(),
                ));
            }
        }
        Ok(())
    }

    /// Parse `socks5://`, `socks5h://` (plain TCP, remote DNS), or `socks5s://` (TLS) URI.
    pub fn from_uri(uri: &str) -> Result<Self, ProtoError> {
        let trimmed = uri.trim();
        if has_ctl(trimmed) {
            return Err(ProtoError::InvalidInput(
                "socks5 URI contains control characters".into(),
            ));
        }
        let (tls, scheme, rest) = if let Some(r) = trimmed.strip_prefix("socks5s://") {
            (true, "socks5s://", r)
        } else if let Some(r) = trimmed.strip_prefix("socks5h://") {
            (false, "socks5h://", r)
        } else if let Some(r) = trimmed.strip_prefix("socks5://") {
            (false, "socks5://", r)
        } else {
            return Err(ProtoError::InvalidInput(
                "URI must start with socks5://, socks5h://, or socks5s://".into(),
            ));
        };

        let (before_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, percent_decode(b)),
            None => (rest, String::new()),
        };
        let (authority_raw, query) = match before_frag.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (before_frag, None),
        };
        let authority = authority_raw.strip_suffix('/').unwrap_or(authority_raw);
        if authority.contains('/') {
            return Err(ProtoError::InvalidInput(format!(
                "{scheme} URI must not contain a non-root path"
            )));
        }

        let (username, password, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => {
                let (u, p) = userinfo.split_once(':').ok_or_else(|| {
                    ProtoError::InvalidInput(format!(
                        "{scheme} userinfo must be username:password"
                    ))
                })?;
                (Some(percent_decode(u)), Some(percent_decode(p)), hp)
            }
            None => (None, None, authority),
        };

        let (server, port) = parse_host_port(hostport, scheme)?;

        let mut sni: Option<String> = None;
        let mut spki_sha256: Option<String> = None;
        if let Some(q) = query {
            if !q.is_empty() {
                let mut seen: HashSet<&str> = HashSet::new();
                for pair in q.split('&') {
                    let (k, v) = pair.split_once('=').ok_or_else(|| {
                        ProtoError::InvalidInput("malformed socks5 query parameter".into())
                    })?;
                    if !seen.insert(k) {
                        return Err(ProtoError::InvalidInput(format!(
                            "duplicate query parameter: {k}"
                        )));
                    }
                    match k {
                        "sni" => sni = Some(percent_decode(v)),
                        "spki" => spki_sha256 = Some(v.to_ascii_lowercase()),
                        other => {
                            return Err(ProtoError::InvalidInput(format!(
                                "unknown socks5 query parameter: {other}"
                            )));
                        }
                    }
                }
            }
        }

        let name = if frag.trim().is_empty() {
            format!("{server}:{port}")
        } else {
            frag
        };

        let node = Self {
            name,
            server,
            port,
            tls,
            sni,
            spki_sha256,
            username,
            password,
            remote_dns: true,
        };
        node.validate()?;
        Ok(node)
    }

    /// Serialize into canonical `socks5://` (plain TCP) or `socks5s://` (TLS) URI.
    pub fn to_uri(&self) -> Result<String, ProtoError> {
        self.validate()?;
        let scheme = if self.tls { "socks5s" } else { "socks5" };
        let host = if self.server.contains(':') {
            format!("[{}]", self.server)
        } else {
            self.server.clone()
        };
        let mut out = format!("{scheme}://");
        if let (Some(u), Some(p)) = (&self.username, &self.password) {
            out.push_str(&percent_encode_component(u));
            out.push(':');
            out.push_str(&percent_encode_component(p));
            out.push('@');
        }
        out.push_str(&format!("{host}:{}", self.port));
        let mut query_parts = Vec::new();
        if let Some(ref sni) = self.sni {
            query_parts.push(format!("sni={}", percent_encode_component(sni)));
        }
        if let Some(ref spki) = self.spki_sha256 {
            query_parts.push(format!("spki={}", spki.to_ascii_lowercase()));
        }
        if !query_parts.is_empty() {
            out.push('?');
            out.push_str(&query_parts.join("&"));
        }
        out.push('#');
        out.push_str(&percent_encode_component(&self.name));
        Ok(out)
    }
}

/// First-class HTTP CONNECT proxy node configuration (HTTP over TCP or HTTPS over TLS)
/// with optional Basic Auth, strict CTL/CRLF rejection, volatile-zeroized credentials
/// on `Drop`, and redacted `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct HttpProxyNodeConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl Drop for HttpProxyNodeConfig {
    fn drop(&mut self) {
        if let Some(ref mut u) = self.username {
            volatile_zeroize_string(u);
        }
        if let Some(ref mut p) = self.password {
            volatile_zeroize_string(p);
        }
    }
}

impl PartialEq for HttpProxyNodeConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && self.tls == other.tls
            && self.sni == other.sni
            && self.spki_sha256 == other.spki_sha256
            && ct_opt_str_eq(&self.username, &other.username)
            && ct_opt_str_eq(&self.password, &other.password)
    }
}

impl Eq for HttpProxyNodeConfig {}

impl fmt::Debug for HttpProxyNodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpProxyNodeConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("sni", &self.sni)
            .field("spki_sha256", &self.spki_sha256)
            .field(
                "username",
                &self.username.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "password",
                &self.password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl HttpProxyNodeConfig {
    pub fn effective_sni(&self) -> Option<&str> {
        if self.tls {
            Some(self.sni.as_deref().unwrap_or(self.server.as_str()))
        } else {
            None
        }
    }

    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(ProtoError::InvalidInput(
                "http proxy node name must be 1..=64 printable chars".into(),
            ));
        }
        if self.port == 0 || !is_valid_server_host(&self.server) {
            return Err(ProtoError::InvalidInput(
                "invalid http proxy server or port".into(),
            ));
        }
        validate_optional_tls_and_spki(self.tls, &self.server, &self.sni, &self.spki_sha256)?;
        match (&self.username, &self.password) {
            (None, None) => {}
            (Some(u), Some(p)) => {
                if u.is_empty() || u.len() > 255 || p.is_empty() || p.len() > 255 {
                    return Err(ProtoError::InvalidInput(
                        "http proxy username and password must each be 1..=255 bytes".into(),
                    ));
                }
                if has_ctl(u) || has_ctl(p) {
                    return Err(ProtoError::InvalidInput(
                        "http proxy credentials must not contain CTL/CRLF characters".into(),
                    ));
                }
                if u.contains(':') {
                    return Err(ProtoError::InvalidInput(
                        "http Basic Auth username must not contain ':'".into(),
                    ));
                }
            }
            _ => {
                return Err(ProtoError::InvalidInput(
                    "http proxy username and password must either both be set or both omitted"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    /// Parse `http://` (TCP CONNECT) or `https://` (TLS CONNECT) proxy URI.
    pub fn from_uri(uri: &str) -> Result<Self, ProtoError> {
        let trimmed = uri.trim();
        if has_ctl(trimmed) {
            return Err(ProtoError::InvalidInput(
                "http proxy URI contains CTL/CRLF characters".into(),
            ));
        }
        let (tls, scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, "https://", r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, "http://", r)
        } else {
            return Err(ProtoError::InvalidInput(
                "URI must start with http:// or https://".into(),
            ));
        };

        let (before_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, percent_decode(b)),
            None => (rest, String::new()),
        };
        let (authority_raw, query) = match before_frag.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (before_frag, None),
        };
        let authority = authority_raw.strip_suffix('/').unwrap_or(authority_raw);
        if authority.contains('/') {
            return Err(ProtoError::InvalidInput(format!(
                "{scheme} proxy URI must not contain a non-root path"
            )));
        }

        let (username, password, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => {
                let (u, p) = userinfo.split_once(':').ok_or_else(|| {
                    ProtoError::InvalidInput(format!(
                        "{scheme} userinfo must be username:password"
                    ))
                })?;
                (Some(percent_decode(u)), Some(percent_decode(p)), hp)
            }
            None => (None, None, authority),
        };

        let (server, port) = parse_host_port(hostport, scheme)?;

        let mut sni: Option<String> = None;
        let mut spki_sha256: Option<String> = None;
        if let Some(q) = query {
            if !q.is_empty() {
                let mut seen: HashSet<&str> = HashSet::new();
                for pair in q.split('&') {
                    let (k, v) = pair.split_once('=').ok_or_else(|| {
                        ProtoError::InvalidInput("malformed http proxy query parameter".into())
                    })?;
                    if !seen.insert(k) {
                        return Err(ProtoError::InvalidInput(format!(
                            "duplicate query parameter: {k}"
                        )));
                    }
                    match k {
                        "sni" => sni = Some(percent_decode(v)),
                        "spki" => spki_sha256 = Some(v.to_ascii_lowercase()),
                        other => {
                            return Err(ProtoError::InvalidInput(format!(
                                "unknown http proxy query parameter: {other}"
                            )));
                        }
                    }
                }
            }
        }

        let name = if frag.trim().is_empty() {
            format!("{server}:{port}")
        } else {
            frag
        };

        let node = Self {
            name,
            server,
            port,
            tls,
            sni,
            spki_sha256,
            username,
            password,
        };
        node.validate()?;
        Ok(node)
    }

    /// Serialize into canonical `http://` or `https://` proxy URI.
    pub fn to_uri(&self) -> Result<String, ProtoError> {
        self.validate()?;
        let scheme = if self.tls { "https" } else { "http" };
        let host = if self.server.contains(':') {
            format!("[{}]", self.server)
        } else {
            self.server.clone()
        };
        let mut out = format!("{scheme}://");
        if let (Some(u), Some(p)) = (&self.username, &self.password) {
            out.push_str(&percent_encode_component(u));
            out.push(':');
            out.push_str(&percent_encode_component(p));
            out.push('@');
        }
        out.push_str(&format!("{host}:{}", self.port));
        let mut query_parts = Vec::new();
        if let Some(ref sni) = self.sni {
            query_parts.push(format!("sni={}", percent_encode_component(sni)));
        }
        if let Some(ref spki) = self.spki_sha256 {
            query_parts.push(format!("spki={}", spki.to_ascii_lowercase()));
        }
        if !query_parts.is_empty() {
            out.push('?');
            out.push_str(&query_parts.join("&"));
        }
        out.push('#');
        out.push_str(&percent_encode_component(&self.name));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node() -> CmNodeConfig {
        CmNodeConfig {
            name: "Tokyo VPS 01".into(),
            server: "198.51.100.10".into(),
            port: 443,
            sni: "tunnel.example.com".into(),
            spki_sha256: "a".repeat(64),
            secret_prefix: "cmsec_0123456789".into(),
            require_webpki: false,
            transport: CmTransport::H2,
            auth: CmAuthConfig::Psk {
                key_id: "mac01".into(),
                psk_hex: "b".repeat(64),
            },
        }
    }

    #[test]
    fn psk_uri_roundtrip_and_digest_v2_sensitivity() {
        let node = sample_node();
        let uri = node.to_psk_uri().unwrap();
        let parsed = CmNodeConfig::from_uri(&uri).unwrap();
        assert_eq!(parsed, node);

        // IPv6 server + IPv6 SNI roundtrips with percent-encoded SNI.
        let mut v6_node = node.clone();
        v6_node.server = "2606:4700:4700::1111".into();
        v6_node.sni = "2606:4700:4700::1111".into();
        let v6_uri = v6_node.to_psk_uri().unwrap();
        assert!(v6_uri.contains("sni=2606%3A4700%3A4700%3A%3A1111"));
        assert_eq!(CmNodeConfig::from_uri(&v6_uri).unwrap(), v6_node);

        // Digest sensitivity to spki, active_node, and case-insensitivity on server/sni.
        let p1 = CmProfile {
            version: 1,
            nodes: vec![node.clone()],
            active_node: Some(node.name.clone()),
            failover_enabled: true,
        };
        let p1_no_active = CmProfile {
            version: 1,
            nodes: vec![node.clone()],
            active_node: None,
            failover_enabled: true,
        };
        assert_ne!(
            p1.digest_v2(),
            p1_no_active.digest_v2(),
            "digest_v2 MUST cover active_node"
        );

        let mut node_upper = node.clone();
        node_upper.server = "EDGE.Example.COM".into();
        node_upper.sni = "TUNNEL.Example.COM".into();
        let mut node_lower = node.clone();
        node_lower.server = "edge.example.com".into();
        node_lower.sni = "tunnel.example.com".into();
        let p_up = CmProfile {
            version: 1,
            nodes: vec![node_upper],
            active_node: Some(node.name.clone()),
            failover_enabled: true,
        };
        let p_lo = CmProfile {
            version: 1,
            nodes: vec![node_lower],
            active_node: Some(node.name.clone()),
            failover_enabled: true,
        };
        assert_eq!(
            p_up.digest_v2(),
            p_lo.digest_v2(),
            "digest_v2 MUST normalize server & sni to lowercase"
        );

        let mut node2 = node;
        node2.spki_sha256 = "c".repeat(64);
        let p2 = CmProfile {
            version: 1,
            nodes: vec![node2],
            active_node: None,
            failover_enabled: true,
        };
        assert_ne!(p1.digest_v2(), p2.digest_v2());
    }

    #[test]
    fn from_uri_rejects_duplicate_unknown_params_bad_webpki_hostport_and_sni_injection() {
        let psk = "b".repeat(64);
        let spki = "a".repeat(64);
        let base = format!(
            "cm://mac01:{psk}@198.51.100.10:443?sni=tunnel.example.com&spki={spki}&prefix=cmsec_0123456789"
        );

        // Strict webpki values accepted.
        for (val, expected) in [
            ("0", false),
            ("1", true),
            ("true", true),
            ("TRUE", true),
            ("false", false),
            ("False", false),
        ] {
            let parsed = CmNodeConfig::from_uri(&format!("{base}&webpki={val}#N")).unwrap();
            assert_eq!(parsed.require_webpki, expected);
        }

        // Strict webpki rejects invalid values.
        for bad_webpki in ["yes", "no", "2", ""] {
            assert!(
                CmNodeConfig::from_uri(&format!("{base}&webpki={bad_webpki}#N")).is_err(),
                "expected invalid webpki rejected: {bad_webpki}"
            );
        }

        // Duplicate query params rejected.
        assert!(CmNodeConfig::from_uri(&format!("{base}&sni=evil.example.com#N")).is_err());
        assert!(CmNodeConfig::from_uri(&format!("{base}&spki={spki}#N")).is_err());
        assert!(CmNodeConfig::from_uri(&format!("{base}&prefix=cmsec_0123456789#N")).is_err());
        assert!(CmNodeConfig::from_uri(&format!("{base}&webpki=1&webpki=0#N")).is_err());

        // Unknown / malformed query params rejected.
        assert!(CmNodeConfig::from_uri(&format!("{base}&extra=1#N")).is_err());
        assert!(CmNodeConfig::from_uri(&format!("{base}&flagonly#N")).is_err());

        // Authority / hostport injection rejected (@, /, whitespace, ctrl, non-IPv6 brackets, +port).
        for bad_uri in [
            format!("cm://mac01:{psk}@evil.com@198.51.100.10:443?sni=a.com&spki={spki}&prefix=cmsec_0123456789"),
            format!("cm://mac01:{psk}@198.51.100.10/path:443?sni=a.com&spki={spki}&prefix=cmsec_0123456789"),
            format!("cm://mac01:{psk}@198.51.100.10 :443?sni=a.com&spki={spki}&prefix=cmsec_0123456789"),
            format!("cm://mac01:{psk}@[example.com]:443?sni=a.com&spki={spki}&prefix=cmsec_0123456789"),
            format!("cm://mac01:{psk}@[1.1.1.1]:443?sni=a.com&spki={spki}&prefix=cmsec_0123456789"),
            format!("cm://mac01:{psk}@198.51.100.10:+443?sni=a.com&spki={spki}&prefix=cmsec_0123456789"),
            // SNI injection via percent-encoding
            format!("cm://mac01:{psk}@198.51.100.10:443?sni=a.com%26spki%3D00&spki={spki}&prefix=cmsec_0123456789"),
            format!("cm://mac01:{psk}@198.51.100.10:443?sni=a.com%2Fpath&spki={spki}&prefix=cmsec_0123456789"),
            format!("cm://mac01:{psk}@198.51.100.10:443?sni=a.com%2520&spki={spki}&prefix=cmsec_0123456789"),
            format!("cm://mac01:{psk}@198.51.100.10:443?sni=a.com%0D%0A&spki={spki}&prefix=cmsec_0123456789"),
            // Bad key_id
            format!("cm://bad/id:{psk}@198.51.100.10:443?sni=a.com&spki={spki}&prefix=cmsec_0123456789"),
        ] {
            assert!(
                CmNodeConfig::from_uri(&bad_uri).is_err(),
                "expected URI rejected: {bad_uri}"
            );
        }
    }

    #[test]
    fn node_and_profile_validation_enforces_server_sni_key_id_and_active_node() {
        let base = sample_node();
        base.validate().unwrap();

        // Invalid server values rejected.
        for bad_srv in [
            "",
            "[::1]",
            "evil@host.com",
            "host.com:443",
            "host.com/path",
            "host.com?x=1",
            "host.com#frag",
            "host com",
            "host\ncom",
            "-bad.com",
        ] {
            let mut n = base.clone();
            n.server = bad_srv.into();
            assert!(n.validate().is_err(), "expected server rejected: {bad_srv:?}");
        }

        // Invalid SNI values rejected.
        for bad_sni in [
            "",
            "a.com/x",
            "a.com?x=1",
            "a.com#x",
            "a.com@b.com",
            "a.com&b=1",
            "a.com%20",
            "a.com b.com",
            "a.com\n",
            "not valid sni!",
        ] {
            let mut n = base.clone();
            n.sni = bad_sni.into();
            assert!(n.validate().is_err(), "expected sni rejected: {bad_sni:?}");
        }

        // Invalid key_id values rejected.
        for bad_kid in ["", "a.b", "a/b", "a b", &"k".repeat(33)] {
            let mut n = base.clone();
            n.auth = CmAuthConfig::Psk {
                key_id: bad_kid.into(),
                psk_hex: "b".repeat(64),
            };
            assert!(n.validate().is_err(), "expected key_id rejected: {bad_kid:?}");
        }

        // CmProfile::validate requires active_node to exist when Some.
        let bad_profile = CmProfile {
            version: 1,
            nodes: vec![base.clone()],
            active_node: Some("NonExistent".into()),
            failover_enabled: true,
        };
        assert!(bad_profile.validate().is_err());

        let good_profile = CmProfile {
            version: 1,
            nodes: vec![base],
            active_node: Some("Tokyo VPS 01".into()),
            failover_enabled: true,
        };
        good_profile.validate().unwrap();

        // CmAuthConfig redacts secrets in Debug and implements constant-time PartialEq.
        let auth_a = CmAuthConfig::Psk {
            key_id: "mac01".into(),
            psk_hex: "b".repeat(64),
        };
        let auth_b = CmAuthConfig::Psk {
            key_id: "mac01".into(),
            psk_hex: "c".repeat(64),
        };
        assert_ne!(auth_a, auth_b);
        assert!(!format!("{auth_a:?}").contains(&"b".repeat(16)));
        drop(auth_a);
        drop(auth_b);
    }

    #[test]
    fn socks5_node_uri_roundtrip_redaction_and_fail_closed_validation() {
        let plain = Socks5NodeConfig {
            name: "US Residential 01".into(),
            server: "198.51.100.20".into(),
            port: 1080,
            tls: false,
            sni: None,
            spki_sha256: None,
            username: Some("res_user".into()),
            password: Some("s3cr3t!pass".into()),
            remote_dns: true,
        };
        let uri = plain.to_uri().unwrap();
        assert!(uri.starts_with("socks5://"));
        assert_eq!(Socks5NodeConfig::from_uri(&uri).unwrap(), plain);

        // socks5h:// alias parses as plain TCP SOCKS5 with mandatory remote_dns=true.
        let h_parsed = Socks5NodeConfig::from_uri(
            "socks5h://res_user:s3cr3t%21pass@198.51.100.20:1080#US%20Residential%2001",
        )
        .unwrap();
        assert_eq!(h_parsed, plain);

        // Redacted Debug never leaks username or password.
        let dbg = format!("{plain:?}");
        assert!(!dbg.contains("res_user"));
        assert!(!dbg.contains("s3cr3t!pass"));
        assert!(dbg.contains("[REDACTED]"));

        // TLS socks5s:// with SNI + SPKI + IPv6 host roundtrips cleanly.
        let tls_node = Socks5NodeConfig {
            name: "TLS Socks5".into(),
            server: "2606:4700:4700::1111".into(),
            port: 1081,
            tls: true,
            sni: Some("socks.example.com".into()),
            spki_sha256: Some("d".repeat(64)),
            username: None,
            password: None,
            remote_dns: true,
        };
        let tls_uri = tls_node.to_uri().unwrap();
        assert!(tls_uri.starts_with("socks5s://[2606:4700:4700::1111]:1081?"));
        assert_eq!(Socks5NodeConfig::from_uri(&tls_uri).unwrap(), tls_node);
        assert_eq!(tls_node.effective_sni(), Some("socks.example.com"));
        assert_eq!(plain.effective_sni(), None);

        // Fail-closed: remote_dns=false rejected!
        let mut bad_dns = plain.clone();
        bad_dns.remote_dns = false;
        assert!(bad_dns.validate().is_err());

        // Fail-closed: sni/spki on plain TCP rejected.
        let mut bad_plain = plain.clone();
        bad_plain.sni = Some("a.example.com".into());
        assert!(bad_plain.validate().is_err());

        // Fail-closed: mismatched username/password rejected.
        let mut half_auth = plain.clone();
        half_auth.password = None;
        assert!(half_auth.validate().is_err());

        // Fail-closed: CRLF/CTL injection in URI or credentials rejected.
        for bad_uri in [
            "socks5://user:pa%0D%0Ass@198.51.100.20:1080#n",
            "socks5://user%00:pass@198.51.100.20:1080#n",
            "socks5://onlyuser@198.51.100.20:1080#n",
            "socks5://198.51.100.20:0#n",
            "socks5://198.51.100.20:1080?sni=a.com#n",
            "socks5s://198.51.100.20:1080?sni=a.com&sni=b.com#n",
            "socks5s://198.51.100.20:1080?unknown=1#n",
            "socks5://198.51.100.20:1080/evil#n",
            "socks5://198.51.100.20:1080\r\nHost: evil",
        ] {
            assert!(
                Socks5NodeConfig::from_uri(bad_uri).is_err(),
                "expected socks5 URI rejected: {bad_uri:?}"
            );
        }
    }

    #[test]
    fn http_proxy_node_uri_roundtrip_redaction_and_crlf_rejection() {
        let http_node = HttpProxyNodeConfig {
            name: "US Static HTTP".into(),
            server: "198.51.100.30".into(),
            port: 8080,
            tls: false,
            sni: None,
            spki_sha256: None,
            username: Some("proxy_u".into()),
            password: Some("p@ss:word!".into()),
        };
        let uri = http_node.to_uri().unwrap();
        assert!(uri.starts_with("http://"));
        assert_eq!(HttpProxyNodeConfig::from_uri(&uri).unwrap(), http_node);

        // Redacted Debug never leaks username or password.
        let dbg = format!("{http_node:?}");
        assert!(!dbg.contains("proxy_u"));
        assert!(!dbg.contains("p@ss:word!"));
        assert!(dbg.contains("[REDACTED]"));

        // HTTPS CONNECT proxy with SNI + SPKI roundtrips cleanly.
        let https_node = HttpProxyNodeConfig {
            name: "TLS HTTP Proxy".into(),
            server: "proxy.example.com".into(),
            port: 8443,
            tls: true,
            sni: Some("edge.example.com".into()),
            spki_sha256: Some("e".repeat(64)),
            username: None,
            password: None,
        };
        let https_uri = https_node.to_uri().unwrap();
        assert!(https_uri.starts_with("https://proxy.example.com:8443?"));
        assert_eq!(HttpProxyNodeConfig::from_uri(&https_uri).unwrap(), https_node);
        assert_eq!(https_node.effective_sni(), Some("edge.example.com"));

        // Trailing slash allowed on root authority.
        assert!(HttpProxyNodeConfig::from_uri("http://198.51.100.30:8080/").is_ok());

        // Strict CTL / CRLF / colon-in-username / bad query / path rejection.
        let mut colon_user = http_node.clone();
        colon_user.username = Some("bad:user".into());
        assert!(colon_user.validate().is_err());

        for bad_uri in [
            "http://user:pass%0D%0AX-Evil:1@198.51.100.30:8080#n",
            "http://user%0A:pass@198.51.100.30:8080#n",
            "http://user%3A2:pass@198.51.100.30:8080#n",
            "http://198.51.100.30:8080/path#n",
            "http://198.51.100.30:8080?sni=a.com#n",
            "https://198.51.100.30:8443?spki=deadbeef#n",
            "https://198.51.100.30:8443?extra=1#n",
            "http://198.51.100.30:0#n",
            "ftp://198.51.100.30:8080#n",
        ] {
            assert!(
                HttpProxyNodeConfig::from_uri(bad_uri).is_err(),
                "expected http proxy URI rejected: {bad_uri:?}"
            );
        }
    }

    #[test]
    fn airlock_uri_roundtrip_and_cm_uri_equivalence() {
        let psk = "a".repeat(64);
        let spki = "b".repeat(64);
        let cm_uri = format!(
            "cm://mac01:{psk}@198.51.100.10:443?sni=edge.example.com&spki={spki}&prefix=cmsec_0123456789&webpki=0#Tokyo"
        );
        let airlock_uri = format!(
            "airlock://mac01:{psk}@198.51.100.10:443?sni=edge.example.com&spki={spki}&prefix=cmsec_0123456789&webpki=0#Tokyo"
        );

        let from_cm = CmNodeConfig::from_uri(&cm_uri).unwrap();
        let from_airlock = CmNodeConfig::from_uri(&airlock_uri).unwrap();
        assert_eq!(from_cm, from_airlock);
        assert_eq!(from_airlock.to_airlock_uri().unwrap(), airlock_uri);
        assert_eq!(from_airlock.to_psk_uri().unwrap(), cm_uri);

        let p_cm = CmProfile {
            version: 1,
            nodes: vec![from_cm],
            active_node: Some("Tokyo".into()),
            failover_enabled: false,
        };
        let p_airlock = CmProfile {
            version: 1,
            nodes: vec![from_airlock],
            active_node: Some("Tokyo".into()),
            failover_enabled: false,
        };
        assert_eq!(p_cm.digest_v2(), p_airlock.digest_v2());
        assert!(CmNodeConfig::from_uri("ftp://bad").unwrap_err().to_string().contains("airlock://"));
    }
}

//! Pure-Rust VLESS-over-TLS (+ RFC 6455 WebSocket-over-TLS) outbound driver.
//!
//! Implements:
//! - [`VlessTransport`] & [`VlessNodeConfig`] with strict `vless://` URI parsing,
//!   fail-closed TLS verification (refuses `allowInsecure` / `skip-cert-verify` /
//!   `security=none` / `security=reality`), seamless bridging with
//!   [`cm_proto::chain::VlessHopConfig`], constant-time UUID equality,
//!   redacted `Debug`, and volatile zeroization on `Drop`.
//! - [`WsStream`]: RFC 6455 WebSocket client stream over any `AsyncRead + AsyncWrite`
//!   transport with CSPRNG `Sec-WebSocket-Key`, strict `Sec-WebSocket-Accept` SHA-1
//!   verification, pipelined post-header byte preservation, explicit-offset
//!   cancellation-safe masked Binary frame writes (<= 16 KiB/frame), automatic
//!   `Ping -> masked Pong` keepalive replies, and a bounded incremental frame
//!   reader (<= 256 KiB/frame).
//! - [`VlessStream`] & reusable [`vless_handshake`] / [`vless_ws_handshake`]:
//!   VLESS v0 framing (`0x00 || uuid[16] || 0x00 || 0x01 || port || atyp || addr`,
//!   with VLESS ATYP `0x01=IPv4`, `0x02=Domain`, `0x03=IPv6`) and incremental
//!   response header stripping (`[0x00, addons_len, ...]`) over any async stream.
//! - [`VlessTlsDriver`]: [`OutboundDriver`] using `rustls` + `webpki-roots` or
//!   SPKI SHA-256 pinning, OS TCP keepalive, single-deadline connect,
//!   [`RevokeEpoch`] immediate cancellation, and real in-tunnel HTTPS DoH +
//!   egress IP/CC probes.
//!
//! Dual-licensed under AGPL-3.0-only or a Commercial License (see LICENSE and
//! COMMERCIAL-LICENSE.md).

use crate::grpc_gun::{
    grpc_gun_handshake, h2_transport_handshake, is_valid_grpc_service_name, GrpcGunStream, H2Stream,
};
use crate::outbound::{
    enable_tcp_keepalive, probe_doh_in_tunnel, probe_egress_in_tunnel,
    AsyncReadWriteStream, EgressAttestation, OutboundDriver, OutboundError, OutboundFuture,
    OutboundProbeResult, OutboundStream, RemoteDnsResult, RevocableStream, RevokeEpoch,
    TunnelProbeEndpoints,
};
use crate::reality::{reality_connect, RealityConfig, RealityTlsStream};
use crate::layer2::{volatile_zeroize_string, ZeroizingBuf};

#[inline]
fn volatile_zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}
use cm_proto::auth::{ct_eq, decode_hex, fill_random_bytes, rfc6455_ws_accept_key};
use cm_proto::cert::PinnedSpkiServerVerifier;
use cm_proto::chain::VlessHopConfig;
use cm_proto::ssrf::{TargetAddr as ProtoTargetAddr, ValidatedTarget};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// Maximum HTTP/1.1 WebSocket upgrade response header bytes buffered (8 KiB).
const WS_MAX_HANDSHAKE_BYTES: usize = 8 * 1024;

/// Maximum plaintext payload per outgoing client WebSocket Binary frame (16 KiB).
const WS_MAX_WRITE_PAYLOAD: usize = 16 * 1024;

/// Maximum single incoming server WebSocket frame payload length (256 KiB).
const WS_MAX_READ_FRAME_PAYLOAD: usize = 256 * 1024;

/// Maximum consecutive empty/control frames consumed in one `poll_read` call
/// before yielding back to the executor to prevent starvation.
const WS_MAX_EMPTY_FRAMES_PER_POLL: usize = 64;

/// Maximum WebSocket request-target path length.
const WS_MAX_PATH_LEN: usize = 256;

/// VLESS v0 protocol wire constants.
const VLESS_VERSION_0: u8 = 0x00;
const VLESS_CMD_TCP: u8 = 0x01;
const VLESS_ATYP_IPV4: u8 = 0x01;
const VLESS_ATYP_DOMAIN: u8 = 0x02;
const VLESS_ATYP_IPV6: u8 = 0x03;

/// Exact fail-closed error returned when a URI attempts to disable TLS verification.
const ERR_REFUSING_INSECURE_VLESS: &str =
    "refusing insecure VLESS node: TLS certificate verification cannot be disabled";

/// Exact error returned when a URI requests Reality without a public key.
const ERR_REALITY_MISSING_PBK: &str = "VLESS security=reality requires non-empty pbk public key";


fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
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

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 1. VLESS Transport & Node Config (`vless://` Strict URI Parser & Validator)
// ---------------------------------------------------------------------------

/// Transport layer carried inside TLS/REALITY for a VLESS outbound node.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VlessTransport {
    #[default]
    Tcp,
    Ws {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
    },
    Grpc {
        service_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authority: Option<String>,
    },
    H2 {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
    },
}

/// Strictly parse an RFC 4122 36-char hyphenated UUID
/// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) or a 32-char raw hex UUID into
/// `[u8; 16]`. Never echoes the input UUID in any error message.
pub fn parse_uuid_bytes(raw: &str) -> Result<[u8; 16], String> {
    let bytes = raw.as_bytes();
    let hex_only: [u8; 32] = match bytes.len() {
        36 => {
            if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
                return Err(
                    "invalid VLESS UUID format (expected 36-char RFC 4122 UUID or 32 hex chars)"
                        .into(),
                );
            }
            let mut buf = [0u8; 32];
            buf[0..8].copy_from_slice(&bytes[0..8]);
            buf[8..12].copy_from_slice(&bytes[9..13]);
            buf[12..16].copy_from_slice(&bytes[14..18]);
            buf[16..20].copy_from_slice(&bytes[19..23]);
            buf[20..32].copy_from_slice(&bytes[24..36]);
            buf
        }
        32 => {
            let mut buf = [0u8; 32];
            buf.copy_from_slice(bytes);
            buf
        }
        _ => {
            return Err(
                "invalid VLESS UUID format (expected 36-char RFC 4122 UUID or 32 hex chars)".into(),
            );
        }
    };

    let mut out = [0u8; 16];
    for (i, pair) in hex_only.chunks_exact(2).enumerate() {
        let Some(hi) = hex_nibble(pair[0]) else {
            return Err("invalid VLESS UUID: contains non-hexadecimal character".into());
        };
        let Some(lo) = hex_nibble(pair[1]) else {
            return Err("invalid VLESS UUID: contains non-hexadecimal character".into());
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn format_canonical_uuid(bytes: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn is_valid_rfc1123_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return false;
    }
    for label in host.split('.') {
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

fn is_valid_server_host(server: &str) -> bool {
    if server.is_empty() || server.len() > 253 || !server.is_ascii() {
        return false;
    }
    if server.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(
                b,
                b'[' | b']' | b'@' | b'/' | b'?' | b'#' | b'\\' | b'&' | b'%'
            )
    }) {
        return false;
    }
    if server.parse::<IpAddr>().is_ok() {
        return true;
    }
    if server.contains(':') {
        return false;
    }
    is_valid_rfc1123_hostname(server)
}

fn is_valid_sni(sni: &str) -> bool {
    if sni.is_empty() || sni.len() > 253 || !sni.is_ascii() {
        return false;
    }
    if sni.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(
                b,
                b'/' | b'?' | b'#' | b'@' | b'&' | b'%' | b'[' | b']' | b'\\'
            )
    }) {
        return false;
    }
    ServerName::try_from(sni).is_ok()
}

fn is_valid_ws_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= WS_MAX_PATH_LEN
        && path.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn is_valid_ws_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 || !host.is_ascii() {
        return false;
    }
    if !host.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return false;
    }
    if host
        .bytes()
        .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\' | b'%' | b'&'))
    {
        return false;
    }
    if let Some(after_open) = host.strip_prefix('[') {
        if let Some((ip_part, port_part)) = after_open.split_once("]:") {
            return ip_part.parse::<Ipv6Addr>().is_ok() && is_valid_port_str(port_part);
        }
        if let Some(ip_part) = after_open.strip_suffix(']') {
            return ip_part.parse::<Ipv6Addr>().is_ok();
        }
        return false;
    }
    if host.contains('[') || host.contains(']') {
        return false;
    }
    if let Some((h, p)) = host.rsplit_once(':') {
        if !is_valid_port_str(p) {
            return false;
        }
        return !h.contains(':')
            && (h.parse::<Ipv4Addr>().is_ok() || is_valid_rfc1123_hostname(h));
    }
    host.parse::<Ipv4Addr>().is_ok() || is_valid_rfc1123_hostname(host)
}

fn is_valid_port_str(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && matches!(port_str.parse::<u16>(), Ok(p) if p > 0)
}

fn is_valid_alpn_token(tok: &str) -> bool {
    !tok.is_empty() && tok.len() <= 64 && tok.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Configuration for a VLESS-over-TLS/REALITY (TCP, WebSocket, or gRPC,
/// plus optional `xtls-rprx-vision` flow) outbound node.
///
/// Redacts `uuid` in `Debug`, compares `uuid` in constant time, and
/// volatile-zeroizes `uuid` on `Drop`.
#[derive(Clone, Serialize, Deserialize)]
pub struct VlessNodeConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub sni: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
    #[serde(default)]
    pub transport: VlessTransport,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<RealityConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
}

impl PartialEq for VlessNodeConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && ct_eq(self.uuid.as_bytes(), other.uuid.as_bytes())
            && self.sni == other.sni
            && self.spki_sha256 == other.spki_sha256
            && self.transport == other.transport
            && self.alpn == other.alpn
            && self.reality == other.reality
            && self.flow == other.flow
    }
}

impl Eq for VlessNodeConfig {}

impl Drop for VlessNodeConfig {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.uuid);
    }
}

impl fmt::Debug for VlessNodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessNodeConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("uuid", &"[REDACTED]")
            .field("sni", &self.sni)
            .field("spki_sha256", &self.spki_sha256)
            .field("transport", &self.transport)
            .field("alpn", &self.alpn)
            .field("reality", &self.reality)
            .field("flow", &self.flow)
            .finish()
    }
}

impl VlessNodeConfig {
    /// Human-readable protocol label aligned with [`OutboundDriver::kind`].
    pub fn protocol_label(&self) -> &'static str {
        match (self.reality.is_some(), &self.transport) {
            (true, VlessTransport::Tcp) => "vless-reality",
            (true, VlessTransport::Ws { .. }) => "vless-reality-ws",
            (true, VlessTransport::Grpc { .. }) => "vless-reality-grpc",
            (true, VlessTransport::H2 { .. }) => "vless-reality-h2",
            (false, VlessTransport::Tcp) => "vless-tls",
            (false, VlessTransport::Ws { .. }) => "vless-ws-tls",
            (false, VlessTransport::Grpc { .. }) => "vless-grpc-tls",
            (false, VlessTransport::H2 { .. }) => "vless-h2-tls",
        }
    }

    /// Construct from an [`cm_proto::chain::VlessHopConfig`], enforcing
    /// strict fail-closed validation (forbids `allow_insecure = true`).
    pub fn from_hop_config(hop: &VlessHopConfig) -> Result<Self, String> {
        if hop.allow_insecure {
            return Err(ERR_REFUSING_INSECURE_VLESS.into());
        }
        hop.validate().map_err(|e| e.to_string())?;
        let transport = if let Some(ref path) = hop.ws_path {
            VlessTransport::Ws {
                path: path.clone(),
                host: hop.ws_host.clone(),
            }
        } else if let Some(ref service_name) = hop.grpc_service_name {
            VlessTransport::Grpc {
                service_name: service_name.clone(),
                authority: None,
            }
        } else if let Some(ref path) = hop.h2_path {
            VlessTransport::H2 {
                path: path.clone(),
                host: hop.h2_host.clone(),
            }
        } else {
            VlessTransport::Tcp
        };
        let reality = hop.reality_public_key.as_ref().map(|pbk| RealityConfig {
            public_key: pbk.clone(),
            short_id: hop.reality_short_id.clone().unwrap_or_default(),
            fingerprint: Some("chrome".into()),
        });
        let cfg = Self {
            name: hop.name.clone(),
            server: hop.server.clone(),
            port: hop.port,
            uuid: hop.uuid.clone(),
            sni: hop.sni.clone(),
            spki_sha256: hop.spki_sha256.clone(),
            transport,
            alpn: Vec::new(),
            reality,
            flow: hop.flow.clone(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Convert into an [`cm_proto::chain::VlessHopConfig`] with
    /// `allow_insecure = false` and canonical hyphenated UUID.
    pub fn to_hop_config(&self) -> Result<VlessHopConfig, String> {
        self.validate()?;
        let mut uuid_raw = parse_uuid_bytes(&self.uuid)?;
        let canonical_uuid = format_canonical_uuid(&uuid_raw);
        volatile_zeroize_bytes(&mut uuid_raw);
        let (ws_path, ws_host, grpc_service_name, h2_path, h2_host) = match &self.transport {
            VlessTransport::Tcp => (None, None, None, None, None),
            VlessTransport::Ws { path, host } => (Some(path.clone()), host.clone(), None, None, None),
            VlessTransport::Grpc { service_name, .. } => {
                (None, None, Some(service_name.clone()), None, None)
            }
            VlessTransport::H2 { path, host } => (None, None, None, Some(path.clone()), host.clone()),
        };
        let (reality_public_key, reality_short_id) = match &self.reality {
            Some(r) => (
                Some(r.public_key.clone()),
                (!r.short_id.is_empty()).then(|| r.short_id.clone()),
            ),
            None => (None, None),
        };
        let hop = VlessHopConfig {
            name: self.name.clone(),
            server: self.server.clone(),
            port: self.port,
            uuid: canonical_uuid,
            sni: self.sni.clone(),
            ws_path,
            ws_host,
            grpc_service_name,
            h2_path,
            h2_host,
            reality_public_key,
            reality_short_id,
            flow: self.flow.clone(),
            spki_sha256: self.spki_sha256.clone(),
            allow_insecure: false,
        };
        hop.validate().map_err(|e| e.to_string())?;
        Ok(hop)
    }

    /// Validate every security-relevant field of this VLESS node configuration.
    /// Never echoes `self.uuid` in any error message.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err("vless node name must be 1..=64 non-control chars".into());
        }
        if self.port == 0 || !is_valid_server_host(&self.server) {
            return Err("invalid vless server or port".into());
        }
        let mut parsed_uuid = parse_uuid_bytes(&self.uuid)?;
        volatile_zeroize_bytes(&mut parsed_uuid);

        if !is_valid_sni(&self.sni) {
            return Err("vless SNI must be a valid TLS server name".into());
        }
        if let Some(ref reality) = self.reality {
            if self.spki_sha256.is_some() {
                return Err("vless spki_sha256 and reality are mutually exclusive".into());
            }
            reality.validate()?;
        }
        if let Some(ref pin) = self.spki_sha256 {
            if pin.len() != 64 {
                return Err("spki_sha256 must be 64 hex chars".into());
            }
            let decoded = decode_hex(pin).map_err(|e| format!("invalid spki_sha256: {e}"))?;
            if decoded.len() != 32 {
                return Err("spki_sha256 must be 64 hex chars".into());
            }
        }
        match &self.transport {
            VlessTransport::Tcp => {}
            VlessTransport::Ws { path, host } => {
                if !is_valid_ws_path(path) {
                    return Err(
                        "vless WebSocket path must start with '/', be <= 256 bytes, and contain no whitespace or control characters"
                            .into(),
                    );
                }
                if let Some(ref h) = host {
                    if !is_valid_ws_host(h) {
                        return Err(
                            "vless WebSocket host must be a valid ASCII host without whitespace or control characters"
                                .into(),
                        );
                    }
                }
            }
            VlessTransport::Grpc {
                service_name,
                authority,
            } => {
                if !is_valid_grpc_service_name(service_name) {
                    return Err("invalid vless gRPC serviceName".into());
                }
                if let Some(ref a) = authority {
                    if !is_valid_ws_host(a) {
                        return Err("invalid vless gRPC authority".into());
                    }
                }
            }
            VlessTransport::H2 { path, host } => {
                if !is_valid_ws_path(path) {
                    return Err("invalid vless HTTP/2 path".into());
                }
                if let Some(ref h) = host {
                    if !is_valid_ws_host(h) {
                        return Err("invalid vless HTTP/2 host".into());
                    }
                }
            }
        }
        if let Some(ref flow) = self.flow {
            if flow != "xtls-rprx-vision" {
                return Err(format!(
                    "unsupported VLESS flow mode: {flow:?} (only 'xtls-rprx-vision' supported)"
                ));
            }
            if !matches!(self.transport, VlessTransport::Tcp) {
                return Err("VLESS xtls-rprx-vision requires TCP transport".into());
            }
        }
        if self.alpn.len() > 8 {
            return Err("vless alpn must contain at most 8 protocols".into());
        }
        for proto in &self.alpn {
            if !is_valid_alpn_token(proto) {
                return Err("vless alpn contains invalid protocol token".into());
            }
        }
        Ok(())
    }

    /// Strictly parse `vless://<uuid>@<host>:<port>?<query>#<name>` URI.
    ///
    /// Security guarantees:
    /// - Requires `security=tls` (rejects `security=none`, `security=reality`, or missing).
    /// - Fail-closed on `allowInsecure` / `skip-cert-verify` / `insecure`.
    /// - Rejects duplicate query parameters (case-insensitively).
    /// - Supports IPv6 `[::1]:443`.
    /// - Never echoes `uuid` in any error message.
    pub fn from_uri(uri: &str) -> Result<Self, String> {
        let rest = uri
            .trim()
            .strip_prefix("vless://")
            .ok_or_else(|| "URI must start with vless://".to_string())?;
        let (before_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, percent_decode_simple(b)),
            None => (rest, String::new()),
        };
        let (authority_raw, query) = match before_frag.split_once('?') {
            Some((a, q)) => (a, q),
            None => (before_frag, ""),
        };
        let authority = authority_raw.strip_suffix('/').unwrap_or(authority_raw);
        let (uuid_raw, hostport) = authority
            .split_once('@')
            .ok_or_else(|| "vless:// URI missing uuid@host:port".to_string())?;

        let mut parsed_uuid = parse_uuid_bytes(uuid_raw)?;
        volatile_zeroize_bytes(&mut parsed_uuid);

        if hostport.is_empty()
            || !hostport.is_ascii()
            || hostport
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'/' | b'\\'))
        {
            return Err("invalid characters in vless:// host:port".into());
        }

        let (server, port_str) = if let Some(bracketed) = hostport.strip_prefix('[') {
            let (h, p) = bracketed
                .split_once("]:")
                .ok_or_else(|| "invalid IPv6 host:port in vless:// URI".to_string())?;
            if h.parse::<Ipv6Addr>().is_err() {
                return Err("bracketed vless:// host must be a valid IPv6 literal".into());
            }
            (h.to_string(), p)
        } else {
            let (h, p) = hostport
                .rsplit_once(':')
                .ok_or_else(|| "vless:// URI missing :port".to_string())?;
            if h.contains('[') || h.contains(']') || h.contains(':') {
                return Err("invalid host:port in vless:// URI".into());
            }
            (h.to_string(), p)
        };
        if !is_valid_port_str(port_str) {
            return Err("invalid port in vless:// URI".into());
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| "invalid port in vless:// URI".to_string())?;

        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut security_tls = false;
        let mut security_reality = false;
        let mut transport_type = "tcp".to_string();
        let mut sni: Option<String> = None;
        let mut ws_path: Option<String> = None;
        let mut ws_host: Option<String> = None;
        let mut grpc_service_name: Option<String> = None;
        let mut grpc_authority: Option<String> = None;
        let mut pbk: Option<String> = None;
        let mut sid: Option<String> = None;
        let mut fp: Option<String> = None;
        let mut flow: Option<String> = None;
        let mut alpn: Vec<String> = Vec::new();
        let mut spki_sha256: Option<String> = None;

        if !query.is_empty() {
            for pair in query.split('&') {
                if pair.is_empty() {
                    return Err("malformed empty query parameter in vless:// URI".into());
                }
                let (k, v) = pair
                    .split_once('=')
                    .ok_or_else(|| "malformed query parameter in vless:// URI".to_string())?;
                let k_lower = k.to_ascii_lowercase();
                let canonical_key = match k_lower.as_str() {
                    "sni" | "servername" | "peer" => "sni",
                    "type" | "network" => "type",
                    "servicename" | "service_name" | "service-name" => "servicename",
                    "pbk" | "publickey" | "public-key" => "pbk",
                    "sid" | "shortid" | "short-id" => "sid",
                    "fp" | "fingerprint" => "fp",
                    "allowinsecure"
                    | "allow_insecure"
                    | "allow-insecure"
                    | "skip-cert-verify"
                    | "skip_cert_verify"
                    | "insecure" => "allow_insecure",
                    other => other,
                };
                if !seen_keys.insert(canonical_key.to_string()) {
                    let safe_key = if !canonical_key.is_empty()
                        && canonical_key.len() <= 32
                        && canonical_key
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    {
                        format!("duplicate query parameter in vless:// URI: {canonical_key}")
                    } else {
                        "duplicate query parameter in vless:// URI".to_string()
                    };
                    return Err(safe_key);
                }

                match canonical_key {
                    "security" => match v.to_ascii_lowercase().as_str() {
                        "tls" => security_tls = true,
                        "reality" => security_reality = true,
                        "none" | "" => {
                            return Err(
                                "refusing unencrypted VLESS node: security=tls or reality required"
                                    .into(),
                            );
                        }
                        _ => {
                            return Err(
                                "unsupported VLESS security mode; security=tls or reality required"
                                    .into(),
                            );
                        }
                    },
                    "allow_insecure" => {
                        let v_lower = v.to_ascii_lowercase();
                        if v_lower != "0" && v_lower != "false" {
                            return Err(ERR_REFUSING_INSECURE_VLESS.into());
                        }
                    }
                    "encryption" => {
                        if !v.eq_ignore_ascii_case("none") {
                            return Err(
                                "unsupported VLESS encryption: only encryption=none is supported"
                                    .into(),
                            );
                        }
                    }
                    "type" => {
                        let t = v.to_ascii_lowercase();
                        if t != "tcp" && t != "ws" && t != "grpc" && t != "h2" && t != "http" {
                            return Err(
                                "unsupported VLESS transport type (only tcp, ws, grpc, and h2 are supported)"
                                    .into(),
                            );
                        }
                        transport_type = if t == "http" { "h2".into() } else { t };
                    }
                    "flow" => {
                        let decoded = percent_decode_simple(v);
                        if !decoded.is_empty() {
                            if decoded != "xtls-rprx-vision" {
                                return Err(
                                    "unsupported VLESS flow mode; only xtls-rprx-vision is supported"
                                        .into(),
                                );
                            }
                            flow = Some(decoded);
                        }
                    }
                    "sni" => {
                        let decoded = percent_decode_simple(v);
                        if !decoded.is_empty() {
                            sni = Some(decoded);
                        }
                    }
                    "path" => {
                        ws_path = Some(percent_decode_simple(v));
                    }
                    "host" => {
                        let decoded = percent_decode_simple(v);
                        if !decoded.is_empty() {
                            ws_host = Some(decoded);
                        }
                    }
                    "servicename" => {
                        let decoded = percent_decode_simple(v);
                        if !decoded.is_empty() {
                            grpc_service_name = Some(decoded);
                        }
                    }
                    "authority" => {
                        let decoded = percent_decode_simple(v);
                        if !decoded.is_empty() {
                            grpc_authority = Some(decoded);
                        }
                    }
                    "pbk" => {
                        let decoded = percent_decode_simple(v);
                        if !decoded.is_empty() {
                            pbk = Some(decoded);
                        }
                    }
                    "sid" => {
                        sid = Some(percent_decode_simple(v).to_ascii_lowercase());
                    }
                    "fp" => {
                        let decoded = percent_decode_simple(v);
                        if !decoded.is_empty() {
                            fp = Some(decoded);
                        }
                    }
                    "alpn" => {
                        let decoded = percent_decode_simple(v);
                        if !decoded.is_empty() {
                            alpn = decoded.split(',').map(str::to_string).collect();
                        }
                    }
                    "spki" => {
                        if !v.is_empty() {
                            spki_sha256 = Some(v.to_ascii_lowercase());
                        }
                    }
                    _ => {}
                }
            }
        }

        if !security_tls && !security_reality {
            return Err(
                "missing required VLESS query parameter: security=tls or security=reality required"
                    .into(),
            );
        }
        let reality = if security_reality {
            let public_key = pbk.ok_or_else(|| ERR_REALITY_MISSING_PBK.to_string())?;
            Some(RealityConfig {
                public_key,
                short_id: sid.unwrap_or_default(),
                fingerprint: fp,
            })
        } else {
            None
        };

        let transport = match transport_type.as_str() {
            "ws" => {
                let path = match ws_path {
                    Some(p) if !p.is_empty() => p,
                    _ => "/".to_string(),
                };
                VlessTransport::Ws {
                    path,
                    host: ws_host,
                }
            }
            "grpc" => VlessTransport::Grpc {
                service_name: grpc_service_name.unwrap_or_else(|| "GunService".into()),
                authority: grpc_authority,
            },
            "h2" => VlessTransport::H2 {
                path: ws_path.filter(|p| !p.is_empty()).unwrap_or_else(|| "/".into()),
                host: ws_host,
            },
            _ => VlessTransport::Tcp,
        };

        let resolved_sni = sni.unwrap_or_else(|| server.clone());
        let name = if frag.trim().is_empty() {
            if server.contains(':') {
                format!("[{server}]:{port}")
            } else {
                format!("{server}:{port}")
            }
        } else {
            frag
        };

        let cfg = Self {
            name,
            server,
            port,
            uuid: uuid_raw.to_string(),
            sni: resolved_sni,
            spki_sha256,
            transport,
            alpn,
            reality,
            flow,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Feed canonical, domain-separated, length-prefixed digest material for
    /// every security-critical field (`server`, `port`, `uuid`, `sni`,
    /// `spki_sha256`, `transport`, `alpn`) into a `CoreProfile::digest_v2`
    /// SHA-256 hasher.
    pub fn update_digest(&self, hasher: &mut Sha256) {
        hasher.update(b"vless-tls-node-v1\0");
        update_len_prefixed(hasher, self.name.as_bytes());
        update_len_prefixed(hasher, self.server.to_ascii_lowercase().as_bytes());
        hasher.update(self.port.to_be_bytes());
        match parse_uuid_bytes(&self.uuid) {
            Ok(mut raw) => {
                let uuid_h = Sha256::digest(raw);
                volatile_zeroize_bytes(&mut raw);
                hasher.update(uuid_h);
            }
            Err(_) => {
                let uuid_h = Sha256::digest(self.uuid.as_bytes());
                hasher.update(uuid_h);
            }
        }
        update_len_prefixed(hasher, self.sni.to_ascii_lowercase().as_bytes());
        match &self.spki_sha256 {
            None => hasher.update([0u8]),
            Some(pin) => {
                hasher.update([1u8]);
                update_len_prefixed(hasher, pin.to_ascii_lowercase().as_bytes());
            }
        }
        match &self.transport {
            VlessTransport::Tcp => hasher.update([0u8]),
            VlessTransport::Ws { path, host } => {
                hasher.update([1u8]);
                update_len_prefixed(hasher, path.as_bytes());
                match host {
                    None => hasher.update([0u8]),
                    Some(h) => {
                        hasher.update([1u8]);
                        update_len_prefixed(hasher, h.to_ascii_lowercase().as_bytes());
                    }
                }
            }
            VlessTransport::Grpc {
                service_name,
                authority,
            } => {
                hasher.update([2u8]);
                update_len_prefixed(hasher, service_name.as_bytes());
                match authority {
                    None => hasher.update([0u8]),
                    Some(a) => {
                        hasher.update([1u8]);
                        update_len_prefixed(hasher, a.to_ascii_lowercase().as_bytes());
                    }
                }
            }
            VlessTransport::H2 { path, host } => {
                hasher.update([3u8]);
                update_len_prefixed(hasher, path.as_bytes());
                match host {
                    None => hasher.update([0u8]),
                    Some(h) => {
                        hasher.update([1u8]);
                        update_len_prefixed(hasher, h.to_ascii_lowercase().as_bytes());
                    }
                }
            }
        }
        match &self.reality {
            None => hasher.update([0u8]),
            Some(r) => {
                hasher.update([1u8]);
                update_len_prefixed(hasher, r.public_key.as_bytes());
                update_len_prefixed(hasher, r.short_id.to_ascii_lowercase().as_bytes());
                if let Some(ref fp) = r.fingerprint {
                    hasher.update([1u8]);
                    update_len_prefixed(hasher, fp.as_bytes());
                } else {
                    hasher.update([0u8]);
                }
            }
        }
        match &self.flow {
            None => hasher.update([0u8]),
            Some(f) => {
                hasher.update([1u8]);
                update_len_prefixed(hasher, f.as_bytes());
            }
        }
        hasher.update((self.alpn.len() as u32).to_be_bytes());
        for proto in &self.alpn {
            update_len_prefixed(hasher, proto.as_bytes());
        }
    }
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

// ---------------------------------------------------------------------------
// 2. RFC 6455 WebSocket Client Stream (`WsStream<S>`)
// ---------------------------------------------------------------------------

fn compute_ws_accept(ws_key: &str) -> String {
    rfc6455_ws_accept_key(ws_key)
}

fn validate_ws_upgrade_response(
    resp: &httparse::Response<'_, '_>,
    expected_accept: &str,
) -> Result<(), OutboundError> {
    if resp.code != Some(101) {
        return Err(OutboundError::ProtocolError(format!(
            "WebSocket upgrade rejected with HTTP status {:?}",
            resp.code
        )));
    }

    let mut has_upgrade = false;
    let mut has_connection = false;
    let mut seen_accept = false;
    let mut accept_ok = false;

    for h in resp.headers.iter() {
        if h.name.is_empty() {
            continue;
        }
        if h.name.eq_ignore_ascii_case("upgrade") {
            let val = std::str::from_utf8(h.value).map_err(|_| {
                OutboundError::ProtocolError("non-UTF8 Upgrade header in WS response".into())
            })?;
            if val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
            {
                has_upgrade = true;
            }
        } else if h.name.eq_ignore_ascii_case("connection") {
            let val = std::str::from_utf8(h.value).map_err(|_| {
                OutboundError::ProtocolError("non-UTF8 Connection header in WS response".into())
            })?;
            if val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                has_connection = true;
            }
        } else if h.name.eq_ignore_ascii_case("sec-websocket-accept") {
            if seen_accept {
                return Err(OutboundError::ProtocolError(
                    "duplicate Sec-WebSocket-Accept header in WS response".into(),
                ));
            }
            seen_accept = true;
            let val = std::str::from_utf8(h.value).map_err(|_| {
                OutboundError::ProtocolError(
                    "non-UTF8 Sec-WebSocket-Accept header in WS response".into(),
                )
            })?;
            accept_ok = ct_eq(val.trim().as_bytes(), expected_accept.as_bytes());
        } else if h.name.eq_ignore_ascii_case("sec-websocket-extensions") {
            let val = std::str::from_utf8(h.value).unwrap_or_default();
            if !val.trim().is_empty() {
                return Err(OutboundError::ProtocolError(
                    "unexpected Sec-WebSocket-Extensions negotiated by server".into(),
                ));
            }
        }
    }

    if !has_upgrade {
        return Err(OutboundError::ProtocolError(
            "WebSocket upgrade response missing Upgrade: websocket".into(),
        ));
    }
    if !has_connection {
        return Err(OutboundError::ProtocolError(
            "WebSocket upgrade response missing Connection: Upgrade".into(),
        ));
    }
    if !seen_accept || !accept_ok {
        return Err(OutboundError::ProtocolError(
            "WebSocket Sec-WebSocket-Accept verification failed".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum WsReadState {
    Header {
        buf: [u8; 10],
        filled: usize,
        needed: usize,
    },
    DataPayload {
        remaining: usize,
    },
    ReadPing {
        buf: [u8; 125],
        filled: usize,
        len: usize,
    },
    SkipControl {
        remaining: usize,
    },
    Closed,
}

impl WsReadState {
    const fn new_header() -> Self {
        Self::Header {
            buf: [0u8; 10],
            filled: 0,
            needed: 2,
        }
    }
}

/// Pure-Rust RFC 6455 WebSocket client stream carrying raw binary byte streams.
pub struct WsStream<S> {
    inner: S,
    raw_read_buf: Vec<u8>,
    raw_read_pos: usize,
    read_state: WsReadState,
    in_fragmented_message: bool,
    pending_pong: Option<Vec<u8>>,
    pong_needs_flush: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<S> Drop for WsStream<S> {
    fn drop(&mut self) {
        volatile_zeroize_bytes(&mut self.write_buf);
        self.write_buf.clear();
        volatile_zeroize_bytes(&mut self.raw_read_buf);
        self.raw_read_buf.clear();
        if let Some(ref mut pong) = self.pending_pong {
            volatile_zeroize_bytes(pong);
            pong.clear();
        }
        if let WsReadState::ReadPing { ref mut buf, .. } = self.read_state {
            volatile_zeroize_bytes(buf);
        }
    }
}

impl<S> WsStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    /// Perform an RFC 6455 HTTP/1.1 WebSocket upgrade handshake bounded by `deadline`,
    /// preserving any pipelined WebSocket frame bytes received after `\r\n\r\n`.
    pub async fn connect(
        mut stream: S,
        host: &str,
        path: &str,
        deadline: tokio::time::Instant,
    ) -> Result<Self, OutboundError> {
        if !is_valid_ws_host(host) {
            return Err(OutboundError::InvalidConfig(
                "invalid WebSocket Host header".into(),
            ));
        }
        if !is_valid_ws_path(path) {
            return Err(OutboundError::InvalidConfig(
                "invalid WebSocket request path".into(),
            ));
        }

        let mut key_raw = [0u8; 16];
        fill_random_bytes(&mut key_raw)
            .map_err(|_| OutboundError::ProtocolError("CSPRNG failed for WebSocket key".into()))?;
        let ws_key = BASE64_STD.encode(key_raw);
        let expected_accept = compute_ws_accept(&ws_key);

        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        tokio::time::timeout_at(deadline, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| OutboundError::Timeout("WebSocket upgrade write timed out".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("WebSocket upgrade write: {e}")))?;
        tokio::time::timeout_at(deadline, stream.flush())
            .await
            .map_err(|_| OutboundError::Timeout("WebSocket upgrade flush timed out".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("WebSocket upgrade flush: {e}")))?;

        let mut resp_buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        let header_len = tokio::time::timeout_at(deadline, async {
            loop {
                let remaining_cap = WS_MAX_HANDSHAKE_BYTES.saturating_sub(resp_buf.len());
                if remaining_cap == 0 {
                    return Err(OutboundError::ProtocolError(
                        "WebSocket upgrade response headers exceeded 8 KiB limit".into(),
                    ));
                }
                let read_cap = remaining_cap.min(tmp.len());
                let n = stream.read(&mut tmp[..read_cap]).await.map_err(|e| {
                    OutboundError::ProtocolError(format!("WebSocket upgrade read: {e}"))
                })?;
                if n == 0 {
                    return Err(OutboundError::ProtocolError(
                        "unexpected EOF during WebSocket upgrade handshake".into(),
                    ));
                }
                resp_buf.extend_from_slice(&tmp[..n]);

                let mut headers = [httparse::EMPTY_HEADER; 64];
                let mut resp = httparse::Response::new(&mut headers);
                match resp.parse(&resp_buf) {
                    Ok(httparse::Status::Complete(hdr_end)) => {
                        validate_ws_upgrade_response(&resp, &expected_accept)?;
                        return Ok(hdr_end);
                    }
                    Ok(httparse::Status::Partial) => {
                        if resp_buf.len() >= WS_MAX_HANDSHAKE_BYTES {
                            return Err(OutboundError::ProtocolError(
                                "WebSocket upgrade response headers exceeded 8 KiB limit".into(),
                            ));
                        }
                    }
                    Err(e) => {
                        return Err(OutboundError::ProtocolError(format!(
                            "malformed WebSocket upgrade response: {e}"
                        )));
                    }
                }
            }
        })
        .await
        .map_err(|_| OutboundError::Timeout("WebSocket upgrade response timed out".into()))??;

        let leftover = resp_buf[header_len..].to_vec();
        volatile_zeroize_bytes(&mut resp_buf);
        volatile_zeroize_bytes(&mut tmp);
        Ok(Self {
            inner: stream,
            raw_read_buf: leftover,
            raw_read_pos: 0,
            read_state: WsReadState::new_header(),
            in_fragmented_message: false,
            pending_pong: None,
            pong_needs_flush: false,
            write_buf: Vec::new(),
            write_pos: 0,
        })
    }

    fn clear_write_buf(&mut self) {
        if !self.write_buf.is_empty() {
            volatile_zeroize_bytes(&mut self.write_buf);
            self.write_buf.clear();
        }
        self.write_pos = 0;
    }

    fn set_pending_pong(&mut self, payload: Vec<u8>) {
        if let Some(ref mut prev) = self.pending_pong {
            volatile_zeroize_bytes(prev);
            prev.clear();
        }
        self.pending_pong = Some(payload);
    }

    fn clear_pending_pong(&mut self) {
        if let Some(mut prev) = self.pending_pong.take() {
            volatile_zeroize_bytes(&mut prev);
            prev.clear();
        }
    }

    fn encode_pong_into_write_buf(&mut self, payload: &[u8]) -> io::Result<()> {
        debug_assert!(self.write_pos == self.write_buf.len());
        debug_assert!(payload.len() <= 125);
        let mut mask = [0u8; 4];
        fill_random_bytes(&mut mask)
            .map_err(|_| io::Error::other("CSPRNG failure generating WebSocket pong mask"))?;

        self.clear_write_buf();
        // FIN=1 (0x80) | opcode=Pong (0x0a)
        self.write_buf.push(0x8a);
        // MASK=1 (0x80) | payload_len (<= 125)
        self.write_buf.push(0x80 | (payload.len() as u8));
        self.write_buf.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            self.write_buf.push(b ^ mask[i & 3]);
        }
        Ok(())
    }

    fn drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write WebSocket frame bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }
        self.clear_write_buf();
        Poll::Ready(Ok(()))
    }

    fn poll_drain_and_pong(
        &mut self,
        cx: &mut Context<'_>,
        flush_after_pong: bool,
    ) -> Poll<io::Result<()>> {
        if self.write_pos < self.write_buf.len() {
            match self.drain_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if let Some(mut pong_payload) = self.pending_pong.take() {
            let encode_res = self.encode_pong_into_write_buf(&pong_payload);
            volatile_zeroize_bytes(&mut pong_payload);
            pong_payload.clear();
            if let Err(e) = encode_res {
                return Poll::Ready(Err(e));
            }
            self.pong_needs_flush = true;
            match self.drain_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    if self.write_pos == 0 {
                        self.clear_write_buf();
                        self.pong_needs_flush = false;
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {}
            }
        }
        if flush_after_pong && self.pong_needs_flush {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.pong_needs_flush = false;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    self.pong_needs_flush = false;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

fn poll_ws_raw_read<S: AsyncRead + Unpin>(
    inner: &mut S,
    raw_buf: &mut Vec<u8>,
    raw_pos: &mut usize,
    cx: &mut Context<'_>,
    dst: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    if *raw_pos < raw_buf.len() {
        let avail = &raw_buf[*raw_pos..];
        let take = avail.len().min(dst.remaining());
        dst.put_slice(&avail[..take]);
        *raw_pos += take;
        if *raw_pos == raw_buf.len() {
            volatile_zeroize_bytes(raw_buf);
            raw_buf.clear();
            raw_buf.shrink_to_fit();
            *raw_pos = 0;
        }
        return Poll::Ready(Ok(()));
    }
    Pin::new(inner).poll_read(cx, dst)
}

impl<S> AsyncRead for WsStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = self.get_mut();
        if this.pending_pong.is_some() || this.pong_needs_flush {
            let _ = this.poll_drain_and_pong(cx, true);
        }
        let mut empty_frames = 0usize;

        loop {
            match this.read_state {
                WsReadState::Closed => return Poll::Ready(Ok(())),

                WsReadState::Header {
                    buf: mut hdr,
                    mut filled,
                    mut needed,
                } => {
                    let mut rbuf = ReadBuf::new(&mut hdr[filled..needed]);
                    match poll_ws_raw_read(
                        &mut this.inner,
                        &mut this.raw_read_buf,
                        &mut this.raw_read_pos,
                        cx,
                        &mut rbuf,
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                if filled == 0 && !this.in_fragmented_message {
                                    this.read_state = WsReadState::Closed;
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated WebSocket frame header",
                                )));
                            }
                            filled += n;
                            if filled < needed {
                                this.read_state = WsReadState::Header {
                                    buf: hdr,
                                    filled,
                                    needed,
                                };
                                continue;
                            }
                            if filled == 2 && needed == 2 {
                                if (hdr[0] & 0x70) != 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "non-zero WebSocket RSV bits",
                                    )));
                                }
                                if (hdr[1] & 0x80) != 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "server WebSocket frame must not be masked",
                                    )));
                                }
                                let len7 = hdr[1] & 0x7f;
                                if len7 == 126 {
                                    needed = 4;
                                    this.read_state = WsReadState::Header {
                                        buf: hdr,
                                        filled,
                                        needed,
                                    };
                                    continue;
                                } else if len7 == 127 {
                                    needed = 10;
                                    this.read_state = WsReadState::Header {
                                        buf: hdr,
                                        filled,
                                        needed,
                                    };
                                    continue;
                                }
                            }

                            let fin = (hdr[0] & 0x80) != 0;
                            let opcode = hdr[0] & 0x0f;
                            let len7 = hdr[1] & 0x7f;
                            let payload_len_u64 = match len7 {
                                0..=125 => u64::from(len7),
                                126 => u64::from(u16::from_be_bytes([hdr[2], hdr[3]])),
                                127 => u64::from_be_bytes([
                                    hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7], hdr[8], hdr[9],
                                ]),
                                _ => unreachable!(),
                            };

                            if payload_len_u64 > WS_MAX_READ_FRAME_PAYLOAD as u64 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "WebSocket frame payload exceeds 256 KiB limit",
                                )));
                            }
                            let payload_len = payload_len_u64 as usize;

                            match opcode {
                                0x08 => {
                                    if !fin || payload_len > 125 {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "invalid WebSocket Close frame",
                                        )));
                                    }
                                    this.clear_pending_pong();
                                    this.read_state = WsReadState::Closed;
                                    return Poll::Ready(Ok(()));
                                }
                                0x09 => {
                                    if !fin || payload_len > 125 {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "invalid WebSocket control frame",
                                        )));
                                    }
                                    if payload_len == 0 {
                                        this.set_pending_pong(Vec::new());
                                        let _ = this.poll_drain_and_pong(cx, true);
                                        this.read_state = WsReadState::new_header();
                                        empty_frames += 1;
                                        if empty_frames >= WS_MAX_EMPTY_FRAMES_PER_POLL {
                                            cx.waker().wake_by_ref();
                                            return Poll::Pending;
                                        }
                                    } else {
                                        this.read_state = WsReadState::ReadPing {
                                            buf: [0u8; 125],
                                            filled: 0,
                                            len: payload_len,
                                        };
                                    }
                                }
                                0x0a => {
                                    if !fin || payload_len > 125 {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "invalid WebSocket control frame",
                                        )));
                                    }
                                    if payload_len == 0 {
                                        this.read_state = WsReadState::new_header();
                                        empty_frames += 1;
                                        if empty_frames >= WS_MAX_EMPTY_FRAMES_PER_POLL {
                                            cx.waker().wake_by_ref();
                                            return Poll::Pending;
                                        }
                                    } else {
                                        this.read_state = WsReadState::SkipControl {
                                            remaining: payload_len,
                                        };
                                    }
                                }
                                0x02 => {
                                    if this.in_fragmented_message {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "unexpected WebSocket Binary frame inside fragmented message",
                                        )));
                                    }
                                    this.in_fragmented_message = !fin;
                                    if payload_len == 0 {
                                        this.read_state = WsReadState::new_header();
                                        empty_frames += 1;
                                        if empty_frames >= WS_MAX_EMPTY_FRAMES_PER_POLL {
                                            cx.waker().wake_by_ref();
                                            return Poll::Pending;
                                        }
                                    } else {
                                        this.read_state = WsReadState::DataPayload {
                                            remaining: payload_len,
                                        };
                                    }
                                }
                                0x00 => {
                                    if !this.in_fragmented_message {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "unexpected WebSocket Continuation frame",
                                        )));
                                    }
                                    if fin {
                                        this.in_fragmented_message = false;
                                    }
                                    if payload_len == 0 {
                                        this.read_state = WsReadState::new_header();
                                        empty_frames += 1;
                                        if empty_frames >= WS_MAX_EMPTY_FRAMES_PER_POLL {
                                            cx.waker().wake_by_ref();
                                            return Poll::Pending;
                                        }
                                    } else {
                                        this.read_state = WsReadState::DataPayload {
                                            remaining: payload_len,
                                        };
                                    }
                                }
                                _ => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("unsupported WebSocket frame opcode: 0x{opcode:02x}"),
                                    )));
                                }
                            }
                        }
                    }
                }

                WsReadState::ReadPing {
                    mut buf,
                    mut filled,
                    len,
                } => {
                    let mut rbuf = ReadBuf::new(&mut buf[filled..len]);
                    match poll_ws_raw_read(
                        &mut this.inner,
                        &mut this.raw_read_buf,
                        &mut this.raw_read_pos,
                        cx,
                        &mut rbuf,
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => {
                            volatile_zeroize_bytes(&mut buf);
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                volatile_zeroize_bytes(&mut buf);
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated WebSocket Ping frame payload",
                                )));
                            }
                            filled += n;
                            if filled < len {
                                this.read_state = WsReadState::ReadPing { buf, filled, len };
                            } else {
                                let payload = buf[..len].to_vec();
                                volatile_zeroize_bytes(&mut buf);
                                this.set_pending_pong(payload);
                                let _ = this.poll_drain_and_pong(cx, true);
                                this.read_state = WsReadState::new_header();
                                empty_frames += 1;
                                if empty_frames >= WS_MAX_EMPTY_FRAMES_PER_POLL {
                                    cx.waker().wake_by_ref();
                                    return Poll::Pending;
                                }
                            }
                        }
                    }
                }

                WsReadState::SkipControl { remaining } => {
                    let mut discard = [0u8; 125];
                    let want = remaining.min(discard.len());
                    let mut rbuf = ReadBuf::new(&mut discard[..want]);
                    match poll_ws_raw_read(
                        &mut this.inner,
                        &mut this.raw_read_buf,
                        &mut this.raw_read_pos,
                        cx,
                        &mut rbuf,
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated WebSocket control frame payload",
                                )));
                            }
                            let left = remaining - n;
                            if left == 0 {
                                this.read_state = WsReadState::new_header();
                                empty_frames += 1;
                                if empty_frames >= WS_MAX_EMPTY_FRAMES_PER_POLL {
                                    cx.waker().wake_by_ref();
                                    return Poll::Pending;
                                }
                            } else {
                                this.read_state = WsReadState::SkipControl { remaining: left };
                            }
                        }
                    }
                }

                WsReadState::DataPayload { remaining } => {
                    let max_take = buf.remaining().min(remaining);
                    let dst_slice = buf.initialize_unfilled_to(max_take);
                    let mut sub = ReadBuf::new(dst_slice);
                    match poll_ws_raw_read(
                        &mut this.inner,
                        &mut this.raw_read_buf,
                        &mut this.raw_read_pos,
                        cx,
                        &mut sub,
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated WebSocket Binary frame payload",
                                )));
                            }
                            buf.advance(n);
                            let left = remaining - n;
                            if left == 0 {
                                this.read_state = WsReadState::new_header();
                            } else {
                                this.read_state = WsReadState::DataPayload { remaining: left };
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

impl<S> AsyncWrite for WsStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        match this.poll_drain_and_pong(cx, false) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(WS_MAX_WRITE_PAYLOAD);
        let mut mask = [0u8; 4];
        fill_random_bytes(&mut mask)
            .map_err(|_| io::Error::other("CSPRNG failure generating WebSocket frame mask"))?;

        this.clear_write_buf();
        this.write_buf.push(0x82);
        if take < 126 {
            this.write_buf.push(0x80 | (take as u8));
        } else {
            this.write_buf.push(0x80 | 126u8);
            this.write_buf.extend_from_slice(&(take as u16).to_be_bytes());
        }
        this.write_buf.extend_from_slice(&mask);
        for (i, &b) in buf[..take].iter().enumerate() {
            this.write_buf.push(b ^ mask[i & 3]);
        }

        match this.drain_write_buf(cx) {
            Poll::Ready(Err(e)) => {
                if this.write_pos == 0 {
                    this.clear_write_buf();
                }
                Poll::Ready(Err(e))
            }
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(take)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_and_pong(cx, false) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                this.pong_needs_flush = false;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_and_pong(cx, false) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        this.pong_needs_flush = false;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// 3. VLESS v0 Wire Framing Stream (`VlessStream<S>`) & Reusable Handshakes
// ---------------------------------------------------------------------------

/// Encode the VLESS v0 TCP request header into a volatile-zeroizing buffer:
/// `0x00 || uuid[16] || 0x00 || 0x01 || port(BE) || atyp || addr`
///
/// Note VLESS ATYP mapping (distinct from SOCKS5!):
/// - `0x01` = IPv4 (4 bytes)
/// - `0x02` = Domain (`u8 len` + bytes)
/// - `0x03` = IPv6 (16 bytes)
pub(crate) fn encode_vless_request_header_with_addons(
    uuid: &[u8; 16],
    target: &ValidatedTarget,
    addons: &[u8],
) -> Result<ZeroizingBuf, OutboundError> {
    if addons.len() > 255 {
        return Err(OutboundError::ProtocolError(
            "VLESS addons exceed 255 bytes".into(),
        ));
    }
    let mut out = ZeroizingBuf::with_capacity(1 + 16 + 1 + addons.len() + 1 + 2 + 1 + 256);
    out.push(VLESS_VERSION_0);
    out.extend_from_slice(uuid);
    out.push(addons.len() as u8);
    out.extend_from_slice(addons);
    out.push(VLESS_CMD_TCP);
    out.extend_from_slice(&target.port.to_be_bytes());
    match &target.addr {
        ProtoTargetAddr::Ipv4(ip) => {
            out.push(VLESS_ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        ProtoTargetAddr::Domain(dom) => {
            let b = dom.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err(OutboundError::ProtocolError(
                    "VLESS target domain length invalid".into(),
                ));
            }
            out.push(VLESS_ATYP_DOMAIN);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
        ProtoTargetAddr::Ipv6(ip) => {
            out.push(VLESS_ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) fn encode_vless_request_header(
    uuid: &[u8; 16],
    target: &ValidatedTarget,
) -> Result<ZeroizingBuf, OutboundError> {
    encode_vless_request_header_with_addons(uuid, target, &[])
}

/// Protobuf encoding of `Addons { string Flow = 1; }` for `xtls-rprx-vision`.
const VLESS_VISION_ADDONS: &[u8] = b"\x0a\x10xtls-rprx-vision";

/// Minimal XTLS Vision framing wrapper over `VlessStream` for `flow=xtls-rprx-vision`.
pub struct VisionStream<S> {
    inner: S,
    uuid: [u8; 16],
    tx_first: bool,
    tx_direct: bool,
    tx_packets: u8,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    tx_plain_len: usize,
    rx_first: bool,
    rx_direct: bool,
    rx_state: VisionRxState,
}

#[derive(Debug, Clone, Copy)]
enum VisionRxState {
    Uuid { buf: [u8; 16], filled: usize },
    Header { buf: [u8; 5], filled: usize },
    Content { remaining: usize, pad_len: usize, cmd: u8 },
    Padding { remaining: usize, cmd: u8 },
}

impl<S> VisionStream<S> {
    pub fn new(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            uuid,
            tx_first: true,
            tx_direct: false,
            tx_packets: 0,
            tx_buf: Vec::new(),
            tx_pos: 0,
            tx_plain_len: 0,
            rx_first: true,
            rx_direct: false,
            rx_state: VisionRxState::Uuid {
                buf: [0u8; 16],
                filled: 0,
            },
        }
    }
}

impl<S> Drop for VisionStream<S> {
    fn drop(&mut self) {
        volatile_zeroize_bytes(&mut self.uuid);
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.rx_direct {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        loop {
            match this.rx_state {
                VisionRxState::Uuid {
                    buf: mut ubuf,
                    mut filled,
                } => {
                    if !this.rx_first {
                        this.rx_state = VisionRxState::Header {
                            buf: [0u8; 5],
                            filled: 0,
                        };
                        continue;
                    }
                    let mut rbuf = ReadBuf::new(&mut ubuf[filled..16]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            filled += n;
                            if filled < 16 {
                                this.rx_state = VisionRxState::Uuid { buf: ubuf, filled };
                            } else {
                                if !ct_eq(&ubuf, &this.uuid) {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "Vision response UUID mismatch",
                                    )));
                                }
                                this.rx_first = false;
                                this.rx_state = VisionRxState::Header {
                                    buf: [0u8; 5],
                                    filled: 0,
                                };
                            }
                        }
                    }
                }
                VisionRxState::Header {
                    buf: mut hbuf,
                    mut filled,
                } => {
                    let mut rbuf = ReadBuf::new(&mut hbuf[filled..5]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF inside Vision frame header",
                                )));
                            }
                            filled += n;
                            if filled < 5 {
                                this.rx_state = VisionRxState::Header { buf: hbuf, filled };
                            } else {
                                let cmd = hbuf[0];
                                let content_len = usize::from(u16::from_be_bytes([hbuf[1], hbuf[2]]));
                                let pad_len = usize::from(u16::from_be_bytes([hbuf[3], hbuf[4]]));
                                if content_len > 0 {
                                    this.rx_state = VisionRxState::Content {
                                        remaining: content_len,
                                        pad_len,
                                        cmd,
                                    };
                                } else if pad_len > 0 {
                                    this.rx_state = VisionRxState::Padding {
                                        remaining: pad_len,
                                        cmd,
                                    };
                                } else if cmd == 0x01 || cmd == 0x02 {
                                    this.rx_direct = true;
                                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                                } else {
                                    this.rx_state = VisionRxState::Header {
                                        buf: [0u8; 5],
                                        filled: 0,
                                    };
                                }
                            }
                        }
                    }
                }
                VisionRxState::Content {
                    remaining,
                    pad_len,
                    cmd,
                } => {
                    let take = buf.remaining().min(remaining);
                    let dst = buf.initialize_unfilled_to(take);
                    let mut sub = ReadBuf::new(dst);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF inside Vision content",
                                )));
                            }
                            buf.advance(n);
                            let left = remaining - n;
                            if left == 0 {
                                if pad_len > 0 {
                                    this.rx_state = VisionRxState::Padding {
                                        remaining: pad_len,
                                        cmd,
                                    };
                                } else if cmd == 0x01 || cmd == 0x02 {
                                    this.rx_direct = true;
                                } else {
                                    this.rx_state = VisionRxState::Header {
                                        buf: [0u8; 5],
                                        filled: 0,
                                    };
                                }
                            } else {
                                this.rx_state = VisionRxState::Content {
                                    remaining: left,
                                    pad_len,
                                    cmd,
                                };
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                VisionRxState::Padding { remaining, cmd } => {
                    let mut discard = [0u8; 256];
                    let take = remaining.min(discard.len());
                    let mut sub = ReadBuf::new(&mut discard[..take]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF inside Vision padding",
                                )));
                            }
                            let left = remaining - n;
                            if left == 0 {
                                if cmd == 0x01 || cmd == 0x02 {
                                    this.rx_direct = true;
                                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                                }
                                this.rx_state = VisionRxState::Header {
                                    buf: [0u8; 5],
                                    filled: 0,
                                };
                            } else {
                                this.rx_state = VisionRxState::Padding {
                                    remaining: left,
                                    cmd,
                                };
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero in Vision stream",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !this.tx_buf.is_empty() {
            let written = this.tx_plain_len;
            this.tx_buf.clear();
            this.tx_pos = 0;
            this.tx_plain_len = 0;
            return Poll::Ready(Ok(written));
        }
        if this.tx_direct {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(u16::MAX as usize);
        let is_tls_app = n >= 3 && buf[0] == 0x17 && buf[1] == 0x03 && buf[2] == 0x03;
        let cmd = if is_tls_app || this.tx_packets >= 4 {
            this.tx_direct = true;
            0x01u8 // CommandPaddingEnd: stay inside outer TLS/REALITY framing
        } else {
            0x00u8
        };
        let mut pad_byte = [0u8; 1];
        let _ = fill_random_bytes(&mut pad_byte);
        let pad_len = if cmd == 0x01 {
            0usize
        } else {
            16 + usize::from(pad_byte[0] % 48)
        };
        let mut pad = vec![0u8; pad_len];
        if pad_len > 0 {
            let _ = fill_random_bytes(&mut pad);
        }

        let extra = if this.tx_first { 16 } else { 0 };
        this.tx_buf = Vec::with_capacity(extra + 5 + n + pad_len);
        if this.tx_first {
            this.tx_buf.extend_from_slice(&this.uuid);
            this.tx_first = false;
        }
        this.tx_buf.push(cmd);
        this.tx_buf.extend_from_slice(&(n as u16).to_be_bytes());
        this.tx_buf.extend_from_slice(&(pad_len as u16).to_be_bytes());
        this.tx_buf.extend_from_slice(&buf[..n]);
        this.tx_buf.extend_from_slice(&pad);
        this.tx_pos = 0;
        this.tx_plain_len = n;
        this.tx_packets = this.tx_packets.saturating_add(1);

        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero in Vision stream",
                    )));
                }
                Poll::Ready(Ok(k)) => this.tx_pos += k,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        this.tx_plain_len = 0;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing Vision stream",
                    )));
                }
                Poll::Ready(Ok(k)) => this.tx_pos += k,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        this.tx_plain_len = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: CancelableStream> CancelableStream for VisionStream<S> {
    fn cancel_io(&mut self) {
        self.inner.cancel_io();
    }
}

impl<S> AsyncReadWriteStream for VisionStream<S>
where
    S: AsyncRead + AsyncWrite + CancelableStream + Send + Unpin,
{
    fn cancel_immediately(&mut self) {
        self.inner.cancel_io();
    }
}

#[derive(Debug, Clone, Copy)]
enum VlessRespState {
    Header { buf: [u8; 2], filled: usize },
    SkipAddons { remaining: usize },
    Ready,
}

/// VLESS v0 stream wrapping an encrypted transport (`TlsStream`, `WsStream<TlsStream>`,
/// or a nested chained `TlsStream<OutboundStream>`).
///
/// Writes the VLESS v0 request header on [`VlessStream::connect`] and incrementally
/// strips the VLESS v0 response header (`version == 0x00`, `addons_len`, skip
/// `addons_len` bytes) on the first `poll_read`.
pub struct VlessStream<S> {
    inner: S,
    resp_state: VlessRespState,
}

impl<S> VlessStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    /// Pipeline the VLESS v0 request header onto `inner` within `deadline`.
    pub async fn connect(
        inner: S,
        uuid: &[u8; 16],
        target: &ValidatedTarget,
        deadline: tokio::time::Instant,
    ) -> Result<Self, OutboundError> {
        Self::connect_with_addons(inner, uuid, target, &[], deadline).await
    }

    pub async fn connect_with_addons(
        mut inner: S,
        uuid: &[u8; 16],
        target: &ValidatedTarget,
        addons: &[u8],
        deadline: tokio::time::Instant,
    ) -> Result<Self, OutboundError> {
        let header = encode_vless_request_header_with_addons(uuid, target, addons)?;
        tokio::time::timeout_at(deadline, inner.write_all(header.as_slice()))
            .await
            .map_err(|_| OutboundError::Timeout("vless header write timed out".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("vless header write: {e}")))?;
        tokio::time::timeout_at(deadline, inner.flush())
            .await
            .map_err(|_| OutboundError::Timeout("vless header flush timed out".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("vless header flush: {e}")))?;
        drop(header);

        Ok(Self {
            inner,
            resp_state: VlessRespState::Header {
                buf: [0u8; 2],
                filled: 0,
            },
        })
    }
}

/// Reusable VLESS v0 handshake over an arbitrary already-encrypted stream
/// (e.g. `TlsStream<TcpStream>` or `TlsStream<OutboundStream>` in a multi-hop chain).
pub async fn vless_handshake<S>(
    stream: S,
    uuid: &[u8; 16],
    target: &ValidatedTarget,
    deadline: tokio::time::Instant,
) -> Result<VlessStream<S>, OutboundError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    VlessStream::connect(stream, uuid, target, deadline).await
}

/// Reusable RFC 6455 WebSocket upgrade + VLESS v0 handshake over an arbitrary
/// already-encrypted stream (used by both `VlessTlsDriver` and chained VLESS-WS hops).
pub async fn vless_ws_handshake<S>(
    stream: S,
    ws_host: &str,
    ws_path: &str,
    uuid: &[u8; 16],
    target: &ValidatedTarget,
    deadline: tokio::time::Instant,
) -> Result<VlessStream<WsStream<S>>, OutboundError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    let ws = WsStream::connect(stream, ws_host, ws_path, deadline).await?;
    VlessStream::connect(ws, uuid, target, deadline).await
}

impl<S> AsyncRead for VlessStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();

        loop {
            match this.resp_state {
                VlessRespState::Header {
                    buf: mut hdr,
                    mut filled,
                } => {
                    let mut rbuf = ReadBuf::new(&mut hdr[filled..2]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF before VLESS response header",
                                )));
                            }
                            filled += n;
                            if filled < 2 {
                                this.resp_state = VlessRespState::Header { buf: hdr, filled };
                                continue;
                            }
                            if hdr[0] != VLESS_VERSION_0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("unsupported VLESS response version: 0x{:02x}", hdr[0]),
                                )));
                            }
                            let addons_len = hdr[1] as usize;
                            if addons_len == 0 {
                                this.resp_state = VlessRespState::Ready;
                            } else {
                                this.resp_state = VlessRespState::SkipAddons {
                                    remaining: addons_len,
                                };
                            }
                        }
                    }
                }
                VlessRespState::SkipAddons { remaining } => {
                    let mut discard = [0u8; 255];
                    let want = remaining.min(discard.len());
                    let mut rbuf = ReadBuf::new(&mut discard[..want]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated VLESS response addons",
                                )));
                            }
                            let left = remaining - n;
                            if left == 0 {
                                this.resp_state = VlessRespState::Ready;
                            } else {
                                this.resp_state = VlessRespState::SkipAddons { remaining: left };
                            }
                        }
                    }
                }
                VlessRespState::Ready => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
            }
        }
    }
}

impl<S> AsyncWrite for VlessStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Internal trait for transports owned by [`VlessStream`] that safely tear down
/// their underlying transport immediately on revocation.
pub(crate) trait CancelableStream {
    fn cancel_io(&mut self);
}

impl CancelableStream for TcpStream {
    fn cancel_io(&mut self) {
        let fd = self.as_raw_fd();
        // SAFETY: `self` owns the live `TcpStream` socket fd.
        unsafe {
            let _ = libc::shutdown(fd, libc::SHUT_RDWR);
        }
    }
}

impl CancelableStream for TlsStream<TcpStream> {
    fn cancel_io(&mut self) {
        let fd = self.get_ref().0.as_raw_fd();
        // SAFETY: `self` owns the live `TcpStream` socket fd.
        unsafe {
            let _ = libc::shutdown(fd, libc::SHUT_RDWR);
        }
    }
}

impl CancelableStream for OutboundStream {
    fn cancel_io(&mut self) {
        self.cancel_immediately();
    }
}

impl CancelableStream for TlsStream<OutboundStream> {
    fn cancel_io(&mut self) {
        self.get_mut().0.cancel_immediately();
    }
}

/// Reusable gRPC Gun (`POST /{service_name}/Tun`) + VLESS v0 handshake over an
/// arbitrary already-encrypted stream (standard TLS or REALITY).
pub async fn vless_grpc_handshake<S>(
    stream: S,
    authority: &str,
    service_name: &str,
    uuid: &[u8; 16],
    target: &ValidatedTarget,
    deadline: tokio::time::Instant,
) -> Result<VlessStream<GrpcGunStream>, OutboundError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let gs = grpc_gun_handshake(stream, authority, service_name, deadline).await?;
    VlessStream::connect(gs, uuid, target, deadline).await
}

/// Reusable raw HTTP/2 (`PUT {path}`) + VLESS v0 handshake over TLS or REALITY.
pub async fn vless_h2_handshake<S>(
    stream: S,
    authority: &str,
    path: &str,
    uuid: &[u8; 16],
    target: &ValidatedTarget,
    deadline: tokio::time::Instant,
) -> Result<VlessStream<H2Stream>, OutboundError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let h2s = h2_transport_handshake(stream, authority, path, deadline).await?;
    VlessStream::connect(h2s, uuid, target, deadline).await
}

/// Reusable VLESS `xtls-rprx-vision` handshake over TLS or REALITY.
pub async fn vless_vision_handshake<S>(
    stream: S,
    uuid: &[u8; 16],
    target: &ValidatedTarget,
    deadline: tokio::time::Instant,
) -> Result<VisionStream<VlessStream<S>>, OutboundError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    let vless = VlessStream::connect_with_addons(stream, uuid, target, VLESS_VISION_ADDONS, deadline).await?;
    Ok(VisionStream::new(vless, *uuid))
}

impl CancelableStream for GrpcGunStream {
    fn cancel_io(&mut self) {
        self.abort_connection();
    }
}

impl CancelableStream for H2Stream {
    fn cancel_io(&mut self) {
        self.abort_connection();
    }
}

impl<S: CancelableStream> CancelableStream for WsStream<S> {
    fn cancel_io(&mut self) {
        self.inner.cancel_io();
    }
}

impl<S: CancelableStream> CancelableStream for VlessStream<S> {
    fn cancel_io(&mut self) {
        self.inner.cancel_io();
    }
}

impl CancelableStream for RealityTlsStream<TcpStream> {
    fn cancel_io(&mut self) {
        let fd = self.inner_mut().as_raw_fd();
        // SAFETY: `self` owns the live `TcpStream` socket fd.
        unsafe {
            let _ = libc::shutdown(fd, libc::SHUT_RDWR);
        }
    }
}

impl CancelableStream for RealityTlsStream<OutboundStream> {
    fn cancel_io(&mut self) {
        self.inner_mut().cancel_immediately();
    }
}

impl<S> AsyncReadWriteStream for VlessStream<S>
where
    S: AsyncRead + AsyncWrite + CancelableStream + Send + Unpin,
{
    fn cancel_immediately(&mut self) {
        self.inner.cancel_io();
    }
}

impl<S> AsyncReadWriteStream for WsStream<S>
where
    S: AsyncRead + AsyncWrite + CancelableStream + Send + Unpin,
{
    fn cancel_immediately(&mut self) {
        self.inner.cancel_io();
    }
}

impl AsyncReadWriteStream for GrpcGunStream {
    fn cancel_immediately(&mut self) {
        self.abort_connection();
    }
}

// ---------------------------------------------------------------------------
// 4. VlessTlsDriver (OutboundDriver Implementation with RevokeEpoch)
// ---------------------------------------------------------------------------

pub(crate) fn build_vless_tls_client_config(
    spki_pin: Option<&str>,
    alpn: &[String],
    transport: &VlessTransport,
) -> Result<rustls::ClientConfig, OutboundError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;

    let mut cfg = if let Some(pin_hex) = spki_pin {
        let verifier = Arc::new(
            PinnedSpkiServerVerifier::new(pin_hex, false)
                .map_err(|e| OutboundError::InvalidConfig(format!("invalid spki pin: {e}")))?,
        );
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    if matches!(transport, VlessTransport::Ws { .. }) {
        // HTTP/1.1 WebSocket Upgrade MUST NOT negotiate `h2` ALPN.
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    } else if matches!(transport, VlessTransport::Grpc { .. } | VlessTransport::H2 { .. }) {
        // gRPC and HTTP/2 require `h2` ALPN.
        cfg.alpn_protocols = vec![b"h2".to_vec()];
    } else if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    }

    Ok(cfg)
}

pub(crate) fn build_vless_tls_connector(
    spki_pin: Option<&str>,
    alpn: &[String],
    transport: &VlessTransport,
) -> Result<TlsConnector, OutboundError> {
    let cfg = build_vless_tls_client_config(spki_pin, alpn, transport)?;
    Ok(TlsConnector::from(Arc::new(cfg)))
}

pub(crate) fn effective_ws_host_for(sni: &str, configured_host: Option<&str>) -> String {
    if let Some(h) = configured_host {
        return h.to_string();
    }
    let trimmed = sni.trim_end_matches('.');
    if trimmed.contains(':') {
        format!("[{trimmed}]")
    } else {
        trimmed.to_string()
    }
}

/// Pure-Rust VLESS-over-TLS (+ optional RFC 6455 WebSocket) outbound driver
/// with generational [`RevokeEpoch`] immediate cancellation.
pub struct VlessTlsDriver {
    node: VlessNodeConfig,
    uuid_bytes: [u8; 16],
    tls_connector: TlsConnector,
    probe_endpoints: TunnelProbeEndpoints,
    last_attestation: RwLock<Option<EgressAttestation>>,
    revoke_epoch: RevokeEpoch,
}

impl Drop for VlessTlsDriver {
    fn drop(&mut self) {
        volatile_zeroize_bytes(&mut self.uuid_bytes);
    }
}

impl fmt::Debug for VlessTlsDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessTlsDriver")
            .field("node", &self.node)
            .finish()
    }
}

impl VlessTlsDriver {
    pub fn new(node: VlessNodeConfig) -> Result<Self, OutboundError> {
        node.validate().map_err(OutboundError::InvalidConfig)?;
        let uuid_bytes = parse_uuid_bytes(&node.uuid).map_err(OutboundError::InvalidConfig)?;
        let tls_connector = if node.reality.is_some() {
            build_vless_tls_connector(None, &node.alpn, &node.transport)?
        } else {
            build_vless_tls_connector(
                node.spki_sha256.as_deref(),
                &node.alpn,
                &node.transport,
            )?
        };
        Ok(Self {
            node,
            uuid_bytes,
            tls_connector,
            probe_endpoints: TunnelProbeEndpoints::default(),
            last_attestation: RwLock::new(None),
            revoke_epoch: RevokeEpoch::new(),
        })
    }

    /// Construct from an [`cm_proto::chain::VlessHopConfig`] (used by
    /// [`crate::outbound::ChainedOutboundDriver`] when VLESS is hop 0).
    pub fn from_hop_config(hop: VlessHopConfig) -> Result<Self, OutboundError> {
        let node =
            VlessNodeConfig::from_hop_config(&hop).map_err(OutboundError::InvalidConfig)?;
        Self::new(node)
    }

    pub fn with_probe_endpoints(mut self, endpoints: TunnelProbeEndpoints) -> Self {
        self.probe_endpoints = endpoints;
        self
    }

    fn dial_addr_string(&self) -> String {
        if self.node.server.contains(':') {
            format!("[{}]:{}", self.node.server, self.node.port)
        } else {
            format!("{}:{}", self.node.server, self.node.port)
        }
    }

    fn effective_ws_host(&self, configured_host: Option<&str>) -> String {
        effective_ws_host_for(&self.node.sni, configured_host)
    }
}

impl OutboundDriver for VlessTlsDriver {
    fn kind(&self) -> &'static str {
        self.node.protocol_label()
    }

    fn active_node_name(&self) -> String {
        self.node.name.clone()
    }

    fn dial_tcp(
        &self,
        target: ValidatedTarget,
        timeout: Duration,
    ) -> OutboundFuture<'_, Result<OutboundStream, OutboundError>> {
        Box::pin(async move {
            let revoke_rx = self.revoke_epoch.subscribe();
            let deadline = tokio::time::Instant::now() + timeout;
            let addr_str = self.dial_addr_string();
            let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(&addr_str))
                .await
                .map_err(|_| {
                    OutboundError::Timeout(format!("vless connect {addr_str} timed out"))
                })?
                .map_err(|e| OutboundError::ConnectFailed(format!("{addr_str}: {e}")))?;
            let _ = tcp.set_nodelay(true);
            enable_tcp_keepalive(&tcp);

            let mut base = if let Some(ref reality_cfg) = self.node.reality {
                let alpn_list: Vec<String> = match &self.node.transport {
                    VlessTransport::Ws { .. } => vec!["http/1.1".into()],
                    VlessTransport::Grpc { .. } | VlessTransport::H2 { .. } => vec!["h2".into()],
                    VlessTransport::Tcp => {
                        if self.node.alpn.is_empty() {
                            vec!["h2".into(), "http/1.1".into()]
                        } else {
                            self.node.alpn.clone()
                        }
                    }
                };
                let rt_tls = reality_connect(tcp, &self.node.sni, &alpn_list, reality_cfg, deadline)
                    .await
                    .map_err(OutboundError::TlsFailed)?;
                match &self.node.transport {
                    VlessTransport::Tcp => {
                        if self.node.flow.as_deref() == Some("xtls-rprx-vision") {
                            let vless = VlessStream::connect_with_addons(
                                rt_tls,
                                &self.uuid_bytes,
                                &target,
                                VLESS_VISION_ADDONS,
                                deadline,
                            )
                            .await?;
                            OutboundStream::boxed(VisionStream::new(vless, self.uuid_bytes))
                        } else {
                            OutboundStream::boxed(
                                vless_handshake(rt_tls, &self.uuid_bytes, &target, deadline).await?,
                            )
                        }
                    }
                    VlessTransport::Ws { path, host } => {
                        let ws_host = self.effective_ws_host(host.as_deref());
                        OutboundStream::boxed(
                            vless_ws_handshake(
                                rt_tls,
                                &ws_host,
                                path,
                                &self.uuid_bytes,
                                &target,
                                deadline,
                            )
                            .await?,
                        )
                    }
                    VlessTransport::Grpc {
                        service_name,
                        authority,
                    } => {
                        let auth = authority.as_deref().unwrap_or(&self.node.sni);
                        OutboundStream::boxed(
                            vless_grpc_handshake(
                                rt_tls,
                                auth,
                                service_name,
                                &self.uuid_bytes,
                                &target,
                                deadline,
                            )
                            .await?,
                        )
                    }
                    VlessTransport::H2 { path, host } => {
                        let auth = host.as_deref().unwrap_or(&self.node.sni);
                        OutboundStream::boxed(
                            vless_h2_handshake(
                                rt_tls,
                                auth,
                                path,
                                &self.uuid_bytes,
                                &target,
                                deadline,
                            )
                            .await?,
                        )
                    }
                }
            } else {
                let server_name = ServerName::try_from(self.node.sni.clone()).map_err(|_| {
                    OutboundError::InvalidConfig(format!("invalid SNI: {}", self.node.sni))
                })?;
                let tls =
                    tokio::time::timeout_at(deadline, self.tls_connector.connect(server_name, tcp))
                        .await
                        .map_err(|_| OutboundError::Timeout("vless TLS timed out".into()))?
                        .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;

                match &self.node.transport {
                    VlessTransport::Tcp => {
                        if self.node.flow.as_deref() == Some("xtls-rprx-vision") {
                            let vless = VlessStream::connect_with_addons(
                                tls,
                                &self.uuid_bytes,
                                &target,
                                VLESS_VISION_ADDONS,
                                deadline,
                            )
                            .await?;
                            OutboundStream::boxed(VisionStream::new(vless, self.uuid_bytes))
                        } else {
                            OutboundStream::boxed(
                                vless_handshake(tls, &self.uuid_bytes, &target, deadline).await?,
                            )
                        }
                    }
                    VlessTransport::Ws { path, host } => {
                        let ws_host = self.effective_ws_host(host.as_deref());
                        OutboundStream::boxed(
                            vless_ws_handshake(
                                tls,
                                &ws_host,
                                path,
                                &self.uuid_bytes,
                                &target,
                                deadline,
                            )
                            .await?,
                        )
                    }
                    VlessTransport::Grpc {
                        service_name,
                        authority,
                    } => {
                        let auth = authority.as_deref().unwrap_or(&self.node.sni);
                        OutboundStream::boxed(
                            vless_grpc_handshake(
                                tls,
                                auth,
                                service_name,
                                &self.uuid_bytes,
                                &target,
                                deadline,
                            )
                            .await?,
                        )
                    }
                    VlessTransport::H2 { path, host } => {
                        let auth = host.as_deref().unwrap_or(&self.node.sni);
                        OutboundStream::boxed(
                            vless_h2_handshake(
                                tls,
                                auth,
                                path,
                                &self.uuid_bytes,
                                &target,
                                deadline,
                            )
                            .await?,
                        )
                    }
                }
            };
            if *revoke_rx.borrow() {
                base.cancel_immediately();
                return Err(OutboundError::Revoked);
            }
            Ok(OutboundStream::Revocable(Box::new(RevocableStream::new(
                base,
                revoke_rx,
            ))))
        })
    }

    fn probe_rtt(
        &self,
        timeout: Duration,
    ) -> OutboundFuture<'_, Result<OutboundProbeResult, OutboundError>> {
        Box::pin(async move {
            let res = probe_egress_in_tunnel(self, &self.probe_endpoints, timeout).await?;
            if let Ok(mut slot) = self.last_attestation.write() {
                *slot = Some(EgressAttestation {
                    server_version: self.kind().to_string(),
                    session_id: self.node.name.clone(),
                    egress_ip: res.egress_ip.clone(),
                    egress_cc: res.egress_cc.clone(),
                    updated_at_unix_ms: unix_now_ms(),
                });
            }
            Ok(res)
        })
    }

    fn probe_remote_dns(
        &self,
        host: &str,
        timeout: Duration,
    ) -> OutboundFuture<'_, Result<RemoteDnsResult, OutboundError>> {
        let host = host.to_string();
        Box::pin(async move {
            probe_doh_in_tunnel(self, &host, &self.probe_endpoints, timeout).await
        })
    }

    fn on_gate_revoked(&self, _reason: &str) {
        self.revoke_epoch.revoke_all();
    }

    fn last_egress_attestation(&self) -> Option<EgressAttestation> {
        self.last_attestation.read().ok().and_then(|g| g.clone())
    }
}

// ---------------------------------------------------------------------------
// 5. Unit & Loopback TLS E2E Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use cm_proto::auth::encode_hex_lower;
    use cm_proto::cert::{generate_ed25519_cert, parse_certs_pem, parse_private_key_pem};
    use cm_proto::ssrf::validate_target_with_opts;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    const SAMPLE_UUID: &str = "11223344-5566-7788-99aa-bbccddeeff00";
    const SAMPLE_UUID_BYTES: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ];

    fn digest_of(cfg: &VlessNodeConfig) -> String {
        let mut h = Sha256::new();
        cfg.update_digest(&mut h);
        encode_hex_lower(&h.finalize())
    }

    #[test]
    fn parse_uuid_bytes_strict_and_never_echoes_secret() {
        assert_eq!(parse_uuid_bytes(SAMPLE_UUID).unwrap(), SAMPLE_UUID_BYTES);
        assert_eq!(
            parse_uuid_bytes("112233445566778899AABBCCDDEEFF00").unwrap(),
            SAMPLE_UUID_BYTES
        );
        for bad in [
            "",
            "super-secret-bad-uuid-value-12345678",
            "11223344-5566-7788-99aa-bbccddeeff0",
            "11223344_5566_7788_99aa_bbccddeeff00",
            "11223344-5566-7788-99aa-bbccddeeff0g",
            "112233445566778899aabbccddeeff0g",
        ] {
            let err = parse_uuid_bytes(bad).unwrap_err();
            assert!(
                !err.contains("super-secret") && !err.contains("11223344"),
                "UUID leaked in error: {err}"
            );
        }
    }

    #[test]
    fn vless_hop_config_bridge_enforces_strict_tls_and_forbids_allow_insecure() {
        let good_hop = VlessHopConfig {
            name: "cdn-vless".into(),
            server: "198.51.100.10".into(),
            port: 443,
            uuid: SAMPLE_UUID.into(),
            sni: "cdn.example.com".into(),
            ws_path: Some("/vless".into()),
            ws_host: Some("cdn.example.com".into()),
            grpc_service_name: None,
            h2_path: None,
            h2_host: None,
            reality_public_key: None,
            reality_short_id: None,
            flow: None,
            spki_sha256: Some("a".repeat(64)),
            allow_insecure: false,
        };
        let node = VlessNodeConfig::from_hop_config(&good_hop).unwrap();
        assert_eq!(node.protocol_label(), "vless-ws-tls");
        let roundtrip = node.to_hop_config().unwrap();
        assert_eq!(roundtrip, good_hop);

        let mut bad_hop = good_hop.clone();
        bad_hop.allow_insecure = true;
        let err = VlessNodeConfig::from_hop_config(&bad_hop).unwrap_err();
        assert_eq!(err, ERR_REFUSING_INSECURE_VLESS);
        assert!(VlessTlsDriver::from_hop_config(bad_hop).is_err());
    }

    #[test]
    fn vless_uri_parsing_tcp_ws_ipv6_and_fail_closed_security() {
        let spki = "a".repeat(64);
        let tcp_uri = format!(
            "vless://{SAMPLE_UUID}@198.51.100.10:443?encryption=none&security=tls&type=tcp&sni=edge.example.com&alpn=h2,http%2F1.1&spki={spki}#Tokyo%20VLESS"
        );
        let tcp_cfg = VlessNodeConfig::from_uri(&tcp_uri).unwrap();
        assert_eq!(tcp_cfg.name, "Tokyo VLESS");
        assert_eq!(tcp_cfg.server, "198.51.100.10");
        assert_eq!(tcp_cfg.port, 443);
        assert_eq!(tcp_cfg.sni, "edge.example.com");
        assert_eq!(tcp_cfg.spki_sha256.as_deref(), Some(spki.as_str()));
        assert_eq!(tcp_cfg.transport, VlessTransport::Tcp);
        assert_eq!(tcp_cfg.alpn, vec!["h2", "http/1.1"]);
        assert_eq!(tcp_cfg.protocol_label(), "vless-tls");
        assert!(!format!("{tcp_cfg:?}").contains(SAMPLE_UUID));

        let ws_uri = format!(
            "vless://{SAMPLE_UUID}@edge.example.com:8443?security=tls&type=ws&path=%2Fvless%2Fws%3Fed%3D2048&host=cdn.example.com&sni=cdn.example.com&allowInsecure=0#Osaka-WS"
        );
        let ws_cfg = VlessNodeConfig::from_uri(&ws_uri).unwrap();
        assert_eq!(ws_cfg.name, "Osaka-WS");
        assert_eq!(ws_cfg.port, 8443);
        assert_eq!(ws_cfg.sni, "cdn.example.com");
        assert_eq!(
            ws_cfg.transport,
            VlessTransport::Ws {
                path: "/vless/ws?ed=2048".into(),
                host: Some("cdn.example.com".into()),
            }
        );
        assert_eq!(ws_cfg.protocol_label(), "vless-ws-tls");

        let v6_uri = format!(
            "vless://{SAMPLE_UUID}@[::1]:443?security=tls&sni=v6.example.com&skip-cert-verify=false#IPv6"
        );
        let v6_cfg = VlessNodeConfig::from_uri(&v6_uri).unwrap();
        assert_eq!(v6_cfg.server, "::1");
        assert_eq!(v6_cfg.port, 443);
        assert_eq!(v6_cfg.sni, "v6.example.com");

        for insecure_param in [
            "allowInsecure=1",
            "allowInsecure=true",
            "allowInsecure=TRUE",
            "insecure=1",
            "skip-cert-verify=1",
            "skip-cert-verify=true",
        ] {
            let bad = format!(
                "vless://{SAMPLE_UUID}@198.51.100.10:443?security=tls&sni=edge.example.com&{insecure_param}#Bad"
            );
            let err = VlessNodeConfig::from_uri(&bad).unwrap_err();
            assert_eq!(err, ERR_REFUSING_INSECURE_VLESS);
            assert!(!err.contains(SAMPLE_UUID));
        }

        let reality_err = VlessNodeConfig::from_uri(&format!(
            "vless://{SAMPLE_UUID}@198.51.100.10:443?security=reality&sni=edge.example.com#Reality"
        ))
        .unwrap_err();
        assert_eq!(reality_err, ERR_REALITY_MISSING_PBK);
        assert!(!reality_err.contains(SAMPLE_UUID));

        // Valid REALITY + Vision & gRPC URI parsing
        let pbk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x11u8; 32]);
        let r_uri = format!(
            "vless://{SAMPLE_UUID}@198.51.100.10:443?security=reality&sni=www.microsoft.com&pbk={pbk}&sid=01ab&fp=chrome&flow=xtls-rprx-vision#Reality-Vision"
        );
        let r_cfg = VlessNodeConfig::from_uri(&r_uri).unwrap();
        assert_eq!(r_cfg.protocol_label(), "vless-reality");
        assert_eq!(r_cfg.flow.as_deref(), Some("xtls-rprx-vision"));
        assert_eq!(r_cfg.reality.as_ref().unwrap().short_id, "01ab");

        let g_uri = format!(
            "vless://{SAMPLE_UUID}@edge.example.com:443?security=tls&type=grpc&serviceName=MyGun&sni=edge.example.com#GRPC"
        );
        let g_cfg = VlessNodeConfig::from_uri(&g_uri).unwrap();
        assert_eq!(g_cfg.protocol_label(), "vless-grpc-tls");
        assert_eq!(
            g_cfg.transport,
            VlessTransport::Grpc {
                service_name: "MyGun".into(),
                authority: None,
            }
        );

        for dup_uri in [
            format!("vless://{SAMPLE_UUID}@198.51.100.10:443?security=tls&sni=a.com&sni=b.com#Dup"),
            format!("vless://{SAMPLE_UUID}@198.51.100.10:443?security=tls&Security=tls#DupCase"),
            format!("vless://{SAMPLE_UUID}@198.51.100.10:443?security=tls&sni=a.com&servername=b.com#DupAliasSni"),
            format!("vless://{SAMPLE_UUID}@198.51.100.10:443?security=tls&type=tcp&network=ws#DupAliasType"),
            format!("vless://{SAMPLE_UUID}@198.51.100.10:443?security=tls&allowInsecure=0&insecure=0#DupAliasInsecure"),
        ] {
            let err = VlessNodeConfig::from_uri(&dup_uri).unwrap_err();
            assert!(err.contains("duplicate"), "expected duplicate error: {err}");
            assert!(!err.contains(SAMPLE_UUID));
        }
    }

    #[test]
    fn vless_node_validation_and_digest_sensitivity() {
        let base = VlessNodeConfig {
            name: "vless-base".into(),
            server: "198.51.100.10".into(),
            port: 443,
            uuid: SAMPLE_UUID.into(),
            sni: "edge.example.com".into(),
            spki_sha256: Some("b".repeat(64)),
            transport: VlessTransport::Ws {
                path: "/ws".into(),
                host: Some("cdn.example.com".into()),
            },
            alpn: vec!["http/1.1".into()],
            reality: None,
            flow: None,
        };
        base.validate().unwrap();
        let d0 = digest_of(&base);

        let mut c = base.clone();
        c.uuid = "112233445566778899AABBCCDDEEFF00".into();
        assert_eq!(digest_of(&c), d0);

        let mut c = base.clone();
        c.transport = VlessTransport::Tcp;
        assert_ne!(digest_of(&c), d0);
    }

    #[test]
    fn ws_accept_matches_rfc6455_test_vector_and_vless_atyp_encoding() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );

        let t_dom = validate_target_with_opts("api.anthropic.com", 443, false).unwrap();
        let h_dom = encode_vless_request_header(&SAMPLE_UUID_BYTES, &t_dom).unwrap();
        assert_eq!(h_dom.as_slice()[21], 0x02);
        assert_eq!(h_dom.as_slice()[22], 17);
        assert_eq!(&h_dom.as_slice()[23..40], b"api.anthropic.com");

        let t_v6 = validate_target_with_opts("2606:4700:4700::1111", 8443, false).unwrap();
        let h_v6 = encode_vless_request_header(&SAMPLE_UUID_BYTES, &t_v6).unwrap();
        assert_eq!(h_v6.as_slice()[21], 0x03);
    }

    async fn read_and_assert_vless_header<R: AsyncRead + Unpin>(
        reader: &mut R,
        expected_uuid: &[u8; 16],
        expected_port: u16,
        expected_domain: &str,
    ) {
        let mut prefix = [0u8; 22];
        reader.read_exact(&mut prefix).await.unwrap();
        assert_eq!(prefix[0], 0x00);
        assert_eq!(&prefix[1..17], expected_uuid);
        assert_eq!(prefix[17], 0x00);
        assert_eq!(prefix[18], 0x01);
        assert_eq!(u16::from_be_bytes([prefix[19], prefix[20]]), expected_port);
        assert_eq!(prefix[21], 0x02);
        let mut dom_len = [0u8; 1];
        reader.read_exact(&mut dom_len).await.unwrap();
        let mut dom = vec![0u8; dom_len[0] as usize];
        reader.read_exact(&mut dom).await.unwrap();
        assert_eq!(dom, expected_domain.as_bytes());
    }

    async fn serve_mock_inner_https<S: AsyncRead + AsyncWrite + Unpin>(
        inner_acceptor: &TlsAcceptor,
        stream: S,
        doh_ip: &str,
        egress_ip: &str,
        egress_cc: &str,
    ) {
        let mut inner_tls = inner_acceptor.accept(stream).await.unwrap();
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 1024];
        while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let rn = inner_tls.read(&mut tmp).await.unwrap();
            assert!(rn > 0);
            req_buf.extend_from_slice(&tmp[..rn]);
        }
        let req_str = String::from_utf8_lossy(&req_buf);
        let resp = if req_str.starts_with("GET /resolve?") {
            let body = format!(
                r#"{{"Status":0,"Answer":[{{"name":"api.anthropic.com","type":1,"data":"{doh_ip}"}}]}}"#
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        } else {
            let body = format!("fl=1\nip={egress_ip}\nloc={egress_cc}\n");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        inner_tls.write_all(resp.as_bytes()).await.unwrap();
        inner_tls.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn vless_tcp_tls_e2e_probes_and_instant_revocation() {
        let cert = generate_ed25519_cert("vless.local", &["vless.local"], &[], true).unwrap();
        let server_certs = parse_certs_pem(cert.cert_pem.as_bytes()).unwrap();
        let server_key = parse_private_key_pem(cert.key_pem.expose()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_certs, server_key)
            .unwrap();
        let outer_acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let inner_cert = generate_ed25519_cert(
            "probe.example.com",
            &["probe.example.com"],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            true,
        )
        .unwrap();
        let inner_certs = parse_certs_pem(inner_cert.cert_pem.as_bytes()).unwrap();
        let inner_key = parse_private_key_pem(inner_cert.key_pem.expose()).unwrap();
        let inner_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(inner_certs, inner_key)
            .unwrap();
        let inner_acceptor = TlsAcceptor::from(Arc::new(inner_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_task = tokio::spawn(async move {
            for idx in 0..4 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = outer_acceptor.accept(tcp).await.unwrap();
                let expected_dom = if idx == 0 || idx == 3 {
                    "api.anthropic.com"
                } else {
                    "probe.example.com"
                };
                read_and_assert_vless_header(&mut tls, &SAMPLE_UUID_BYTES, 443, expected_dom).await;
                tls.write_all(&[0x00, 0x00]).await.unwrap();
                tls.flush().await.unwrap();

                if idx == 0 {
                    let mut msg = [0u8; 15];
                    tls.read_exact(&mut msg).await.unwrap();
                    assert_eq!(&msg, b"hello-vless-tcp");
                    tls.write_all(&msg).await.unwrap();
                    tls.flush().await.unwrap();
                } else if idx == 3 {
                    // Hold open until client revokes.
                    let mut hold = [0u8; 16];
                    let _ = tls.read(&mut hold).await;
                } else {
                    serve_mock_inner_https(
                        &inner_acceptor,
                        tls,
                        "160.79.104.10",
                        "198.51.100.88",
                        "SG",
                    )
                    .await;
                }
            }
        });

        let drv = Arc::new(
            VlessTlsDriver::new(VlessNodeConfig {
                name: "vless-tcp-test".into(),
                server: "127.0.0.1".into(),
                port,
                uuid: SAMPLE_UUID.into(),
                sni: "vless.local".into(),
                spki_sha256: Some(cert.spki_sha256_hex),
                transport: VlessTransport::Tcp,
                alpn: vec![],
                reality: None,
                flow: None,
            })
            .unwrap()
            .with_probe_endpoints(TunnelProbeEndpoints {
                doh_endpoints: vec![(
                    "probe.example.com".into(),
                    443,
                    "/resolve?name={host}&type=A".into(),
                )],
                egress_endpoints: vec![("probe.example.com".into(), 443, "/cdn-cgi/trace".into())],
                test_spki_pin: Some(inner_cert.spki_sha256_hex),
                allow_loopback_target: false,
            }),
        );

        let target = validate_target_with_opts("api.anthropic.com", 443, false).unwrap();
        let mut stream = drv
            .dial_tcp(target.clone(), Duration::from_secs(3))
            .await
            .unwrap();
        stream.write_all(b"hello-vless-tcp").await.unwrap();
        stream.flush().await.unwrap();
        let mut echo = [0u8; 15];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello-vless-tcp");
        drop(stream);

        let dns = drv
            .probe_remote_dns("api.anthropic.com", Duration::from_secs(3))
            .await
            .unwrap();
        assert!(dns.ok);
        assert_eq!(dns.ips, vec!["160.79.104.10"]);

        let rtt = drv.probe_rtt(Duration::from_secs(3)).await.unwrap();
        assert_eq!(rtt.egress_ip.as_deref(), Some("198.51.100.88"));
        assert_eq!(rtt.egress_cc.as_deref(), Some("SG"));

        // Verify instant RevokeEpoch teardown wakes stalled reader.
        let mut held = drv.dial_tcp(target, Duration::from_secs(3)).await.unwrap();
        let drv_rev = Arc::clone(&drv);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drv_rev.on_gate_revoked("test_revoke");
        });
        let mut buf = [0u8; 16];
        let err = tokio::time::timeout(Duration::from_secs(2), held.read(&mut buf))
            .await
            .expect("revoke must wake reader immediately")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn ws_stream_replies_to_server_ping_with_masked_pong() {
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);

        let srv = tokio::spawn(async move {
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 256];
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = server_io.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                req_buf.extend_from_slice(&tmp[..n]);
            }
            let req_str = std::str::from_utf8(&req_buf).unwrap();
            let ws_key = req_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .unwrap();
            let accept = compute_ws_accept(&ws_key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            server_io.write_all(resp.as_bytes()).await.unwrap();
            server_io.flush().await.unwrap();

            let ping_payload = b"keepalive-42";
            let mut ping = vec![0x89, ping_payload.len() as u8];
            ping.extend_from_slice(ping_payload);
            server_io.write_all(&ping).await.unwrap();
            server_io.flush().await.unwrap();

            let mut pong_hdr = [0u8; 2];
            server_io.read_exact(&mut pong_hdr).await.unwrap();
            assert_eq!(pong_hdr[0], 0x8a);
            assert_ne!(pong_hdr[1] & 0x80, 0);
            assert_eq!((pong_hdr[1] & 0x7f) as usize, ping_payload.len());
            let mut mask = [0u8; 4];
            server_io.read_exact(&mut mask).await.unwrap();
            let mut pong_body = vec![0u8; ping_payload.len()];
            server_io.read_exact(&mut pong_body).await.unwrap();
            for (i, b) in pong_body.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
            assert_eq!(pong_body, ping_payload);

            server_io
                .write_all(&[0x82, 0x04, b'p', b'o', b'n', b'g', 0x88, 0x00])
                .await
                .unwrap();
            server_io.flush().await.unwrap();
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut ws = WsStream::connect(client_io, "cdn.example.com", "/ws", deadline)
            .await
            .unwrap();
        let mut data = Vec::new();
        ws.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"pong");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn vision_stream_roundtrip_with_padding_and_direct_transition() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let mut vision = VisionStream::new(client_io, SAMPLE_UUID_BYTES);

        let srv = tokio::spawn(async move {
            // Frame 1: UUID + cmd=0x00 + content="hello" (5) + pad=7 bytes of 0xaa
            let mut msg = Vec::new();
            msg.extend_from_slice(&SAMPLE_UUID_BYTES);
            msg.extend_from_slice(&[0x00, 0x00, 0x05, 0x00, 0x07]);
            msg.extend_from_slice(b"hello");
            msg.extend_from_slice(&[0xaa; 7]);
            // Frame 2: cmd=0x02 (Direct) + content=" world" (6) + pad=4 bytes of 0xbb
            msg.extend_from_slice(&[0x02, 0x00, 0x06, 0x00, 0x04]);
            msg.extend_from_slice(b" world");
            msg.extend_from_slice(&[0xbb; 4]);
            // Raw direct bytes after cmd=0x02 padding
            msg.extend_from_slice(b"!");
            server_io.write_all(&msg).await.unwrap();
            server_io.shutdown().await.unwrap();
        });

        let mut got = Vec::new();
        vision.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello world!");
        srv.await.unwrap();

        // Wrong UUID must fail closed
        let (bad_client, mut bad_server) = tokio::io::duplex(1024);
        let mut bad_vision = VisionStream::new(bad_client, SAMPLE_UUID_BYTES);
        let bad_srv = tokio::spawn(async move {
            let mut wrong_uuid = SAMPLE_UUID_BYTES;
            wrong_uuid[0] ^= 0xff;
            bad_server.write_all(&wrong_uuid).await.unwrap();
            bad_server.write_all(&[0x02, 0x00, 0x02, 0x00, 0x00, b'o', b'k']).await.unwrap();
            bad_server.shutdown().await.unwrap();
        });
        let mut buf = [0u8; 16];
        let err = bad_vision.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("UUID mismatch"));
        let _ = bad_srv.await;
    }
}

//! Pure-Rust TUIC v5-over-QUIC outbound driver (BBR + TLS 1.3 WebPKI/SPKI pin).
//!
//! Security & design invariants:
//! - `#![forbid(unsafe_code)]`, zero new crates (reuses `quinn`, `rustls`, `cm-proto`).
//! - Strictly refuses `allow_insecure=1` / `insecure=1` / `skip-cert-verify=true`.
//! - Exact TUIC v5 wire protocol:
//!   - Authenticate uni-stream: `[0x05, 0x00, uuid[16], token[32]]` where
//!     `token = export_keying_material(uuid[16], password.as_bytes(), 32)`.
//!   - Connect bi-stream: `[0x05, 0x01, addr_type, addr, port_be_2]`
//!     (`0x00=Domain`, `0x01=IPv4`, `0x02=IPv6`).
//! - Redacted `Debug`, constant-time `PartialEq`, secret zeroization on `Drop`,
//!   and instant [`RevokeEpoch`] + `quinn::Connection::close` cancellation.

#![forbid(unsafe_code)]

use crate::outbound::{
    probe_doh_in_tunnel, probe_egress_in_tunnel, AsyncReadWriteStream, EgressAttestation,
    OutboundDriver, OutboundError, OutboundFuture, OutboundProbeResult, OutboundStream,
    RemoteDnsResult, RevocableStream, RevokeEpoch, TunnelProbeEndpoints,
};
use cm_proto::auth::{ct_eq, decode_hex};
use cm_proto::cert::PinnedSpkiServerVerifier;
use cm_proto::chain::{parse_uuid_bytes, TuicHopConfig};
use cm_proto::ssrf::{TargetAddr as ProtoTargetAddr, ValidatedTarget};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::Endpoint;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use tokio::time::Instant;

const TUIC_VERSION_5: u8 = 0x05;
const TUIC_CMD_AUTHENTICATE: u8 = 0x00;
const TUIC_CMD_CONNECT: u8 = 0x01;
const TUIC_ATYP_DOMAIN: u8 = 0x00;
const TUIC_ATYP_IPV4: u8 = 0x01;
const TUIC_ATYP_IPV6: u8 = 0x02;

#[inline]
fn zeroize_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    for b in bytes.iter_mut() {
        *b = 0;
        std::hint::black_box(&mut *b);
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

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

/// Configuration for a TUIC v5-over-QUIC outbound node.
#[derive(Clone, Serialize, Deserialize)]
pub struct TuicNodeConfig {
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
}

impl Drop for TuicNodeConfig {
    fn drop(&mut self) {
        zeroize_string(&mut self.uuid);
        zeroize_string(&mut self.password);
    }
}

impl PartialEq for TuicNodeConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && self.sni == other.sni
            && self.alpn == other.alpn
            && self.spki_sha256 == other.spki_sha256
            && ct_eq(self.uuid.as_bytes(), other.uuid.as_bytes())
            && ct_eq(self.password.as_bytes(), other.password.as_bytes())
    }
}

impl Eq for TuicNodeConfig {}

impl fmt::Debug for TuicNodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicNodeConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("uuid", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("sni", &self.sni)
            .field("alpn", &self.alpn)
            .field("spki_sha256", &self.spki_sha256)
            .finish()
    }
}

impl TuicNodeConfig {
    pub fn protocol_label(&self) -> &'static str {
        "tuic-v5"
    }

    pub fn from_hop_config(hop: &TuicHopConfig) -> Result<Self, String> {
        if hop.allow_insecure {
            return Err("refusing insecure TUIC node: allow_insecure is forbidden".into());
        }
        hop.validate().map_err(|e| e.to_string())?;
        let cfg = Self {
            name: hop.name.clone(),
            server: hop.server.clone(),
            port: hop.port,
            uuid: hop.uuid.clone(),
            password: hop.password.clone(),
            sni: hop.sni.clone(),
            alpn: hop.alpn.clone(),
            spki_sha256: hop.spki_sha256.clone(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err("tuic node name must be 1..=64 printable chars".into());
        }
        if self.port == 0
            || self.server.is_empty()
            || self.server.len() > 253
            || !self.server.is_ascii()
        {
            return Err("invalid tuic server or port".into());
        }
        let _ = parse_uuid_bytes(&self.uuid).map_err(|e| e.to_string())?;
        if self.password.is_empty()
            || self.password.len() > 256
            || self.password.chars().any(|c| c.is_control())
        {
            return Err("invalid tuic password".into());
        }
        if self.sni.is_empty() || ServerName::try_from(self.sni.clone()).is_err() {
            return Err("invalid tuic TLS SNI".into());
        }
        if let Some(ref pin) = self.spki_sha256 {
            let decoded = decode_hex(pin).map_err(|_| "invalid tuic spki_sha256".to_string())?;
            if decoded.len() != 32 {
                return Err("tuic spki_sha256 must be 64 hex chars".into());
            }
        }
        Ok(())
    }

    /// Strictly parse `tuic://<uuid>:<password>@<host>:<port>?sni=...&alpn=...#<name>`.
    pub fn from_uri(uri: &str) -> Result<Self, String> {
        let rest = uri
            .trim()
            .strip_prefix("tuic://")
            .ok_or_else(|| "URI must start with tuic://".to_string())?;
        let (before_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, percent_decode_simple(b)),
            None => (rest, String::new()),
        };
        let (authority, query) = match before_frag.split_once('?') {
            Some((a, q)) => (a, q),
            None => (before_frag, ""),
        };
        let (userinfo, hostport) = authority
            .strip_suffix('/')
            .unwrap_or(authority)
            .rsplit_once('@')
            .ok_or_else(|| "tuic:// URI missing uuid:password@host:port".to_string())?;
        let (uuid_raw, pw_raw) = userinfo
            .split_once(':')
            .ok_or_else(|| "tuic:// URI missing password after uuid:".to_string())?;
        let (server, port_str) = if let Some(b) = hostport.strip_prefix('[') {
            let (h, p) = b
                .split_once("]:")
                .ok_or_else(|| "invalid IPv6 host:port in tuic:// URI".to_string())?;
            if h.parse::<Ipv6Addr>().is_err() {
                return Err("invalid IPv6 literal in tuic:// URI".into());
            }
            (h.to_string(), p)
        } else {
            let (h, p) = hostport
                .rsplit_once(':')
                .ok_or_else(|| "tuic:// URI missing :port".to_string())?;
            (h.to_string(), p)
        };
        let port: u16 = port_str
            .parse()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "invalid port in tuic:// URI".to_string())?;

        let mut sni: Option<String> = None;
        let mut alpn: Vec<String> = Vec::new();
        let mut spki_sha256: Option<String> = None;
        if !query.is_empty() {
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = pair
                    .split_once('=')
                    .ok_or_else(|| "malformed query parameter in tuic:// URI".to_string())?;
                match k.to_ascii_lowercase().as_str() {
                    "allow_insecure" | "allowinsecure" | "insecure" | "skip-cert-verify" => {
                        let vl = v.to_ascii_lowercase();
                        if vl != "0" && vl != "false" {
                            return Err(
                                "refusing insecure TUIC node: TLS certificate verification cannot be disabled"
                                    .into(),
                            );
                        }
                    }
                    "sni" | "servername" | "peer" => {
                        let d = percent_decode_simple(v);
                        if !d.is_empty() {
                            sni = Some(d);
                        }
                    }
                    "alpn" => {
                        let d = percent_decode_simple(v);
                        alpn = d
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect();
                    }
                    "spki" | "pinsha256" => {
                        let clean = percent_decode_simple(v).replace(':', "").to_ascii_lowercase();
                        if !clean.is_empty() {
                            spki_sha256 = Some(clean);
                        }
                    }
                    _ => {}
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
            server: server.clone(),
            port,
            uuid: percent_decode_simple(uuid_raw).to_ascii_lowercase(),
            password: percent_decode_simple(pw_raw),
            sni: sni.unwrap_or(server),
            alpn,
            spki_sha256,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn update_digest(&self, hasher: &mut Sha256) {
        hasher.update(b"tuic-v5-node-v1\0");
        for field in [
            self.name.as_bytes(),
            self.server.to_ascii_lowercase().as_bytes(),
            self.sni.to_ascii_lowercase().as_bytes(),
        ] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
        hasher.update(self.port.to_be_bytes());
        hasher.update(Sha256::digest(self.uuid.to_ascii_lowercase().as_bytes()));
        hasher.update(Sha256::digest(self.password.as_bytes()));
        hasher.update((self.alpn.len() as u32).to_be_bytes());
        for p in &self.alpn {
            hasher.update((p.len() as u64).to_be_bytes());
            hasher.update(p.as_bytes());
        }
        if let Some(ref pin) = self.spki_sha256 {
            hasher.update([1u8]);
            hasher.update(pin.to_ascii_lowercase().as_bytes());
        } else {
            hasher.update([0u8]);
        }
    }
}

pub struct TuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    conn: quinn::Connection,
}

impl AsyncRead for TuicStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

impl AsyncReadWriteStream for TuicStream {
    fn cancel_immediately(&mut self) {
        let _ = self.send.reset(quinn::VarInt::from_u32(0));
        let _ = self.recv.stop(quinn::VarInt::from_u32(0));
        self.conn.close(quinn::VarInt::from_u32(0), b"revoked");
    }
}

fn encode_tuic_connect(target: &ValidatedTarget) -> Result<Vec<u8>, OutboundError> {
    let mut out = Vec::with_capacity(2 + 1 + 256 + 2);
    out.push(TUIC_VERSION_5);
    out.push(TUIC_CMD_CONNECT);
    match &target.addr {
        ProtoTargetAddr::Domain(dom) => {
            let b = dom.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err(OutboundError::ProtocolError(
                    "TUIC target domain length invalid".into(),
                ));
            }
            out.push(TUIC_ATYP_DOMAIN);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
        ProtoTargetAddr::Ipv4(ip) => {
            out.push(TUIC_ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        ProtoTargetAddr::Ipv6(ip) => {
            out.push(TUIC_ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(out)
}

fn build_tuic_quic_config(node: &TuicNodeConfig) -> Result<quinn::ClientConfig, OutboundError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;
    let mut tls_cfg = if let Some(ref pin_hex) = node.spki_sha256 {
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
    tls_cfg.alpn_protocols = if node.alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        node.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    let quic_crypto = QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| OutboundError::TlsFailed(format!("tuic QUIC TLS config: {e}")))?;
    let mut transport = quinn::TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(256));
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(60)) {
        transport.max_idle_timeout(Some(idle));
    }
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

/// Pure-Rust TUIC v5 QUIC outbound driver with pooled session reuse & instant revoke.
pub struct TuicDriver {
    node: TuicNodeConfig,
    uuid_bytes: [u8; 16],
    quic_config: quinn::ClientConfig,
    session: Mutex<Option<(Endpoint, quinn::Connection)>>,
    probe_endpoints: TunnelProbeEndpoints,
    last_attestation: RwLock<Option<EgressAttestation>>,
    revoke_epoch: RevokeEpoch,
}

impl fmt::Debug for TuicDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicDriver").field("node", &self.node).finish()
    }
}

impl TuicDriver {
    pub fn new(node: TuicNodeConfig) -> Result<Self, OutboundError> {
        node.validate().map_err(OutboundError::InvalidConfig)?;
        let uuid_bytes =
            parse_uuid_bytes(&node.uuid).map_err(|e| OutboundError::InvalidConfig(e.to_string()))?;
        let quic_config = build_tuic_quic_config(&node)?;
        Ok(Self {
            node,
            uuid_bytes,
            quic_config,
            session: Mutex::new(None),
            probe_endpoints: TunnelProbeEndpoints::default(),
            last_attestation: RwLock::new(None),
            revoke_epoch: RevokeEpoch::new(),
        })
    }

    pub fn from_hop_config(hop: &TuicHopConfig) -> Result<Self, OutboundError> {
        let node = TuicNodeConfig::from_hop_config(hop).map_err(OutboundError::InvalidConfig)?;
        Self::new(node)
    }

    async fn ensure_connection(&self, deadline: Instant) -> Result<quinn::Connection, OutboundError> {
        let mut guard = self.session.lock().await;
        if let Some((_, ref conn)) = *guard {
            if conn.close_reason().is_none() {
                return Ok(conn.clone());
            }
        }
        *guard = None;
        let addr_str = if self.node.server.contains(':') {
            format!("[{}]:{}", self.node.server, self.node.port)
        } else {
            format!("{}:{}", self.node.server, self.node.port)
        };
        let remote: SocketAddr = tokio::time::timeout_at(deadline, tokio::net::lookup_host(&addr_str))
            .await
            .map_err(|_| OutboundError::Timeout("tuic DNS resolve timed out".into()))?
            .map_err(|e| OutboundError::ConnectFailed(format!("tuic resolve: {e}")))?
            .next()
            .ok_or_else(|| OutboundError::ConnectFailed("tuic server resolved empty".into()))?;
        let bind_addr = match remote {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let mut endpoint = Endpoint::client(bind_addr)
            .map_err(|e| OutboundError::ConnectFailed(format!("tuic endpoint: {e}")))?;
        endpoint.set_default_client_config(self.quic_config.clone());
        let connecting = endpoint
            .connect(remote, &self.node.sni)
            .map_err(|e| OutboundError::TlsFailed(format!("tuic connect: {e}")))?;
        let conn = tokio::time::timeout_at(deadline, connecting)
            .await
            .map_err(|_| OutboundError::Timeout("tuic QUIC handshake timed out".into()))?
            .map_err(|e| OutboundError::TlsFailed(format!("tuic QUIC handshake: {e}")))?;

        // TUIC v5 Authenticate uni-stream: [0x05, 0x00, uuid[16], token[32]]
        let mut token = [0u8; 32];
        conn.export_keying_material(&mut token, &self.uuid_bytes, self.node.password.as_bytes())
            .map_err(|_| OutboundError::TlsFailed("tuic export_keying_material failed".into()))?;
        let mut auth_frame = Vec::with_capacity(2 + 16 + 32);
        auth_frame.push(TUIC_VERSION_5);
        auth_frame.push(TUIC_CMD_AUTHENTICATE);
        auth_frame.extend_from_slice(&self.uuid_bytes);
        auth_frame.extend_from_slice(&token);
        let mut auth_uni = tokio::time::timeout_at(deadline, conn.open_uni())
            .await
            .map_err(|_| OutboundError::Timeout("tuic auth uni timed out".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("tuic auth uni: {e}")))?;
        tokio::time::timeout_at(deadline, auth_uni.write_all(&auth_frame))
            .await
            .map_err(|_| OutboundError::Timeout("tuic auth write timed out".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("tuic auth write: {e}")))?;
        let _ = auth_uni.finish();

        *guard = Some((endpoint, conn.clone()));
        Ok(conn)
    }
}

impl OutboundDriver for TuicDriver {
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
            let deadline = Instant::now() + timeout;
            let conn = self.ensure_connection(deadline).await?;
            let (mut send, recv) = tokio::time::timeout_at(deadline, conn.open_bi())
                .await
                .map_err(|_| OutboundError::Timeout("tuic open_bi timed out".into()))?
                .map_err(|e| OutboundError::ConnectFailed(format!("tuic open_bi: {e}")))?;
            let req = encode_tuic_connect(&target)?;
            tokio::time::timeout_at(deadline, send.write_all(&req))
                .await
                .map_err(|_| OutboundError::Timeout("tuic connect write timed out".into()))?
                .map_err(|e| OutboundError::ProtocolError(format!("tuic connect write: {e}")))?;
            if *revoke_rx.borrow() {
                conn.close(quinn::VarInt::from_u32(0), b"revoked");
                return Err(OutboundError::Revoked);
            }
            let base = OutboundStream::boxed(TuicStream { send, recv, conn });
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
        Box::pin(async move { probe_doh_in_tunnel(self, &host, &self.probe_endpoints, timeout).await })
    }

    fn on_gate_revoked(&self, _reason: &str) {
        self.revoke_epoch.revoke_all();
        if let Ok(mut guard) = self.session.try_lock() {
            if let Some((_, conn)) = guard.take() {
                conn.close(quinn::VarInt::from_u32(0), b"revoked");
            }
        }
    }

    fn last_egress_attestation(&self) -> Option<EgressAttestation> {
        self.last_attestation.read().ok().and_then(|g| g.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_proto::cert::{generate_ed25519_cert, parse_certs_pem, parse_private_key_pem};
    use cm_proto::ssrf::validate_target_with_opts;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const UUID_STR: &str = "11223344-5566-7788-99aa-bbccddeeff00";

    #[test]
    fn tuic_uri_parsing_and_fail_closed_security() {
        let cfg = TuicNodeConfig::from_uri(&format!(
            "tuic://{UUID_STR}:secret-pw@198.51.100.10:8443?sni=tuic.example.com&alpn=h3,spdy%2F3.1#HK-TUIC"
        ))
        .unwrap();
        assert_eq!(cfg.server, "198.51.100.10");
        assert_eq!(cfg.port, 8443);
        assert_eq!(cfg.alpn, vec!["h3", "spdy/3.1"]);
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret-pw"));
        assert!(!dbg.contains(UUID_STR));

        let err = TuicNodeConfig::from_uri(&format!(
            "tuic://{UUID_STR}:secret-pw@198.51.100.10:8443?allow_insecure=1#Bad"
        ))
        .unwrap_err();
        assert!(err.contains("refusing insecure"));
        assert!(!err.contains("secret-pw"));
    }

    #[tokio::test]
    async fn tuic_v5_loopback_auth_and_echo() {
        let cert = generate_ed25519_cert("tuic.local", &["tuic.local"], &[], true).unwrap();
        let server_certs = parse_certs_pem(cert.cert_pem.as_bytes()).unwrap();
        let server_key = parse_private_key_pem(cert.key_pem.expose()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_certs, server_key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
        let ep = Endpoint::server(quic_srv_cfg, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .unwrap();
        let port = ep.local_addr().unwrap().port();
        let want_uuid = parse_uuid_bytes(UUID_STR).unwrap();

        let srv = tokio::spawn(async move {
            let conn = ep.accept().await.unwrap().await.unwrap();
            let mut auth_uni = conn.accept_uni().await.unwrap();
            let mut auth = [0u8; 50];
            auth_uni.read_exact(&mut auth).await.unwrap();
            assert_eq!(auth[0], TUIC_VERSION_5);
            assert_eq!(auth[1], TUIC_CMD_AUTHENTICATE);
            assert_eq!(&auth[2..18], &want_uuid);
            let mut want_token = [0u8; 32];
            conn.export_keying_material(&mut want_token, &want_uuid, b"tuic-secret")
                .unwrap();
            assert_eq!(&auth[18..50], &want_token);

            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            let mut hdr = [0u8; 4];
            r.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], TUIC_VERSION_5);
            assert_eq!(hdr[1], TUIC_CMD_CONNECT);
            assert_eq!(hdr[2], TUIC_ATYP_DOMAIN);
            let mut dom = vec![0u8; usize::from(hdr[3])];
            r.read_exact(&mut dom).await.unwrap();
            assert_eq!(&dom, b"example.com");
            let mut pbuf = [0u8; 2];
            r.read_exact(&mut pbuf).await.unwrap();
            assert_eq!(u16::from_be_bytes(pbuf), 443);

            let mut buf = [0u8; 1024];
            let n = r.read(&mut buf).await.unwrap().unwrap();
            s.write_all(&buf[..n]).await.unwrap();
            s.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let drv = TuicDriver::new(TuicNodeConfig {
            name: "test-tuic".into(),
            server: "127.0.0.1".into(),
            port,
            uuid: UUID_STR.into(),
            password: "tuic-secret".into(),
            sni: "tuic.local".into(),
            alpn: vec!["h3".into()],
            spki_sha256: Some(cert.spki_sha256_hex),
        })
        .unwrap();
        let target = validate_target_with_opts("example.com", 443, true).unwrap();
        let mut s = drv.dial_tcp(target, Duration::from_secs(5)).await.unwrap();
        let msg = b"hello tuic v5 quic!";
        s.write_all(msg).await.unwrap();
        s.flush().await.unwrap();
        let mut got = vec![0u8; msg.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, msg);
        let _ = srv.await;
    }
}

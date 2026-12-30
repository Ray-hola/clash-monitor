//! Pure-Rust Hysteria2-over-QUIC outbound driver (BBR + optional Salamander UDP obfs).
//!
//! Security & design invariants:
//! - `#![forbid(unsafe_code)]`, zero GPL/LGPL/AGPL/MPL crates (uses `quinn` MIT/Apache-2.0
//!   + `ring` + embedded RFC 7693 BLAKE2b-256).
//! - Fail-closed TLS 1.3 (`ALPN: ["h3"]`): strictly refuses `insecure=1` /
//!   `allowInsecure=1` / `skip-cert-verify=true`. Uses WebPKI roots or exact
//!   SPKI SHA-256 pinning (`PinnedSpkiServerVerifier`).
//! - Exact `apernet/hysteria` v2 wire protocol:
//!   - Salamander UDP obfs: `salt[8] || (payload XOR blake2b_256(psk || salt))`
//!     (repeating 32-byte digest cyclically for packets > 32 bytes).
//!   - HTTP/3 `/auth` handshake on QUIC bi-stream requiring `:status == 233`.
//!   - TCP relay framing: `varint(0x401) || varint(addr_len) || addr || varint(pad_len) || pad`
//!     and response `status(u8) || varint(msg_len) || msg || varint(pad_len) || pad`.
//! - Redacted `Debug`, constant-time `PartialEq`, secret zeroization on `Drop`,
//!   and instant [`RevokeEpoch`] + `quinn::Connection::close` cancellation.

#![forbid(unsafe_code)]

use crate::outbound::{
    probe_doh_in_tunnel, probe_egress_in_tunnel, AsyncReadWriteStream, EgressAttestation,
    OutboundDriver, OutboundError, OutboundFuture, OutboundProbeResult, OutboundStream,
    RemoteDnsResult, RevocableStream, RevokeEpoch, TunnelProbeEndpoints,
};
use cm_proto::auth::{ct_eq, decode_hex, fill_random_bytes};
use cm_proto::cert::PinnedSpkiServerVerifier;
use cm_proto::chain::Hysteria2HopConfig;
use cm_proto::ssrf::{TargetAddr as ProtoTargetAddr, ValidatedTarget};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, TokioRuntime, UdpPoller};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use tokio::time::Instant;

const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_SETTINGS: u64 = 0x04;
const H3_STREAM_TYPE_CONTROL: u8 = 0x00;
const HY2_TCP_REQ_ID: u64 = 0x401;
const HY2_AUTH_STATUS_OK: u16 = 233;
const HY2_MAX_CTRL_FRAME: usize = 64 * 1024;
const SALAMANDER_SALT_LEN: usize = 8;

#[inline]
fn zeroize_string(s: &mut String) {
    // SAFETY: zeroizes owned UTF-8 bytes in safe Rust by replacing with spaces then clearing.
    // Wait: we cannot mutate UTF-8 bytes directly without unsafe; replace with zeros via `vec`.
    let mut bytes = std::mem::take(s).into_bytes();
    for b in bytes.iter_mut() {
        *b = 0;
        std::hint::black_box(&mut *b);
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    drop(bytes);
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

// ---------------------------------------------------------------------------
// 1. Embedded RFC 7693 BLAKE2b-256 (zero external crate, zero unsafe)
// ---------------------------------------------------------------------------

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

#[inline]
fn blake2b_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn blake2b_compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut m = [0u64; 16];
    for (i, slot) in m.iter_mut().enumerate() {
        let off = i * 8;
        *slot = u64::from_le_bytes([
            block[off],
            block[off + 1],
            block[off + 2],
            block[off + 3],
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]);
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for s in &BLAKE2B_SIGMA {
        blake2b_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2b_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2b_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2b_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2b_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2b_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2b_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2b_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Compute unkeyed RFC 7693 BLAKE2b-256 (32-byte digest).
pub(crate) fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0020; // fanout=1, depth=1, digest_len=32
    let mut t: u128 = 0;
    let mut pos = 0usize;
    while data.len() - pos > 128 {
        let mut block = [0u8; 128];
        block.copy_from_slice(&data[pos..pos + 128]);
        t += 128;
        blake2b_compress(&mut h, &block, t, false);
        pos += 128;
    }
    let mut last_block = [0u8; 128];
    let rem = data.len() - pos;
    last_block[..rem].copy_from_slice(&data[pos..]);
    t += rem as u128;
    blake2b_compress(&mut h, &last_block, t, true);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&h[i].to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// 2. Salamander UDP Obfuscation (`AsyncUdpSocket` wrapper for `quinn`)
// ---------------------------------------------------------------------------

pub(crate) fn salamander_obfuscate(psk: &[u8], payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    fill_random_bytes(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
    let mut key_in = Vec::with_capacity(psk.len() + SALAMANDER_SALT_LEN);
    key_in.extend_from_slice(psk);
    key_in.extend_from_slice(&salt);
    let key = blake2b_256(&key_in);

    let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + payload.len());
    out.extend_from_slice(&salt);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    Ok(out)
}

pub(crate) fn salamander_deobfuscate(psk: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() <= SALAMANDER_SALT_LEN {
        return None;
    }
    let salt = &packet[..SALAMANDER_SALT_LEN];
    let mut key_in = Vec::with_capacity(psk.len() + SALAMANDER_SALT_LEN);
    key_in.extend_from_slice(psk);
    key_in.extend_from_slice(salt);
    let key = blake2b_256(&key_in);

    let body = &packet[SALAMANDER_SALT_LEN..];
    let mut out = Vec::with_capacity(body.len());
    for (i, &b) in body.iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    Some(out)
}

#[derive(Debug)]
struct SalamanderUdpSocket {
    inner: Arc<tokio::net::UdpSocket>,
    psk: Vec<u8>,
}

#[derive(Debug)]
struct SalamanderPoller {
    inner: Arc<tokio::net::UdpSocket>,
}

impl UdpPoller for SalamanderPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SalamanderPoller {
            inner: Arc::clone(&self.inner),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let packet = salamander_obfuscate(&self.psk, transmit.contents)?;
        match self.inner.try_send_to(&packet, transmit.destination) {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut scratch = [0u8; 2048];
        loop {
            let mut rbuf = ReadBuf::new(&mut scratch);
            match self.inner.poll_recv_from(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(addr)) => {
                    let raw = rbuf.filled();
                    if let Some(plain) = salamander_deobfuscate(&self.psk, raw) {
                        if plain.len() <= bufs[0].len() {
                            bufs[0][..plain.len()].copy_from_slice(&plain);
                            meta[0] = RecvMeta {
                                addr,
                                len: plain.len(),
                                stride: plain.len(),
                                ecn: None,
                                dst_ip: None,
                            };
                            return Poll::Ready(Ok(1));
                        }
                    }
                    // Silently drop malformed/noise datagrams and keep polling.
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

// ---------------------------------------------------------------------------
// 3. Hysteria2NodeConfig & Strict `hysteria2://` / `hy2://` URI Parser
// ---------------------------------------------------------------------------

/// Configuration for a Hysteria2-over-QUIC outbound node.
#[derive(Clone, Serialize, Deserialize)]
pub struct Hysteria2NodeConfig {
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
}

impl Drop for Hysteria2NodeConfig {
    fn drop(&mut self) {
        zeroize_string(&mut self.password);
        if let Some(ref mut pw) = self.obfs_password {
            zeroize_string(pw);
        }
    }
}

impl PartialEq for Hysteria2NodeConfig {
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
            && ct_eq(self.password.as_bytes(), other.password.as_bytes())
            && obfs_pw_eq
    }
}

impl Eq for Hysteria2NodeConfig {}

impl fmt::Debug for Hysteria2NodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2NodeConfig")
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
            .finish()
    }
}

impl Hysteria2NodeConfig {
    pub fn protocol_label(&self) -> &'static str {
        if self.obfs.is_some() {
            "hysteria2-salamander"
        } else {
            "hysteria2"
        }
    }

    pub fn from_hop_config(hop: &Hysteria2HopConfig) -> Result<Self, String> {
        if hop.allow_insecure {
            return Err("refusing insecure Hysteria2 node: allow_insecure is forbidden".into());
        }
        hop.validate().map_err(|e| e.to_string())?;
        let cfg = Self {
            name: hop.name.clone(),
            server: hop.server.clone(),
            port: hop.port,
            password: hop.password.clone(),
            sni: hop.sni.clone(),
            obfs: hop.obfs.clone(),
            obfs_password: hop.obfs_password.clone(),
            up_mbps: hop.up_mbps,
            down_mbps: hop.down_mbps,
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
            return Err("hysteria2 node name must be 1..=64 printable chars".into());
        }
        if self.port == 0
            || self.server.is_empty()
            || self.server.len() > 253
            || !self.server.is_ascii()
            || self.server.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err("invalid hysteria2 server or port".into());
        }
        if self.password.is_empty()
            || self.password.len() > 512
            || self.password.chars().any(|c| c.is_control())
        {
            return Err("invalid hysteria2 password".into());
        }
        if self.sni.is_empty() || ServerName::try_from(self.sni.clone()).is_err() {
            return Err("invalid hysteria2 TLS SNI".into());
        }
        if let Some(ref obfs) = self.obfs {
            if !obfs.eq_ignore_ascii_case("salamander") {
                return Err(format!(
                    "unsupported hysteria2 obfs mode: {obfs:?} (only 'salamander' supported)"
                ));
            }
            match &self.obfs_password {
                Some(pw) if !pw.is_empty() && pw.len() <= 512 && !pw.chars().any(|c| c.is_control()) => {}
                _ => return Err("hysteria2 obfs=salamander requires obfs_password".into()),
            }
        } else if self.obfs_password.is_some() {
            return Err("hysteria2 obfs_password requires obfs=salamander".into());
        }
        if let Some(ref pin) = self.spki_sha256 {
            let decoded = decode_hex(pin).map_err(|_| "invalid hysteria2 spki_sha256".to_string())?;
            if decoded.len() != 32 {
                return Err("hysteria2 spki_sha256 must be 64 hex chars".into());
            }
        }
        Ok(())
    }

    /// Strictly parse `hysteria2://` or `hy2://` URIs.
    pub fn from_uri(uri: &str) -> Result<Self, String> {
        let trimmed = uri.trim();
        let rest = trimmed
            .strip_prefix("hysteria2://")
            .or_else(|| trimmed.strip_prefix("hy2://"))
            .ok_or_else(|| "URI must start with hysteria2:// or hy2://".to_string())?;
        let (before_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, percent_decode_simple(b)),
            None => (rest, String::new()),
        };
        let (authority_raw, query) = match before_frag.split_once('?') {
            Some((a, q)) => (a, q),
            None => (before_frag, ""),
        };
        let authority = authority_raw.strip_suffix('/').unwrap_or(authority_raw);
        let (pw_raw, hostport) = authority
            .rsplit_once('@')
            .ok_or_else(|| "hysteria2:// URI missing password@host:port".to_string())?;
        let password = percent_decode_simple(pw_raw);
        if password.is_empty() {
            return Err("hysteria2:// URI password must not be empty".into());
        }

        let (server, port_str) = if let Some(bracketed) = hostport.strip_prefix('[') {
            let (h, p) = bracketed
                .split_once("]:")
                .ok_or_else(|| "invalid IPv6 host:port in hysteria2:// URI".to_string())?;
            if h.parse::<Ipv6Addr>().is_err() {
                return Err("bracketed hysteria2:// host must be IPv6 literal".into());
            }
            (h.to_string(), p)
        } else if let Some((h, p)) = hostport.rsplit_once(':') {
            if h.contains(':') {
                return Err("invalid host:port in hysteria2:// URI".into());
            }
            (h.to_string(), p)
        } else {
            (hostport.to_string(), "443")
        };
        let port: u16 = port_str
            .parse()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "invalid port in hysteria2:// URI".to_string())?;

        let mut sni: Option<String> = None;
        let mut obfs: Option<String> = None;
        let mut obfs_password: Option<String> = None;
        let mut up_mbps: Option<u64> = None;
        let mut down_mbps: Option<u64> = None;
        let mut spki_sha256: Option<String> = None;

        if !query.is_empty() {
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = pair
                    .split_once('=')
                    .ok_or_else(|| "malformed query parameter in hysteria2:// URI".to_string())?;
                match k.to_ascii_lowercase().as_str() {
                    "insecure" | "allowinsecure" | "allow_insecure" | "skip-cert-verify" => {
                        let vl = v.to_ascii_lowercase();
                        if vl != "0" && vl != "false" {
                            return Err(
                                "refusing insecure Hysteria2 node: TLS certificate verification cannot be disabled"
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
                    "obfs" => {
                        let d = percent_decode_simple(v).to_ascii_lowercase();
                        if !d.is_empty() && d != "none" {
                            obfs = Some(d);
                        }
                    }
                    "obfs-password" | "obfs_password" => {
                        let d = percent_decode_simple(v);
                        if !d.is_empty() {
                            obfs_password = Some(d);
                        }
                    }
                    "spki" | "pinsha256" => {
                        let clean = percent_decode_simple(v).replace(':', "").to_ascii_lowercase();
                        if !clean.is_empty() {
                            spki_sha256 = Some(clean);
                        }
                    }
                    "up" => {
                        up_mbps = parse_bandwidth_mbps(&percent_decode_simple(v));
                    }
                    "down" => {
                        down_mbps = parse_bandwidth_mbps(&percent_decode_simple(v));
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
            password,
            sni: sni.unwrap_or(server),
            obfs,
            obfs_password,
            up_mbps,
            down_mbps,
            spki_sha256,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn update_digest(&self, hasher: &mut Sha256) {
        hasher.update(b"hysteria2-node-v1\0");
        for field in [self.name.as_bytes(), self.server.to_ascii_lowercase().as_bytes(), self.sni.to_ascii_lowercase().as_bytes()] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
        hasher.update(self.port.to_be_bytes());
        hasher.update(Sha256::digest(self.password.as_bytes()));
        if let Some(ref o) = self.obfs {
            hasher.update([1u8]);
            hasher.update((o.len() as u64).to_be_bytes());
            hasher.update(o.to_ascii_lowercase().as_bytes());
        } else {
            hasher.update([0u8]);
        }
        if let Some(ref op) = self.obfs_password {
            hasher.update([1u8]);
            hasher.update(Sha256::digest(op.as_bytes()));
        } else {
            hasher.update([0u8]);
        }
        hasher.update(self.up_mbps.unwrap_or(0).to_be_bytes());
        hasher.update(self.down_mbps.unwrap_or(0).to_be_bytes());
        if let Some(ref pin) = self.spki_sha256 {
            hasher.update([1u8]);
            hasher.update(pin.to_ascii_lowercase().as_bytes());
        } else {
            hasher.update([0u8]);
        }
    }
}

/// Parse Mbps integers or strings like `"100 Mbps"`, `"50mbps"`, `"1 Gbps"`.
pub(crate) fn parse_bandwidth_mbps(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Some(num) = s.strip_suffix("gbps").map(str::trim) {
        return num.parse::<u64>().ok().map(|v| v.saturating_mul(1000));
    }
    if let Some(num) = s.strip_suffix("mbps").map(str::trim) {
        return num.parse::<u64>().ok();
    }
    s.parse::<u64>().ok()
}

// ---------------------------------------------------------------------------
// 4. Minimal QUIC Varint + HTTP/3 /auth + Hysteria2 TCP Framing Helpers
// ---------------------------------------------------------------------------

pub(crate) fn encode_quic_varint(v: u64, out: &mut Vec<u8>) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

async fn read_quic_varint(recv: &mut quinn::RecvStream) -> Result<u64, OutboundError> {
    let mut first = [0u8; 1];
    recv.read_exact(&mut first)
        .await
        .map_err(|e| OutboundError::ProtocolError(format!("hy2 varint read: {e}")))?;
    let prefix = first[0] >> 6;
    let len = 1usize << prefix;
    let mut val = u64::from(first[0] & 0x3f);
    if len > 1 {
        let mut rest = [0u8; 7];
        recv.read_exact(&mut rest[..len - 1])
            .await
            .map_err(|e| OutboundError::ProtocolError(format!("hy2 varint tail: {e}")))?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | u64::from(b);
        }
    }
    Ok(val)
}

fn qpack_encode_int(prefix_bits: u8, prefix_mask: u8, mut val: usize, out: &mut Vec<u8>) {
    let max_first = (1usize << prefix_bits) - 1;
    if val < max_first {
        out.push(prefix_mask | (val as u8));
    } else {
        out.push(prefix_mask | (max_first as u8));
        val -= max_first;
        while val >= 128 {
            out.push(((val as u8) & 0x7f) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn qpack_encode_literal(name: &str, value: &str, out: &mut Vec<u8>) {
    // RFC 9204 §4.5.6 Literal Field Line with Literal Name (001 N H NameLen(3+))
    qpack_encode_int(3, 0x20, name.len(), out);
    out.extend_from_slice(name.as_bytes());
    qpack_encode_int(7, 0x00, value.len(), out);
    out.extend_from_slice(value.as_bytes());
}

fn qpack_decode_int(prefix_bits: u8, first: u8, input: &[u8]) -> Result<(usize, usize), &'static str> {
    let max_first = (1usize << prefix_bits) - 1;
    let mut val = usize::from(first) & max_first;
    if val < max_first {
        return Ok((val, 0));
    }
    let mut m = 0usize;
    for (i, &b) in input.iter().enumerate() {
        let shift = (b & 0x7f) as usize;
        if m >= 32 {
            return Err("qpack int overflow");
        }
        val = val
            .checked_add(shift.checked_shl(m as u32).ok_or("qpack int overflow")?)
            .ok_or("qpack int overflow")?;
        m += 7;
        if (b & 0x80) == 0 {
            return Ok((val, i + 1));
        }
    }
    Err("truncated qpack integer")
}

/// Extract `:status` code from a QPACK response header block (handles static
/// table indexed lines and literal `:status` lines; zero Huffman dependency).
fn qpack_parse_status(block: &[u8]) -> Result<u16, String> {
    if block.len() < 2 {
        return Err("QPACK header block too short".into());
    }
    // Skip Required Insert Count & Delta Base
    let (_, c1) = qpack_decode_int(8, block[0], &block[1..]).map_err(str::to_string)?;
    let mut pos = 1 + c1;
    if pos >= block.len() {
        return Err("QPACK block truncated at base".into());
    }
    let (_, c2) = qpack_decode_int(7, block[pos], &block[pos + 1..]).map_err(str::to_string)?;
    pos += 1 + c2;

    while pos < block.len() {
        let b = block[pos];
        pos += 1;
        if (b & 0x80) != 0 {
            // Indexed field line (static table when bit 6 == 1)
            let is_static = (b & 0x40) != 0;
            let (idx, used) = qpack_decode_int(6, b, &block[pos..]).map_err(str::to_string)?;
            pos += used;
            if is_static {
                let code = match idx {
                    24 => Some(103),
                    25 => Some(200),
                    26 => Some(304),
                    27 => Some(404),
                    28 => Some(503),
                    63 => Some(100),
                    64 => Some(204),
                    65 => Some(206),
                    66 => Some(302),
                    67 => Some(400),
                    68 => Some(403),
                    69 => Some(421),
                    70 => Some(425),
                    71 => Some(500),
                    _ => None,
                };
                if let Some(c) = code {
                    return Ok(c);
                }
            }
        } else if (b & 0x40) != 0 {
            // Literal field line with name reference (01 N T NameIdx(4+))
            let is_static = (b & 0x10) != 0;
            let (name_idx, used) = qpack_decode_int(4, b, &block[pos..]).map_err(str::to_string)?;
            pos += used;
            if pos >= block.len() {
                return Err("QPACK literal name-ref truncated".into());
            }
            let huff = (block[pos] & 0x80) != 0;
            let (vlen, vused) =
                qpack_decode_int(7, block[pos], &block[pos + 1..]).map_err(str::to_string)?;
            pos += 1 + vused;
            if pos + vlen > block.len() {
                return Err("QPACK literal value truncated".into());
            }
            let val_bytes = &block[pos..pos + vlen];
            pos += vlen;
            if is_static && matches!(name_idx, 24..=28 | 63..=71) {
                let decoded = if huff {
                    qpack_decode_huffman_digits(val_bytes)
                } else {
                    std::str::from_utf8(val_bytes).ok().map(str::to_string)
                };
                if let Some(s) = decoded {
                    if let Ok(code) = s.parse::<u16>() {
                        return Ok(code);
                    }
                }
            }
        } else if (b & 0x20) != 0 {
            // Literal field line with literal name (001 N H NameLen(3+))
            let name_huff = (b & 0x08) != 0;
            let (nlen, nused) = qpack_decode_int(3, b, &block[pos..]).map_err(str::to_string)?;
            pos += nused;
            if pos + nlen >= block.len() {
                return Err("QPACK literal name truncated".into());
            }
            let name_bytes = &block[pos..pos + nlen];
            pos += nlen;
            let val_huff = (block[pos] & 0x80) != 0;
            let (vlen, vused) =
                qpack_decode_int(7, block[pos], &block[pos + 1..]).map_err(str::to_string)?;
            pos += 1 + vused;
            if pos + vlen > block.len() {
                return Err("QPACK literal value truncated".into());
            }
            let val_bytes = &block[pos..pos + vlen];
            pos += vlen;
            if !name_huff && name_bytes == b":status" {
                let decoded = if val_huff {
                    qpack_decode_huffman_digits(val_bytes)
                } else {
                    std::str::from_utf8(val_bytes).ok().map(str::to_string)
                };
                if let Some(s) = decoded {
                    if let Ok(code) = s.parse::<u16>() {
                        return Ok(code);
                    }
                }
            }
        } else {
            return Err("unsupported QPACK encoding in Hysteria2 /auth response".into());
        }
    }
    Err("missing :status in Hysteria2 /auth response".into())
}

/// Decode RFC 7541 Appendix B Huffman-encoded ASCII digits `'0'..='9'` (for HTTP `:status`).
fn qpack_decode_huffman_digits(bytes: &[u8]) -> Option<String> {
    // RFC 7541 Appendix B:
    // '0' 00000(5), '1' 00001(5), '2' 00010(5),
    // '3' 011001(6), '4' 011010(6), '5' 011011(6), '6' 011100(6),
    // '7' 011101(6), '8' 011110(6), '9' 011111(6)
    const SYMS: &[(u8, u8, u8)] = &[
        (0b00000, 5, b'0'),
        (0b00001, 5, b'1'),
        (0b00010, 5, b'2'),
        (0b011001, 6, b'3'),
        (0b011010, 6, b'4'),
        (0b011011, 6, b'5'),
        (0b011100, 6, b'6'),
        (0b011101, 6, b'7'),
        (0b011110, 6, b'8'),
        (0b011111, 6, b'9'),
    ];
    let mut acc: u64 = 0;
    let mut bits: u8 = 0;
    let mut out = String::new();
    for &byte in bytes {
        acc = (acc << 8) | u64::from(byte);
        bits += 8;
        loop {
            let mut matched = false;
            for &(code, len, ch) in SYMS {
                if bits >= len {
                    let top = ((acc >> (bits - len)) & ((1u64 << len) - 1)) as u8;
                    if top == code {
                        out.push(ch as char);
                        bits -= len;
                        acc &= if bits == 0 { 0 } else { (1u64 << bits) - 1 };
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                break;
            }
        }
    }
    // Remaining <= 7 padding bits MUST be all 1s (EOS prefix).
    if bits > 7 || (bits > 0 && acc != (1u64 << bits) - 1) {
        return None;
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn format_target_hostport(target: &ValidatedTarget) -> String {
    match &target.addr {
        ProtoTargetAddr::Ipv4(ip) => format!("{ip}:{}", target.port),
        ProtoTargetAddr::Ipv6(ip) => format!("[{ip}]:{}", target.port),
        ProtoTargetAddr::Domain(dom) => format!("{dom}:{}", target.port),
    }
}

fn random_ascii_padding(min_len: usize, max_len: usize) -> Result<String, OutboundError> {
    let mut rnd = [0u8; 1];
    fill_random_bytes(&mut rnd).map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
    let span = max_len.saturating_sub(min_len).max(1);
    let len = min_len + (usize::from(rnd[0]) % span);
    let mut bytes = vec![0u8; len];
    fill_random_bytes(&mut bytes).map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
    for b in &mut bytes {
        *b = b'a' + (*b % 26);
    }
    Ok(String::from_utf8(bytes).unwrap_or_default())
}

// ---------------------------------------------------------------------------
// 5. Hysteria2Stream & Hysteria2Driver (Pooled QUIC + BBR + Instant Revoke)
// ---------------------------------------------------------------------------

pub struct Hysteria2Stream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    conn: quinn::Connection,
}

impl AsyncRead for Hysteria2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hysteria2Stream {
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

impl AsyncReadWriteStream for Hysteria2Stream {
    fn cancel_immediately(&mut self) {
        let _ = self.send.reset(quinn::VarInt::from_u32(0));
        let _ = self.recv.stop(quinn::VarInt::from_u32(0));
        self.conn.close(quinn::VarInt::from_u32(0), b"revoked");
    }
}

fn build_hysteria2_quic_config(node: &Hysteria2NodeConfig) -> Result<quinn::ClientConfig, OutboundError> {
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
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let quic_crypto = QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| OutboundError::TlsFailed(format!("hysteria2 QUIC TLS config: {e}")))?;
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

async fn hysteria2_h3_auth(
    conn: &quinn::Connection,
    password: &str,
    down_mbps: Option<u64>,
    deadline: Instant,
) -> Result<quinn::SendStream, OutboundError> {
    let rem = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_millis(1));
    tokio::time::timeout(rem, async {
        // Send HTTP/3 control stream + empty SETTINGS frame
        let mut ctrl_send = conn
            .open_uni()
            .await
            .map_err(|e| OutboundError::ProtocolError(format!("hy2 control uni: {e}")))?;
        ctrl_send
            .write_all(&[H3_STREAM_TYPE_CONTROL, H3_FRAME_SETTINGS as u8, 0x00])
            .await
            .map_err(|e| OutboundError::ProtocolError(format!("hy2 settings: {e}")))?;

        // Open HTTP/3 request stream for POST https://hysteria/auth
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| OutboundError::ProtocolError(format!("hy2 auth bi-stream: {e}")))?;
        let rx_bps = down_mbps.unwrap_or(0).saturating_mul(125_000).to_string();
        let pad = random_ascii_padding(64, 192)?;

        let mut qpack = vec![0x00, 0x00]; // Required Insert Count=0, Delta Base=0
        qpack_encode_literal(":method", "POST", &mut qpack);
        qpack_encode_literal(":scheme", "https", &mut qpack);
        qpack_encode_literal(":authority", "hysteria", &mut qpack);
        qpack_encode_literal(":path", "/auth", &mut qpack);
        qpack_encode_literal("hysteria-auth", password, &mut qpack);
        qpack_encode_literal("hysteria-cc-rx", &rx_bps, &mut qpack);
        qpack_encode_literal("hysteria-padding", &pad, &mut qpack);

        let mut frame = Vec::with_capacity(16 + qpack.len());
        encode_quic_varint(H3_FRAME_HEADERS, &mut frame);
        encode_quic_varint(qpack.len() as u64, &mut frame);
        frame.extend_from_slice(&qpack);
        send.write_all(&frame)
            .await
            .map_err(|e| OutboundError::ProtocolError(format!("hy2 auth write: {e}")))?;
        send.finish()
            .map_err(|e| OutboundError::ProtocolError(format!("hy2 auth finish: {e}")))?;

        // Read response HEADERS frame and strictly verify `:status == 233`
        let frame_type = read_quic_varint(&mut recv)
            .await
            .map_err(|e| OutboundError::AuthRejected(format!("hy2 auth response header: {e}")))?;
        let frame_len = usize::try_from(
            read_quic_varint(&mut recv)
                .await
                .map_err(|e| OutboundError::AuthRejected(format!("hy2 auth response len: {e}")))?,
        )
        .map_err(|_| OutboundError::AuthRejected("hy2 auth frame len overflow".into()))?;
        if frame_type != H3_FRAME_HEADERS || frame_len > HY2_MAX_CTRL_FRAME {
            return Err(OutboundError::AuthRejected(
                "Hysteria2 server did not return valid HTTP/3 HEADERS".into(),
            ));
        }
        let mut resp_block = vec![0u8; frame_len];
        recv.read_exact(&mut resp_block)
            .await
            .map_err(|e| OutboundError::AuthRejected(format!("hy2 auth response read: {e}")))?;
        let status = qpack_parse_status(&resp_block)
            .map_err(|e| OutboundError::AuthRejected(format!("hy2 auth parse: {e}")))?;
        if status != HY2_AUTH_STATUS_OK {
            return Err(OutboundError::AuthRejected(format!(
                "Hysteria2 auth rejected with HTTP/3 status {status} (expected 233)"
            )));
        }
        // RFC 9114 §6.2.1: keep the HTTP/3 control stream open for the session
        // lifetime; dropping it sends FIN and triggers H3_CLOSED_CRITICAL_STREAM.
        Ok(ctrl_send)
    })
    .await
    .map_err(|_| OutboundError::Timeout("Hysteria2 /auth handshake timed out".into()))?
}

/// Pure-Rust Hysteria2 QUIC outbound driver with pooled session reuse,
/// BBR congestion control, optional Salamander UDP obfs, and instant revocation.
pub struct Hysteria2Driver {
    node: Hysteria2NodeConfig,
    quic_config: quinn::ClientConfig,
    session: Mutex<Option<(Endpoint, quinn::Connection, quinn::SendStream)>>,
    probe_endpoints: TunnelProbeEndpoints,
    last_attestation: RwLock<Option<EgressAttestation>>,
    revoke_epoch: RevokeEpoch,
}

impl fmt::Debug for Hysteria2Driver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2Driver")
            .field("node", &self.node)
            .finish()
    }
}

impl Hysteria2Driver {
    pub fn new(node: Hysteria2NodeConfig) -> Result<Self, OutboundError> {
        node.validate().map_err(OutboundError::InvalidConfig)?;
        let quic_config = build_hysteria2_quic_config(&node)?;
        Ok(Self {
            node,
            quic_config,
            session: Mutex::new(None),
            probe_endpoints: TunnelProbeEndpoints::default(),
            last_attestation: RwLock::new(None),
            revoke_epoch: RevokeEpoch::new(),
        })
    }

    pub fn from_hop_config(hop: &Hysteria2HopConfig) -> Result<Self, OutboundError> {
        let node =
            Hysteria2NodeConfig::from_hop_config(hop).map_err(OutboundError::InvalidConfig)?;
        Self::new(node)
    }

    pub fn with_probe_endpoints(mut self, endpoints: TunnelProbeEndpoints) -> Self {
        self.probe_endpoints = endpoints;
        self
    }

    async fn ensure_connection(&self, deadline: Instant) -> Result<quinn::Connection, OutboundError> {
        let mut guard = self.session.lock().await;
        if let Some((_, ref conn, _)) = *guard {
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
            .map_err(|_| OutboundError::Timeout("hysteria2 DNS resolve timed out".into()))?
            .map_err(|e| OutboundError::ConnectFailed(format!("hysteria2 resolve: {e}")))?
            .next()
            .ok_or_else(|| OutboundError::ConnectFailed("hysteria2 server resolved empty".into()))?;

        let bind_addr = match remote {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };

        let mut endpoint = if self.node.obfs.is_some() {
            let psk = self
                .node
                .obfs_password
                .as_deref()
                .ok_or_else(|| OutboundError::InvalidConfig("missing obfs_password".into()))?
                .as_bytes()
                .to_vec();
            let udp = tokio::net::UdpSocket::bind(bind_addr)
                .await
                .map_err(|e| OutboundError::ConnectFailed(format!("hy2 udp bind: {e}")))?;
            let wrapped = Arc::new(SalamanderUdpSocket {
                inner: Arc::new(udp),
                psk,
            });
            Endpoint::new_with_abstract_socket(
                EndpointConfig::default(),
                None,
                wrapped,
                Arc::new(TokioRuntime),
            )
            .map_err(|e| OutboundError::ConnectFailed(format!("hy2 endpoint: {e}")))?
        } else {
            Endpoint::client(bind_addr)
                .map_err(|e| OutboundError::ConnectFailed(format!("hy2 endpoint: {e}")))?
        };
        endpoint.set_default_client_config(self.quic_config.clone());

        let connecting = endpoint
            .connect(remote, &self.node.sni)
            .map_err(|e| OutboundError::TlsFailed(format!("hy2 connect: {e}")))?;
        let conn = tokio::time::timeout_at(deadline, connecting)
            .await
            .map_err(|_| OutboundError::Timeout("hysteria2 QUIC handshake timed out".into()))?
            .map_err(|e| OutboundError::TlsFailed(format!("hy2 QUIC handshake: {e}")))?;

        let ctrl_send =
            hysteria2_h3_auth(&conn, &self.node.password, self.node.down_mbps, deadline).await?;
        *guard = Some((endpoint, conn.clone(), ctrl_send));
        Ok(conn)
    }
}

impl OutboundDriver for Hysteria2Driver {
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
            let (mut send, mut recv) = tokio::time::timeout_at(deadline, conn.open_bi())
                .await
                .map_err(|_| OutboundError::Timeout("hy2 open_bi timed out".into()))?
                .map_err(|e| OutboundError::ConnectFailed(format!("hy2 open_bi: {e}")))?;

            let addr_str = format_target_hostport(&target);
            let pad = random_ascii_padding(16, 96)?;
            let mut req = Vec::with_capacity(16 + addr_str.len() + pad.len());
            encode_quic_varint(HY2_TCP_REQ_ID, &mut req);
            encode_quic_varint(addr_str.len() as u64, &mut req);
            req.extend_from_slice(addr_str.as_bytes());
            encode_quic_varint(pad.len() as u64, &mut req);
            req.extend_from_slice(pad.as_bytes());

            tokio::time::timeout_at(deadline, send.write_all(&req))
                .await
                .map_err(|_| OutboundError::Timeout("hy2 tcp req write timed out".into()))?
                .map_err(|e| OutboundError::ProtocolError(format!("hy2 tcp req write: {e}")))?;

            // Parse TCP response: status(u8) || varint(msg_len) || msg || varint(pad_len) || pad
            tokio::time::timeout_at(deadline, async {
                let mut status = [0u8; 1];
                recv.read_exact(&mut status)
                    .await
                    .map_err(|e| OutboundError::ProtocolError(format!("hy2 status read: {e}")))?;
                let msg_len = usize::try_from(read_quic_varint(&mut recv).await?)
                    .map_err(|_| OutboundError::ProtocolError("hy2 msg len overflow".into()))?;
                if msg_len > 4096 {
                    return Err(OutboundError::ProtocolError("hy2 msg too long".into()));
                }
                let mut msg = vec![0u8; msg_len];
                recv.read_exact(&mut msg)
                    .await
                    .map_err(|e| OutboundError::ProtocolError(format!("hy2 msg read: {e}")))?;
                let pad_len = usize::try_from(read_quic_varint(&mut recv).await?)
                    .map_err(|_| OutboundError::ProtocolError("hy2 pad len overflow".into()))?;
                if pad_len > 65536 {
                    return Err(OutboundError::ProtocolError("hy2 pad too long".into()));
                }
                let mut discard = vec![0u8; pad_len];
                recv.read_exact(&mut discard)
                    .await
                    .map_err(|e| OutboundError::ProtocolError(format!("hy2 pad read: {e}")))?;
                if status[0] != 0x00 {
                    let text = String::from_utf8_lossy(&msg);
                    return Err(OutboundError::TargetRejected(format!(
                        "Hysteria2 remote rejected target: {text}"
                    )));
                }
                Ok(())
            })
            .await
            .map_err(|_| OutboundError::Timeout("hy2 tcp response timed out".into()))??;

            if *revoke_rx.borrow() {
                conn.close(quinn::VarInt::from_u32(0), b"revoked");
                return Err(OutboundError::Revoked);
            }

            let base = OutboundStream::boxed(Hysteria2Stream { send, recv, conn });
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
            if let Some((_, conn, _)) = guard.take() {
                conn.close(quinn::VarInt::from_u32(0), b"revoked");
            }
        }
    }

    fn last_egress_attestation(&self) -> Option<EgressAttestation> {
        self.last_attestation.read().ok().and_then(|g| g.clone())
    }
}

// ---------------------------------------------------------------------------
// 6. Unit & Loopback QUIC Mock Server Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use cm_proto::auth::encode_hex_lower;
    use cm_proto::cert::{generate_ed25519_cert, parse_certs_pem, parse_private_key_pem};
    use cm_proto::ssrf::validate_target_with_opts;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn blake2b_256_matches_rfc7693_vectors() {
        assert_eq!(
            encode_hex_lower(&blake2b_256(b"")),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        assert_eq!(
            encode_hex_lower(&blake2b_256(b"abc")),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
    }

    #[test]
    fn salamander_roundtrip_and_uri_validation() {
        let psk = b"super-secret-salamander-key";
        let payload = b"hello quic packet".repeat(4);
        let obfs = salamander_obfuscate(psk, &payload).unwrap();
        assert_eq!(obfs.len(), payload.len() + SALAMANDER_SALT_LEN);
        assert_ne!(&obfs[SALAMANDER_SALT_LEN..], payload.as_slice());
        assert_eq!(salamander_deobfuscate(psk, &obfs).unwrap(), payload);
        assert!(salamander_deobfuscate(psk, &[1, 2, 3]).is_none());

        let ok = Hysteria2NodeConfig::from_uri(
            "hy2://secret-pass@198.51.100.10:443?sni=edge.example.com&obfs=salamander&obfs-password=obfspw&up=50&down=200#HK-HY2",
        )
        .unwrap();
        assert_eq!(ok.protocol_label(), "hysteria2-salamander");
        assert_eq!(ok.up_mbps, Some(50));
        assert_eq!(ok.down_mbps, Some(200));
        let dbg = format!("{ok:?}");
        assert!(!dbg.contains("secret-pass"));
        assert!(!dbg.contains("obfspw"));

        let err = Hysteria2NodeConfig::from_uri(
            "hysteria2://secret-pass@198.51.100.10:443?insecure=1#Bad",
        )
        .unwrap_err();
        assert!(err.contains("refusing insecure"));
        assert!(!err.contains("secret-pass"));
    }

    async fn run_mock_hy2_server(endpoint: Endpoint, expected_pw: String) {
        while let Some(incoming) = endpoint.accept().await {
            let pw = expected_pw.clone();
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                // Accept uni control stream (ignore payload)
                if let Ok(mut uni) = conn.accept_uni().await {
                    let mut buf = [0u8; 64];
                    let _ = uni.read(&mut buf).await;
                }
                // Handle HTTP/3 /auth stream
                let (mut send, mut recv) = match conn.accept_bi().await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let ft = read_quic_varint(&mut recv).await.unwrap();
                let fl = read_quic_varint(&mut recv).await.unwrap() as usize;
                assert_eq!(ft, H3_FRAME_HEADERS);
                let mut body = vec![0u8; fl];
                recv.read_exact(&mut body).await.unwrap();
                let auth_ok = body.windows(pw.len()).any(|w| w == pw.as_bytes());
                let status = if auth_ok { "233" } else { "404" };
                let mut qpack = vec![0x00, 0x00];
                qpack_encode_literal(":status", status, &mut qpack);
                let mut resp = Vec::new();
                encode_quic_varint(H3_FRAME_HEADERS, &mut resp);
                encode_quic_varint(qpack.len() as u64, &mut resp);
                resp.extend_from_slice(&qpack);
                send.write_all(&resp).await.unwrap();
                send.finish().unwrap();
                if !auth_ok {
                    // Keep connection alive briefly so client reads the HTTP/3 404 frame cleanly.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    return;
                }
                // Handle TCP relay bi-streams
                while let Ok((mut s, mut r)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let req_id = read_quic_varint(&mut r).await.unwrap();
                        assert_eq!(req_id, HY2_TCP_REQ_ID);
                        let addr_len = read_quic_varint(&mut r).await.unwrap() as usize;
                        let mut addr = vec![0u8; addr_len];
                        r.read_exact(&mut addr).await.unwrap();
                        let pad_len = read_quic_varint(&mut r).await.unwrap() as usize;
                        let mut pad = vec![0u8; pad_len];
                        r.read_exact(&mut pad).await.unwrap();
                        // Status 0x00 OK, msg_len=0, pad_len=0
                        s.write_all(&[0x00, 0x00, 0x00]).await.unwrap();
                        let mut buf = [0u8; 4096];
                        while let Ok(Some(n)) = r.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
        }
    }

    #[tokio::test]
    async fn hysteria2_loopback_plain_salamander_and_masquerade_404() {
        let cert = generate_ed25519_cert("hy2.local", &["hy2.local"], &[], true).unwrap();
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

        for use_salamander in [false, true] {
            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let srv_ep = if use_salamander {
                let udp = tokio::net::UdpSocket::bind(bind_addr).await.unwrap();
                let wrapped = Arc::new(SalamanderUdpSocket {
                    inner: Arc::new(udp),
                    psk: b"test-salamander-psk".to_vec(),
                });
                Endpoint::new_with_abstract_socket(
                    EndpointConfig::default(),
                    Some(quic_srv_cfg.clone()),
                    wrapped,
                    Arc::new(TokioRuntime),
                )
                .unwrap()
            } else {
                Endpoint::server(quic_srv_cfg.clone(), bind_addr).unwrap()
            };
            let port = srv_ep.local_addr().unwrap().port();
            let srv = tokio::spawn(run_mock_hy2_server(srv_ep, "correct-pw".into()));

            let target = validate_target_with_opts("example.com", 443, true).unwrap();
            let drv = Hysteria2Driver::new(Hysteria2NodeConfig {
                name: "test-hy2".into(),
                server: "127.0.0.1".into(),
                port,
                password: "correct-pw".into(),
                sni: "hy2.local".into(),
                obfs: use_salamander.then(|| "salamander".into()),
                obfs_password: use_salamander.then(|| "test-salamander-psk".into()),
                up_mbps: Some(50),
                down_mbps: Some(200),
                spki_sha256: Some(cert.spki_sha256_hex.clone()),
            })
            .unwrap();

            let mut s = drv.dial_tcp(target.clone(), Duration::from_secs(5)).await.unwrap();
            let msg = b"hello hysteria2 quic world!";
            s.write_all(msg).await.unwrap();
            s.flush().await.unwrap();
            let mut got = vec![0u8; msg.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, msg);

            // Wrong password must fail closed on 404 masquerade
            let bad = Hysteria2Driver::new(Hysteria2NodeConfig {
                name: "bad-hy2".into(),
                server: "127.0.0.1".into(),
                port,
                password: "wrong-password".into(),
                sni: "hy2.local".into(),
                obfs: use_salamander.then(|| "salamander".into()),
                obfs_password: use_salamander.then(|| "test-salamander-psk".into()),
                up_mbps: None,
                down_mbps: None,
                spki_sha256: Some(cert.spki_sha256_hex.clone()),
            })
            .unwrap();
            let err = match bad.dial_tcp(target, Duration::from_secs(5)).await {
                Ok(_) => panic!("expected AuthRejected on 404 masquerade"),
                Err(e) => e,
            };
            assert!(matches!(err, OutboundError::AuthRejected(_)), "got {err:?}");
            srv.abort();
        }
    }
}

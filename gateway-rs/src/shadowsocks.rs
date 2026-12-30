//! Pure-Rust Shadowsocks AEAD-only outbound driver (SIP002/SIP004/SIP007).
//!
//! Security & design invariants:
//! - `#![forbid(unsafe_code)]`, zero new crates (embedded RFC 1321 MD5 + `ring`
//!   HKDF-SHA1 & AEAD).
//! - Strictly AEAD ciphers ONLY: `aes-128-gcm`, `aes-256-gcm`, and
//!   `chacha20-ietf-poly1305`. Legacy stream ciphers (`rc4-md5`, `aes-*-cfb`,
//!   `aes-*-ctr`, `none`, `table`) are rejected fail-closed.
//! - Reusable generic [`ShadowsocksStream<S>`] works both at hop 0
//!   ([`ShadowsocksDriver`]) and as nested hops `1..3` in multi-hop chains.

#![forbid(unsafe_code)]

use crate::outbound::{
    enable_tcp_keepalive, probe_doh_in_tunnel, probe_egress_in_tunnel, AsyncReadWriteStream,
    EgressAttestation, OutboundDriver, OutboundError, OutboundFuture, OutboundProbeResult,
    OutboundStream, RemoteDnsResult, RevocableStream, RevokeEpoch, TunnelProbeEndpoints,
};
use crate::vless::CancelableStream;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use cm_proto::auth::{ct_eq, fill_random_bytes};
use cm_proto::chain::ShadowsocksHopConfig;
use cm_proto::ssrf::{TargetAddr as ProtoTargetAddr, ValidatedTarget};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io;
use std::net::Ipv6Addr;
use std::pin::Pin;
use std::sync::RwLock;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;

const SS_MAX_CHUNK_LEN: usize = 0x3fff; // 16383 bytes per SIP004
const SS_TAG_LEN: usize = 16;

#[inline]
fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
        std::hint::black_box(&mut *b);
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[inline]
fn zeroize_string(s: &mut String) {
    let mut b = std::mem::take(s).into_bytes();
    zeroize_slice(&mut b);
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 1. Embedded RFC 1321 MD5 (used for Shadowsocks EVP_BytesToKey & VMess KDF)
// ---------------------------------------------------------------------------

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

/// Compute RFC 1321 MD5 digest (16 bytes).
pub(crate) fn md5_16(input: &[u8]) -> [u8; 16] {
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            let off = i * 4;
            m[i] = u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(MD5_S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut buf = Vec::with_capacity(prev.len() + password.len());
        buf.extend_from_slice(&prev);
        buf.extend_from_slice(password);
        let d = md5_16(&buf);
        zeroize_slice(&mut buf);
        prev = d.to_vec();
        let take = (key_len - out.len()).min(16);
        out.extend_from_slice(&d[..take]);
    }
    zeroize_slice(&mut prev);
    out
}

fn hkdf_sha1_subkey(master_key: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let prk_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
    let prk = hmac::sign(&prk_key, master_key);
    let expand_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, prk.as_ref());
    let mut out = Vec::with_capacity(key_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut ctr = 1u8;
    while out.len() < key_len {
        let mut ctx = hmac::Context::with_key(&expand_key);
        ctx.update(&prev);
        ctx.update(b"ss-subkey");
        ctx.update(&[ctr]);
        prev = ctx.sign().as_ref().to_vec();
        let take = (key_len - out.len()).min(prev.len());
        out.extend_from_slice(&prev[..take]);
        ctr = ctr.wrapping_add(1);
    }
    zeroize_slice(&mut prev);
    out
}

// ---------------------------------------------------------------------------
// 2. Cipher Enum & Node Config (`ss://` SIP002 + Legacy Parser)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowsocksCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
}

impl ShadowsocksCipher {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20IetfPoly1305),
            other => Err(format!(
                "refusing insecure or unsupported Shadowsocks cipher: {other:?} (AEAD only: aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
        }
    }

    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20IetfPoly1305 => 32,
        }
    }

    fn aead_alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128Gcm => &AES_128_GCM,
            Self::Aes256Gcm => &AES_256_GCM,
            Self::ChaCha20IetfPoly1305 => &CHACHA20_POLY1305,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ShadowsocksNodeConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub method: String,
    pub password: String,
}

impl Drop for ShadowsocksNodeConfig {
    fn drop(&mut self) {
        zeroize_string(&mut self.password);
    }
}

impl PartialEq for ShadowsocksNodeConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && self.method.eq_ignore_ascii_case(&other.method)
            && ct_eq(self.password.as_bytes(), other.password.as_bytes())
    }
}

impl Eq for ShadowsocksNodeConfig {}

impl fmt::Debug for ShadowsocksNodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksNodeConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("method", &self.method)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

fn decode_b64_any(input: &str) -> Result<String, String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| B64_STD.decode(input))
        .map_err(|_| "invalid base64 in ss:// URI".to_string())?;
    String::from_utf8(bytes).map_err(|_| "non-UTF-8 base64 payload in ss:// URI".to_string())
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

fn split_host_port(hp: &str) -> Result<(String, u16), String> {
    let (h, p) = if let Some(b) = hp.strip_prefix('[') {
        let (ip, port) = b
            .split_once("]:")
            .ok_or_else(|| "invalid IPv6 host:port in ss:// URI".to_string())?;
        if ip.parse::<Ipv6Addr>().is_err() {
            return Err("invalid IPv6 literal in ss:// URI".into());
        }
        (ip.to_string(), port)
    } else {
        let (host, port) = hp
            .rsplit_once(':')
            .ok_or_else(|| "ss:// URI missing :port".to_string())?;
        (host.to_string(), port)
    };
    let port: u16 = p
        .parse()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| "invalid port in ss:// URI".to_string())?;
    Ok((h, port))
}

impl ShadowsocksNodeConfig {
    pub fn protocol_label(&self) -> &'static str {
        "shadowsocks-aead"
    }

    pub fn from_hop_config(hop: &ShadowsocksHopConfig) -> Result<Self, String> {
        hop.validate().map_err(|e| e.to_string())?;
        let cfg = Self {
            name: hop.name.clone(),
            server: hop.server.clone(),
            port: hop.port,
            method: hop.method.to_ascii_lowercase(),
            password: hop.password.clone(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err("shadowsocks node name must be 1..=64 printable chars".into());
        }
        if self.port == 0
            || self.server.is_empty()
            || self.server.len() > 253
            || !self.server.is_ascii()
        {
            return Err("invalid shadowsocks server or port".into());
        }
        let _ = ShadowsocksCipher::parse(&self.method)?;
        if self.password.is_empty()
            || self.password.len() > 512
            || self.password.chars().any(|c| c.is_control())
        {
            return Err("invalid shadowsocks password".into());
        }
        Ok(())
    }

    /// Parse SIP002 (`ss://b64(method:pw)@host:port#name`) and legacy
    /// (`ss://b64(method:pw@host:port)#name`) URIs. Strictly AEAD ciphers only.
    pub fn from_uri(uri: &str) -> Result<Self, String> {
        let rest = uri
            .trim()
            .strip_prefix("ss://")
            .ok_or_else(|| "URI must start with ss://".to_string())?;
        let (before_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (a, percent_decode_simple(b)),
            None => (rest, String::new()),
        };
        let (main, _query) = match before_frag.split_once('?') {
            Some((a, q)) => (a.strip_suffix('/').unwrap_or(a), q),
            None => (before_frag.strip_suffix('/').unwrap_or(before_frag), ""),
        };

        let (method, password, server, port) = if let Some((userinfo, hostport)) = main.rsplit_once('@') {
            let decoded = if userinfo.contains(':') {
                percent_decode_simple(userinfo)
            } else {
                decode_b64_any(userinfo)?
            };
            let (m, pw) = decoded
                .split_once(':')
                .ok_or_else(|| "ss:// userinfo missing method:password".to_string())?;
            let (h, p) = split_host_port(hostport)?;
            (m.to_string(), pw.to_string(), h, p)
        } else {
            let decoded = decode_b64_any(main)?;
            let (userinfo, hostport) = decoded
                .rsplit_once('@')
                .ok_or_else(|| "legacy ss:// payload missing @host:port".to_string())?;
            let (m, pw) = userinfo
                .split_once(':')
                .ok_or_else(|| "legacy ss:// missing method:password".to_string())?;
            let (h, p) = split_host_port(hostport)?;
            (m.to_string(), pw.to_string(), h, p)
        };

        let cipher = ShadowsocksCipher::parse(&method)?;
        let name = if frag.trim().is_empty() {
            format!("{server}:{port}")
        } else {
            frag
        };
        let cfg = Self {
            name,
            server,
            port,
            method: cipher.as_str().to_string(),
            password,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn update_digest(&self, hasher: &mut Sha256) {
        hasher.update(b"shadowsocks-aead-node-v1\0");
        for field in [
            self.name.as_bytes(),
            self.server.to_ascii_lowercase().as_bytes(),
            self.method.to_ascii_lowercase().as_bytes(),
        ] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
        hasher.update(self.port.to_be_bytes());
        hasher.update(Sha256::digest(self.password.as_bytes()));
    }
}

// ---------------------------------------------------------------------------
// 3. SIP004 AEAD Chunk Stream (`ShadowsocksStream<S>`)
// ---------------------------------------------------------------------------

struct SsAeadState {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl SsAeadState {
    fn new(cipher: ShadowsocksCipher, subkey: &[u8]) -> Result<Self, OutboundError> {
        let unbound = UnboundKey::new(cipher.aead_alg(), subkey)
            .map_err(|_| OutboundError::ProtocolError("invalid Shadowsocks AEAD key".into()))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            nonce: [0u8; 12],
        })
    }

    fn next_nonce(&mut self) -> Nonce {
        let out = self.nonce;
        for b in &mut self.nonce {
            let (next, ovf) = b.overflowing_add(1);
            *b = next;
            if !ovf {
                break;
            }
        }
        Nonce::assume_unique_for_key(out)
    }

    fn seal_chunk(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let len_bytes = (plaintext.len() as u16).to_be_bytes();
        let mut len_buf = len_bytes.to_vec();
        let n1 = self.next_nonce();
        self.key
            .seal_in_place_append_tag(n1, Aad::empty(), &mut len_buf)
            .map_err(|_| io::Error::other("SS length seal failed"))?;
        let mut payload_buf = plaintext.to_vec();
        let n2 = self.next_nonce();
        self.key
            .seal_in_place_append_tag(n2, Aad::empty(), &mut payload_buf)
            .map_err(|_| io::Error::other("SS payload seal failed"))?;
        let mut out = Vec::with_capacity(len_buf.len() + payload_buf.len());
        out.extend_from_slice(&len_buf);
        out.extend_from_slice(&payload_buf);
        Ok(out)
    }

    fn open_len(&mut self, ct: &mut [u8]) -> io::Result<usize> {
        let n = self.next_nonce();
        let pt = self
            .key
            .open_in_place(n, Aad::empty(), ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AEAD len auth failed"))?;
        if pt.len() != 2 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "SS bad len"));
        }
        let len = usize::from(u16::from_be_bytes([pt[0], pt[1]]));
        if len > SS_MAX_CHUNK_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS chunk exceeds 0x3fff",
            ));
        }
        Ok(len)
    }

    fn open_payload(&mut self, ct: &mut [u8]) -> io::Result<Vec<u8>> {
        let n = self.next_nonce();
        let pt = self
            .key
            .open_in_place(n, Aad::empty(), ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AEAD data auth failed"))?;
        Ok(pt.to_vec())
    }
}

enum SsRxState {
    Salt { buf: Vec<u8>, filled: usize },
    Len { buf: [u8; 2 + SS_TAG_LEN], filled: usize },
    Payload { buf: Vec<u8>, filled: usize, total: usize },
}

/// Reusable SIP004 Shadowsocks AEAD stream (works over `TcpStream` or `OutboundStream`).
pub struct ShadowsocksStream<S> {
    inner: S,
    cipher: ShadowsocksCipher,
    master_key: Vec<u8>,
    tx: SsAeadState,
    rx: Option<SsAeadState>,
    rx_state: SsRxState,
    plain_in: Vec<u8>,
    plain_in_pos: usize,
    pending_out: Vec<u8>,
    pending_out_pos: usize,
    pending_out_plain: usize,
    eof: bool,
}

impl<S> Drop for ShadowsocksStream<S> {
    fn drop(&mut self) {
        zeroize_slice(&mut self.master_key);
    }
}

fn encode_socks5_addr(target: &ValidatedTarget) -> Result<Vec<u8>, OutboundError> {
    let mut out = Vec::with_capacity(260);
    match &target.addr {
        ProtoTargetAddr::Ipv4(ip) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        ProtoTargetAddr::Domain(dom) => {
            let b = dom.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err(OutboundError::ProtocolError("SS domain len invalid".into()));
            }
            out.push(0x03);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
        ProtoTargetAddr::Ipv6(ip) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(out)
}

/// Perform Shadowsocks AEAD handshake (salt + encrypted SOCKS5 target header) over `inner`.
pub async fn shadowsocks_handshake<S>(
    mut inner: S,
    cipher: ShadowsocksCipher,
    password: &str,
    target: &ValidatedTarget,
    deadline: Instant,
) -> Result<ShadowsocksStream<S>, OutboundError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    let key_len = cipher.key_len();
    let master_key = evp_bytes_to_key(password.as_bytes(), key_len);
    let mut salt = vec![0u8; key_len];
    fill_random_bytes(&mut salt).map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
    let mut subkey = hkdf_sha1_subkey(&master_key, &salt, key_len);
    let mut tx = SsAeadState::new(cipher, &subkey)?;
    zeroize_slice(&mut subkey);

    let addr = encode_socks5_addr(target)?;
    let first_chunk = tx
        .seal_chunk(&addr)
        .map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
    let mut init = Vec::with_capacity(salt.len() + first_chunk.len());
    init.extend_from_slice(&salt);
    init.extend_from_slice(&first_chunk);

    tokio::time::timeout_at(deadline, inner.write_all(&init))
        .await
        .map_err(|_| OutboundError::Timeout("shadowsocks handshake write timed out".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("shadowsocks write: {e}")))?;
    tokio::time::timeout_at(deadline, inner.flush())
        .await
        .map_err(|_| OutboundError::Timeout("shadowsocks handshake flush timed out".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("shadowsocks flush: {e}")))?;

    Ok(ShadowsocksStream {
        inner,
        cipher,
        master_key,
        tx,
        rx: None,
        rx_state: SsRxState::Salt {
            buf: vec![0u8; key_len],
            filled: 0,
        },
        plain_in: Vec::new(),
        plain_in_pos: 0,
        pending_out: Vec::new(),
        pending_out_pos: 0,
        pending_out_plain: 0,
        eof: false,
    })
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> AsyncRead for ShadowsocksStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_in_pos < this.plain_in.len() {
                let avail = &this.plain_in[this.plain_in_pos..];
                let n = buf.remaining().min(avail.len());
                buf.put_slice(&avail[..n]);
                this.plain_in_pos += n;
                if this.plain_in_pos >= this.plain_in.len() {
                    this.plain_in.clear();
                    this.plain_in_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            match &mut this.rx_state {
                SsRxState::Salt { buf: sb, filled } => {
                    let mut rbuf = ReadBuf::new(&mut sb[*filled..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                this.eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            *filled += n;
                            if *filled == sb.len() {
                                let mut subkey = hkdf_sha1_subkey(
                                    &this.master_key,
                                    sb,
                                    this.cipher.key_len(),
                                );
                                let state = SsAeadState::new(this.cipher, &subkey)
                                    .map_err(|e| io::Error::other(e.to_string()))?;
                                zeroize_slice(&mut subkey);
                                this.rx = Some(state);
                                this.rx_state = SsRxState::Len {
                                    buf: [0u8; 2 + SS_TAG_LEN],
                                    filled: 0,
                                };
                            }
                        }
                    }
                }
                SsRxState::Len { buf: lb, filled } => {
                    let mut rbuf = ReadBuf::new(&mut lb[*filled..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                if *filled == 0 {
                                    this.eof = true;
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated SS length chunk",
                                )));
                            }
                            *filled += n;
                            if *filled == lb.len() {
                                let rx = this.rx.as_mut().expect("rx initialized");
                                let payload_len = rx.open_len(lb)?;
                                let total = payload_len + SS_TAG_LEN;
                                this.rx_state = SsRxState::Payload {
                                    buf: vec![0u8; total],
                                    filled: 0,
                                    total,
                                };
                            }
                        }
                    }
                }
                SsRxState::Payload {
                    buf: pb,
                    filled,
                    total,
                } => {
                    let mut rbuf = ReadBuf::new(&mut pb[*filled..*total]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated SS payload chunk",
                                )));
                            }
                            *filled += n;
                            if *filled == *total {
                                let rx = this.rx.as_mut().expect("rx initialized");
                                let pt = rx.open_payload(&mut pb[..*total])?;
                                this.plain_in = pt;
                                this.plain_in_pos = 0;
                                this.rx_state = SsRxState::Len {
                                    buf: [0u8; 2 + SS_TAG_LEN],
                                    filled: 0,
                                };
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> AsyncWrite for ShadowsocksStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.pending_out_pos < this.pending_out.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.pending_out[this.pending_out_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on SS stream",
                    )));
                }
                Poll::Ready(Ok(n)) => this.pending_out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !this.pending_out.is_empty() {
            let n = this.pending_out_plain;
            this.pending_out.clear();
            this.pending_out_pos = 0;
            this.pending_out_plain = 0;
            return Poll::Ready(Ok(n));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(SS_MAX_CHUNK_LEN);
        this.pending_out = this.tx.seal_chunk(&buf[..n])?;
        this.pending_out_pos = 0;
        this.pending_out_plain = n;
        while this.pending_out_pos < this.pending_out.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.pending_out[this.pending_out_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on SS stream",
                    )));
                }
                Poll::Ready(Ok(k)) => this.pending_out_pos += k,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.pending_out.clear();
        this.pending_out_pos = 0;
        this.pending_out_plain = 0;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.pending_out_pos < this.pending_out.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.pending_out[this.pending_out_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing SS stream",
                    )));
                }
                Poll::Ready(Ok(k)) => this.pending_out_pos += k,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.pending_out.clear();
        this.pending_out_pos = 0;
        this.pending_out_plain = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: CancelableStream> CancelableStream for ShadowsocksStream<S> {
    fn cancel_io(&mut self) {
        self.inner.cancel_io();
    }
}

impl<S> AsyncReadWriteStream for ShadowsocksStream<S>
where
    S: AsyncRead + AsyncWrite + CancelableStream + Send + Unpin,
{
    fn cancel_immediately(&mut self) {
        self.inner.cancel_io();
    }
}

// ---------------------------------------------------------------------------
// 4. ShadowsocksDriver (OutboundDriver Implementation)
// ---------------------------------------------------------------------------

pub struct ShadowsocksDriver {
    node: ShadowsocksNodeConfig,
    cipher: ShadowsocksCipher,
    probe_endpoints: TunnelProbeEndpoints,
    last_attestation: RwLock<Option<EgressAttestation>>,
    revoke_epoch: RevokeEpoch,
}

impl fmt::Debug for ShadowsocksDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksDriver")
            .field("node", &self.node)
            .finish()
    }
}

impl ShadowsocksDriver {
    pub fn new(node: ShadowsocksNodeConfig) -> Result<Self, OutboundError> {
        node.validate().map_err(OutboundError::InvalidConfig)?;
        let cipher = ShadowsocksCipher::parse(&node.method).map_err(OutboundError::InvalidConfig)?;
        Ok(Self {
            node,
            cipher,
            probe_endpoints: TunnelProbeEndpoints::default(),
            last_attestation: RwLock::new(None),
            revoke_epoch: RevokeEpoch::new(),
        })
    }

    pub fn from_hop_config(hop: &ShadowsocksHopConfig) -> Result<Self, OutboundError> {
        let node =
            ShadowsocksNodeConfig::from_hop_config(hop).map_err(OutboundError::InvalidConfig)?;
        Self::new(node)
    }
}

impl OutboundDriver for ShadowsocksDriver {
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
            let addr_str = if self.node.server.contains(':') {
                format!("[{}]:{}", self.node.server, self.node.port)
            } else {
                format!("{}:{}", self.node.server, self.node.port)
            };
            let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(&addr_str))
                .await
                .map_err(|_| OutboundError::Timeout(format!("ss connect {addr_str} timed out")))?
                .map_err(|e| OutboundError::ConnectFailed(format!("{addr_str}: {e}")))?;
            let _ = tcp.set_nodelay(true);
            enable_tcp_keepalive(&tcp);

            let mut ss = shadowsocks_handshake(
                tcp,
                self.cipher,
                &self.node.password,
                &target,
                deadline,
            )
            .await?;
            if *revoke_rx.borrow() {
                ss.cancel_immediately();
                return Err(OutboundError::Revoked);
            }
            let base = OutboundStream::boxed(ss);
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
    }

    fn last_egress_attestation(&self) -> Option<EgressAttestation> {
        self.last_attestation.read().ok().and_then(|g| g.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_proto::auth::encode_hex_lower;
    use cm_proto::ssrf::validate_target_with_opts;
    use tokio::io::AsyncReadExt;

    #[test]
    fn md5_matches_rfc1321_vectors() {
        assert_eq!(encode_hex_lower(&md5_16(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(encode_hex_lower(&md5_16(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            encode_hex_lower(&md5_16(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn ss_uri_sip002_legacy_and_stream_cipher_rejection() {
        let user = URL_SAFE_NO_PAD.encode("aes-256-gcm:my-secret-pass");
        let cfg = ShadowsocksNodeConfig::from_uri(&format!("ss://{user}@198.51.100.10:8388#HK-SS")).unwrap();
        assert_eq!(cfg.method, "aes-256-gcm");
        assert_eq!(cfg.port, 8388);
        assert!(!format!("{cfg:?}").contains("my-secret-pass"));

        let legacy = URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:pw2@198.51.100.11:9000");
        let lcfg = ShadowsocksNodeConfig::from_uri(&format!("ss://{legacy}#Legacy")).unwrap();
        assert_eq!(lcfg.method, "chacha20-ietf-poly1305");
        assert_eq!(lcfg.server, "198.51.100.11");

        let bad = URL_SAFE_NO_PAD.encode("rc4-md5:weakpass");
        let err = ShadowsocksNodeConfig::from_uri(&format!("ss://{bad}@198.51.100.10:8388#Weak")).unwrap_err();
        assert!(err.contains("AEAD only"));
        assert!(!err.contains("weakpass"));
    }

    #[tokio::test]
    async fn shadowsocks_aead_roundtrip_all_three_ciphers() {
        let target = validate_target_with_opts("example.com", 443, true).unwrap();
        for cipher in [
            ShadowsocksCipher::Aes128Gcm,
            ShadowsocksCipher::Aes256Gcm,
            ShadowsocksCipher::ChaCha20IetfPoly1305,
        ] {
            let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
            let pw = "ss-test-secret";
            let key_len = cipher.key_len();
            let mk = evp_bytes_to_key(pw.as_bytes(), key_len);
            let srv = tokio::spawn(async move {
                let mut salt = vec![0u8; key_len];
                server_io.read_exact(&mut salt).await.unwrap();
                let sk = hkdf_sha1_subkey(&mk, &salt, key_len);
                let mut rx = SsAeadState::new(cipher, &sk).unwrap();
                // Read target addr chunk
                let mut lb = [0u8; 2 + SS_TAG_LEN];
                server_io.read_exact(&mut lb).await.unwrap();
                let alen = rx.open_len(&mut lb).unwrap();
                let mut ab = vec![0u8; alen + SS_TAG_LEN];
                server_io.read_exact(&mut ab).await.unwrap();
                let addr = rx.open_payload(&mut ab).unwrap();
                assert_eq!(addr[0], 0x03);
                // Read payload chunk and echo back
                server_io.read_exact(&mut lb).await.unwrap();
                let plen = rx.open_len(&mut lb).unwrap();
                let mut pb = vec![0u8; plen + SS_TAG_LEN];
                server_io.read_exact(&mut pb).await.unwrap();
                let data = rx.open_payload(&mut pb).unwrap();

                let mut ss_salt = vec![0u8; key_len];
                fill_random_bytes(&mut ss_salt).unwrap();
                let ssk = hkdf_sha1_subkey(&mk, &ss_salt, key_len);
                let mut tx = SsAeadState::new(cipher, &ssk).unwrap();
                server_io.write_all(&ss_salt).await.unwrap();
                server_io.write_all(&tx.seal_chunk(&data).unwrap()).await.unwrap();
                server_io.shutdown().await.unwrap();
            });

            let mut ss = shadowsocks_handshake(
                client_io,
                cipher,
                pw,
                &target,
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap();
            let msg = b"hello shadowsocks aead world!";
            ss.write_all(msg).await.unwrap();
            ss.flush().await.unwrap();
            let mut got = vec![0u8; msg.len()];
            ss.read_exact(&mut got).await.unwrap();
            assert_eq!(got, msg);
            let _ = srv.await;
        }
    }
}

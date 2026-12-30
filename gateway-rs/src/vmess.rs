//! Pure-Rust VMess AEAD-over-TLS outbound driver (TCP, WebSocket, or gRPC).
//!
//! Security & design invariants:
//! - `#![forbid(unsafe_code)]`, zero new crates (embedded FIPS 197 AES-128 ECB,
//!   IEEE CRC32, FNV-1a 32, recursive HMAC-SHA256 KDF, reuses `shadowsocks::md5_16`).
//! - Strictly AEAD (`alterId == 0`) AND TLS (`tls == true`) ONLY.
//!   Refuses legacy MD5 (`alterId > 0`), plaintext VMess, and `skip-cert-verify: true`.
//! - Reusable [`vmess_handshake`] works both at hop 0 ([`VmessDriver`]) and
//!   as nested hops `1..3` in multi-hop chains.

#![forbid(unsafe_code)]

use crate::grpc_gun::{grpc_gun_handshake, is_valid_grpc_service_name};
use crate::outbound::{
    enable_tcp_keepalive, probe_doh_in_tunnel, probe_egress_in_tunnel, AsyncReadWriteStream,
    EgressAttestation, OutboundDriver, OutboundError, OutboundFuture, OutboundProbeResult,
    OutboundStream, RemoteDnsResult, RevocableStream, RevokeEpoch, TunnelProbeEndpoints,
};
use crate::shadowsocks::md5_16;
use crate::vless::{CancelableStream, WsStream};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use cm_proto::auth::{ct_eq, decode_hex, fill_random_bytes};
use cm_proto::cert::PinnedSpkiServerVerifier;
use cm_proto::chain::{parse_uuid_bytes, VmessHopConfig};
use cm_proto::ssrf::{TargetAddr as ProtoTargetAddr, ValidatedTarget};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, CHACHA20_POLY1305};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

const VMESS_CHUNK_MAX: usize = 16 * 1024;
const VMESS_TAG_LEN: usize = 16;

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

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 1. Embedded FIPS 197 AES-128 Single-Block Encrypt (for VMess AEAD AuthID)
// ---------------------------------------------------------------------------

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 }
}

pub(crate) fn aes128_encrypt_block(key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
    let mut rk = [0u8; 176];
    rk[..16].copy_from_slice(key);
    for i in 4..44 {
        let mut temp = [rk[(i - 1) * 4], rk[(i - 1) * 4 + 1], rk[(i - 1) * 4 + 2], rk[(i - 1) * 4 + 3]];
        if i % 4 == 0 {
            temp = [
                AES_SBOX[usize::from(temp[1])] ^ AES_RCON[i / 4 - 1],
                AES_SBOX[usize::from(temp[2])],
                AES_SBOX[usize::from(temp[3])],
                AES_SBOX[usize::from(temp[0])],
            ];
        }
        for j in 0..4 {
            rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ temp[j];
        }
    }

    let mut s = *input;
    for i in 0..16 {
        s[i] ^= rk[i];
    }
    for round in 1..=10 {
        for b in &mut s {
            *b = AES_SBOX[usize::from(*b)];
        }
        // ShiftRows (column-major)
        let t = s;
        s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
        s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
        s[3] = t[15]; s[7] = t[3]; s[11] = t[7]; s[15] = t[11];
        if round < 10 {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let xor = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= xor ^ xtime(a0 ^ a1);
                s[i + 1] ^= xor ^ xtime(a1 ^ a2);
                s[i + 2] ^= xor ^ xtime(a2 ^ a3);
                s[i + 3] ^= xor ^ xtime(a3 ^ a0);
            }
        }
        let off = round * 16;
        for i in 0..16 {
            s[i] ^= rk[off + i];
        }
    }
    zeroize_slice(&mut rk);
    s
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in data {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Recursive nested HMAC-SHA256 matching Xray `proxy/vmess/aead/kdf.go`.
fn kdf_eval(keys: &[&[u8]], data: &[u8]) -> [u8; 32] {
    if let Some((&key, rest)) = keys.split_first() {
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        let k_buf: [u8; 32];
        let k_slice = if key.len() > 64 {
            k_buf = kdf_eval(rest, key);
            &k_buf[..]
        } else {
            key
        };
        for (i, &b) in k_slice.iter().enumerate() {
            ipad[i] ^= b;
            opad[i] ^= b;
        }
        let mut inner_in = Vec::with_capacity(64 + data.len());
        inner_in.extend_from_slice(&ipad);
        inner_in.extend_from_slice(data);
        let inner_sum = kdf_eval(rest, &inner_in);
        let mut outer_in = Vec::with_capacity(64 + 32);
        outer_in.extend_from_slice(&opad);
        outer_in.extend_from_slice(&inner_sum);
        kdf_eval(rest, &outer_in)
    } else {
        let mut out = [0u8; 32];
        out.copy_from_slice(&Sha256::digest(data));
        out
    }
}

/// VMess AEAD recursive HMAC-SHA256 KDF.
fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    // Base = SHA-256, innermost HMAC key = b"VMess AEAD KDF",
    // outer keys = path[0], path[1], ..., path[last] (outermost).
    let mut keys: Vec<&[u8]> = Vec::with_capacity(path.len() + 1);
    for p in path.iter().rev() {
        keys.push(p);
    }
    keys.push(b"VMess AEAD KDF");
    kdf_eval(&keys, key)
}

fn vmess_cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut buf = Vec::with_capacity(16 + 36);
    buf.extend_from_slice(uuid);
    buf.extend_from_slice(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    md5_16(&buf)
}

fn vmess_kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = vmess_kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn vmess_kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let full = vmess_kdf(key, path);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

fn vmess_chacha20_key(base_key: &[u8; 16]) -> [u8; 32] {
    let h1 = md5_16(base_key);
    let h2 = md5_16(&h1);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&h1);
    out[16..].copy_from_slice(&h2);
    out
}

// ---------------------------------------------------------------------------
// 2. VMess Transport, Node Config & Strict `vmess://` URI Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VmessTransport {
    #[default]
    Tcp,
    Ws {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
    },
    Grpc {
        service_name: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessCipher {
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl VmessCipher {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => Err(format!(
                "unsupported VMess AEAD cipher: {other:?} (supported: auto, aes-128-gcm, chacha20-poly1305)"
            )),
        }
    }

    pub const fn wire_byte(self) -> u8 {
        match self {
            Self::Aes128Gcm => 0x03,
            Self::ChaCha20Poly1305 => 0x04,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VmessNodeConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub sni: String,
    #[serde(default = "default_auto_cipher")]
    pub cipher: String,
    #[serde(default)]
    pub transport: VmessTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
}

fn default_auto_cipher() -> String {
    "aes-128-gcm".into()
}

impl Drop for VmessNodeConfig {
    fn drop(&mut self) {
        zeroize_string(&mut self.uuid);
    }
}

impl PartialEq for VmessNodeConfig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server == other.server
            && self.port == other.port
            && self.sni == other.sni
            && self.cipher.eq_ignore_ascii_case(&other.cipher)
            && self.transport == other.transport
            && self.spki_sha256 == other.spki_sha256
            && ct_eq(self.uuid.as_bytes(), other.uuid.as_bytes())
    }
}

impl Eq for VmessNodeConfig {}

impl fmt::Debug for VmessNodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmessNodeConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("uuid", &"[REDACTED]")
            .field("sni", &self.sni)
            .field("cipher", &self.cipher)
            .field("transport", &self.transport)
            .field("spki_sha256", &self.spki_sha256)
            .finish()
    }
}

impl VmessNodeConfig {
    pub fn protocol_label(&self) -> &'static str {
        match self.transport {
            VmessTransport::Tcp => "vmess-aead-tls",
            VmessTransport::Ws { .. } => "vmess-aead-ws-tls",
            VmessTransport::Grpc { .. } => "vmess-aead-grpc-tls",
        }
    }

    pub fn from_hop_config(hop: &VmessHopConfig) -> Result<Self, String> {
        if hop.allow_insecure {
            return Err("refusing insecure VMess node: allow_insecure is forbidden".into());
        }
        hop.validate().map_err(|e| e.to_string())?;
        let transport = if let Some(ref path) = hop.ws_path {
            VmessTransport::Ws {
                path: path.clone(),
                host: hop.ws_host.clone(),
            }
        } else if let Some(ref svc) = hop.grpc_service_name {
            VmessTransport::Grpc {
                service_name: svc.clone(),
            }
        } else {
            VmessTransport::Tcp
        };
        let cfg = Self {
            name: hop.name.clone(),
            server: hop.server.clone(),
            port: hop.port,
            uuid: hop.uuid.clone(),
            sni: hop.sni.clone(),
            cipher: hop.cipher.clone(),
            transport,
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
            return Err("vmess node name must be 1..=64 printable chars".into());
        }
        if self.port == 0
            || self.server.is_empty()
            || self.server.len() > 253
            || !self.server.is_ascii()
        {
            return Err("invalid vmess server or port".into());
        }
        let _ = parse_uuid_bytes(&self.uuid).map_err(|e| e.to_string())?;
        let _ = VmessCipher::parse(&self.cipher)?;
        if self.sni.is_empty() || ServerName::try_from(self.sni.clone()).is_err() {
            return Err("invalid vmess TLS SNI".into());
        }
        if let VmessTransport::Grpc { ref service_name } = self.transport {
            if !is_valid_grpc_service_name(service_name) {
                return Err("invalid vmess gRPC serviceName".into());
            }
        }
        if let Some(ref pin) = self.spki_sha256 {
            let decoded = decode_hex(pin).map_err(|_| "invalid vmess spki_sha256".to_string())?;
            if decoded.len() != 32 {
                return Err("vmess spki_sha256 must be 64 hex chars".into());
            }
        }
        Ok(())
    }

    /// Parse `vmess://<base64-json>` URI strictly requiring `tls=tls` and `aid=0`.
    pub fn from_uri(uri: &str) -> Result<Self, String> {
        let rest = uri
            .trim()
            .strip_prefix("vmess://")
            .ok_or_else(|| "URI must start with vmess://".to_string())?;
        let raw = B64_STD
            .decode(rest)
            .or_else(|_| URL_SAFE_NO_PAD.decode(rest))
            .or_else(|_| URL_SAFE.decode(rest))
            .map_err(|_| "invalid base64 in vmess:// URI".to_string())?;
        let obj: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|_| "invalid JSON payload in vmess:// URI".to_string())?;
        let map = obj
            .as_object()
            .ok_or_else(|| "vmess:// JSON payload must be an object".to_string())?;

        let tls = map.get("tls").and_then(|v| v.as_str()).unwrap_or("");
        if !tls.eq_ignore_ascii_case("tls") {
            return Err("refusing insecure VMess node: tls='tls' required".into());
        }
        let aid = map
            .get("aid")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(0);
        if aid != 0 {
            return Err("refusing legacy VMess node: alterId must be 0 (AEAD required)".into());
        }
        let server = map
            .get("add")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "vmess:// missing 'add' server".to_string())?
            .to_string();
        let port = map
            .get("port")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .filter(|&p| p > 0 && p <= u16::MAX as u64)
            .ok_or_else(|| "vmess:// invalid 'port'".to_string())? as u16;
        let uuid = map
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "vmess:// missing 'id' uuid".to_string())?
            .to_ascii_lowercase();
        let sni = map
            .get("sni")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| map.get("host").and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
            .unwrap_or(&server)
            .to_string();
        let cipher = map
            .get("scy")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("aes-128-gcm")
            .to_string();
        let net = map
            .get("net")
            .and_then(|v| v.as_str())
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        let path = map
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("/")
            .to_string();
        let host = map
            .get("host")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let transport = match net.as_str() {
            "tcp" | "" => VmessTransport::Tcp,
            "ws" => VmessTransport::Ws { path, host },
            "grpc" => VmessTransport::Grpc {
                service_name: if path.trim_matches('/').is_empty() {
                    "GunService".into()
                } else {
                    path.trim_matches('/').to_string()
                },
            },
            other => {
                return Err(format!("unsupported VMess transport: {other:?}"));
            }
        };
        let name = map
            .get("ps")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{server}:{port}"));

        let cfg = Self {
            name,
            server,
            port,
            uuid,
            sni,
            cipher,
            transport,
            spki_sha256: None,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn update_digest(&self, hasher: &mut Sha256) {
        hasher.update(b"vmess-aead-node-v1\0");
        for field in [
            self.name.as_bytes(),
            self.server.to_ascii_lowercase().as_bytes(),
            self.sni.to_ascii_lowercase().as_bytes(),
            self.cipher.to_ascii_lowercase().as_bytes(),
        ] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
        hasher.update(self.port.to_be_bytes());
        hasher.update(Sha256::digest(self.uuid.to_ascii_lowercase().as_bytes()));
    }
}

// ---------------------------------------------------------------------------
// 3. VMess AEAD Request/Response Framing & ChunkStream (`VmessStream<S>`)
// ---------------------------------------------------------------------------

struct VmessChunkCipher {
    key: LessSafeKey,
    iv: [u8; 16],
    count: u16,
}

impl Drop for VmessChunkCipher {
    fn drop(&mut self) {
        zeroize_slice(&mut self.iv);
    }
}

impl VmessChunkCipher {
    fn new(cipher: VmessCipher, key16: &[u8; 16], iv16: &[u8; 16]) -> Result<Self, OutboundError> {
        let unbound = match cipher {
            VmessCipher::Aes128Gcm => UnboundKey::new(&AES_128_GCM, key16),
            VmessCipher::ChaCha20Poly1305 => {
                let ck = vmess_chacha20_key(key16);
                UnboundKey::new(&CHACHA20_POLY1305, &ck)
            }
        }
        .map_err(|_| OutboundError::ProtocolError("invalid VMess AEAD key".into()))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv: *iv16,
            count: 0,
        })
    }

    fn next_nonce(&mut self) -> Nonce {
        let mut n = [0u8; 12];
        let c = self.count.to_be_bytes();
        n[0] = c[0];
        n[1] = c[1];
        n[2..12].copy_from_slice(&self.iv[2..12]);
        self.count = self.count.wrapping_add(1);
        Nonce::assume_unique_for_key(n)
    }

    fn seal_chunk(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let mut buf = plaintext.to_vec();
        let n = self.next_nonce();
        self.key
            .seal_in_place_append_tag(n, Aad::empty(), &mut buf)
            .map_err(|_| io::Error::other("VMess AEAD seal failed"))?;
        let mut out = Vec::with_capacity(2 + buf.len());
        out.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        out.extend_from_slice(&buf);
        Ok(out)
    }

    fn open_chunk(&mut self, ct: &mut [u8]) -> io::Result<Vec<u8>> {
        let n = self.next_nonce();
        let pt = self
            .key
            .open_in_place(n, Aad::empty(), ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess AEAD auth failed"))?;
        Ok(pt.to_vec())
    }
}

fn build_vmess_aead_request_header(
    uuid: &[u8; 16],
    cipher: VmessCipher,
    target: &ValidatedTarget,
    req_key: &[u8; 16],
    req_iv: &[u8; 16],
    resp_v: u8,
) -> Result<Vec<u8>, OutboundError> {
    let cmd_key = vmess_cmd_key(uuid);
    let ts = unix_now_secs();
    let mut rnd4 = [0u8; 4];
    fill_random_bytes(&mut rnd4).map_err(|e| OutboundError::ProtocolError(e.to_string()))?;

    // AuthID (16 bytes): AES-128-ECB(KDF16(cmd_key, ["AES Auth ID Encryption"]), ts_be_8 || rnd4 || crc32_be_4)
    let mut auth_plain = [0u8; 16];
    auth_plain[0..8].copy_from_slice(&ts.to_be_bytes());
    auth_plain[8..12].copy_from_slice(&rnd4);
    let crc = crc32_ieee(&auth_plain[0..12]);
    auth_plain[12..16].copy_from_slice(&crc.to_be_bytes());
    let auth_aes_key = vmess_kdf16(&cmd_key, &[b"AES Auth ID Encryption"]);
    let auth_id = aes128_encrypt_block(&auth_aes_key, &auth_plain);

    // Inner VMess v1 command payload
    let mut pad_byte = [0u8; 1];
    fill_random_bytes(&mut pad_byte).map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
    let pad_len = usize::from(pad_byte[0] % 16);
    let mut padding = vec![0u8; pad_len];
    if pad_len > 0 {
        fill_random_bytes(&mut padding).map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
    }

    let mut payload = Vec::with_capacity(64 + 256);
    payload.push(0x01); // version = 1
    payload.extend_from_slice(req_iv);
    payload.extend_from_slice(req_key);
    payload.push(resp_v);
    payload.push(0x01); // options: standard ChunkStream
    payload.push(((pad_len as u8) << 4) | cipher.wire_byte());
    payload.push(0x00); // reserved
    payload.push(0x01); // cmd: TCP
    payload.extend_from_slice(&target.port.to_be_bytes());
    match &target.addr {
        ProtoTargetAddr::Ipv4(ip) => {
            payload.push(0x01);
            payload.extend_from_slice(&ip.octets());
        }
        ProtoTargetAddr::Domain(dom) => {
            let b = dom.as_bytes();
            payload.push(0x02);
            payload.push(b.len() as u8);
            payload.extend_from_slice(b);
        }
        ProtoTargetAddr::Ipv6(ip) => {
            payload.push(0x03);
            payload.extend_from_slice(&ip.octets());
        }
    }
    payload.extend_from_slice(&padding);
    let fnv = fnv1a_32(&payload);
    payload.extend_from_slice(&fnv.to_be_bytes());

    let mut conn_nonce = [0u8; 8];
    fill_random_bytes(&mut conn_nonce).map_err(|e| OutboundError::ProtocolError(e.to_string()))?;

    let len_key = vmess_kdf16(&cmd_key, &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce]);
    let len_nonce =
        vmess_kdf12(&cmd_key, &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce]);
    let len_aead = LessSafeKey::new(
        UnboundKey::new(&AES_128_GCM, &len_key)
            .map_err(|_| OutboundError::ProtocolError("vmess len key".into()))?,
    );
    let mut enc_len = (payload.len() as u16).to_be_bytes().to_vec();
    len_aead
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(len_nonce),
            Aad::from(auth_id),
            &mut enc_len,
        )
        .map_err(|_| OutboundError::ProtocolError("vmess len seal".into()))?;

    let hdr_key = vmess_kdf16(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
    let hdr_nonce = vmess_kdf12(&cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce]);
    let hdr_aead = LessSafeKey::new(
        UnboundKey::new(&AES_128_GCM, &hdr_key)
            .map_err(|_| OutboundError::ProtocolError("vmess hdr key".into()))?,
    );
    hdr_aead
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(hdr_nonce),
            Aad::from(auth_id),
            &mut payload,
        )
        .map_err(|_| OutboundError::ProtocolError("vmess hdr seal".into()))?;

    let mut out = Vec::with_capacity(16 + 18 + 8 + payload.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&conn_nonce);
    out.extend_from_slice(&payload);
    Ok(out)
}

pub struct VmessStream<S> {
    inner: S,
    tx: VmessChunkCipher,
    rx: VmessChunkCipher,
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    expected_v: u8,
    resp_header_done: bool,
    rx_hdr_len_buf: [u8; 18],
    rx_hdr_len_pos: usize,
    rx_hdr_body_buf: Vec<u8>,
    rx_hdr_body_pos: usize,
    rx_hdr_body_need: usize,
    plain_in: Vec<u8>,
    plain_in_pos: usize,
    pending_out: Vec<u8>,
    pending_out_pos: usize,
    pending_out_plain: usize,
    rx_len_buf: [u8; 2],
    rx_len_pos: usize,
    rx_body_buf: Vec<u8>,
    rx_body_pos: usize,
    rx_body_need: usize,
    eof: bool,
}

impl<S> Drop for VmessStream<S> {
    fn drop(&mut self) {
        zeroize_slice(&mut self.resp_key);
        zeroize_slice(&mut self.resp_iv);
    }
}

/// Reusable VMess AEAD handshake over any already-encrypted stream (TLS/WS/gRPC).
pub async fn vmess_handshake<S>(
    mut inner: S,
    uuid: &[u8; 16],
    cipher: VmessCipher,
    target: &ValidatedTarget,
    deadline: Instant,
) -> Result<VmessStream<S>, OutboundError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    let mut req_key = [0u8; 16];
    let mut req_iv = [0u8; 16];
    let mut vbuf = [0u8; 1];
    fill_random_bytes(&mut req_key).map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
    fill_random_bytes(&mut req_iv).map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
    fill_random_bytes(&mut vbuf).map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
    let resp_v = vbuf[0];

    let req_hdr = build_vmess_aead_request_header(uuid, cipher, target, &req_key, &req_iv, resp_v)?;
    tokio::time::timeout_at(deadline, inner.write_all(&req_hdr))
        .await
        .map_err(|_| OutboundError::Timeout("vmess header write timed out".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("vmess write: {e}")))?;
    tokio::time::timeout_at(deadline, inner.flush())
        .await
        .map_err(|_| OutboundError::Timeout("vmess header flush timed out".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("vmess flush: {e}")))?;

    let rk_hash = Sha256::digest(req_key);
    let riv_hash = Sha256::digest(req_iv);
    let mut resp_key = [0u8; 16];
    let mut resp_iv = [0u8; 16];
    resp_key.copy_from_slice(&rk_hash[..16]);
    resp_iv.copy_from_slice(&riv_hash[..16]);

    let tx = VmessChunkCipher::new(cipher, &req_key, &req_iv)?;
    let rx = VmessChunkCipher::new(cipher, &resp_key, &resp_iv)?;
    zeroize_slice(&mut req_key);
    zeroize_slice(&mut req_iv);

    Ok(VmessStream {
        inner,
        tx,
        rx,
        resp_key,
        resp_iv,
        expected_v: resp_v,
        resp_header_done: false,
        rx_hdr_len_buf: [0u8; 18],
        rx_hdr_len_pos: 0,
        rx_hdr_body_buf: Vec::new(),
        rx_hdr_body_pos: 0,
        rx_hdr_body_need: 0,
        plain_in: Vec::new(),
        plain_in_pos: 0,
        pending_out: Vec::new(),
        pending_out_pos: 0,
        pending_out_plain: 0,
        rx_len_buf: [0u8; 2],
        rx_len_pos: 0,
        rx_body_buf: Vec::new(),
        rx_body_pos: 0,
        rx_body_need: 0,
        eof: false,
    })
}

async fn read_exact_poll_free<S: AsyncRead + Unpin>(
    inner: &mut S,
    dst: &mut [u8],
) -> io::Result<()> {
    inner.read_exact(dst).await.map(|_| ())
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> VmessStream<S> {
    /// Eagerly verify the AEAD response header (called transparently in `read_response_header`).
    pub async fn read_response_header(&mut self, deadline: Instant) -> Result<(), OutboundError> {
        if self.resp_header_done {
            return Ok(());
        }
        tokio::time::timeout_at(deadline, async {
            let mut enc_len = [0u8; 18];
            read_exact_poll_free(&mut self.inner, &mut enc_len)
                .await
                .map_err(|e| OutboundError::ProtocolError(format!("vmess resp len: {e}")))?;
            let lk = vmess_kdf16(&self.resp_key, &[b"AEAD Resp Header Len Key"]);
            let ln = vmess_kdf12(&self.resp_iv, &[b"AEAD Resp Header Len IV"]);
            let len_aead = LessSafeKey::new(
                UnboundKey::new(&AES_128_GCM, &lk)
                    .map_err(|_| OutboundError::ProtocolError("vmess resp len key".into()))?,
            );
            let mut len_vec = enc_len.to_vec();
            let lp = len_aead
                .open_in_place(Nonce::assume_unique_for_key(ln), Aad::empty(), &mut len_vec)
                .map_err(|_| OutboundError::AuthRejected("vmess resp len auth failed".into()))?;
            let hdr_len = usize::from(u16::from_be_bytes([lp[0], lp[1]]));
            if hdr_len < 4 || hdr_len > 4096 {
                return Err(OutboundError::AuthRejected("vmess resp hdr bad length".into()));
            }
            let mut enc_hdr = vec![0u8; hdr_len + VMESS_TAG_LEN];
            read_exact_poll_free(&mut self.inner, &mut enc_hdr)
                .await
                .map_err(|e| OutboundError::ProtocolError(format!("vmess resp hdr: {e}")))?;
            let hk = vmess_kdf16(&self.resp_key, &[b"AEAD Resp Header Key"]);
            let hn = vmess_kdf12(&self.resp_iv, &[b"AEAD Resp Header IV"]);
            let hdr_aead = LessSafeKey::new(
                UnboundKey::new(&AES_128_GCM, &hk)
                    .map_err(|_| OutboundError::ProtocolError("vmess resp hdr key".into()))?,
            );
            let hp = hdr_aead
                .open_in_place(Nonce::assume_unique_for_key(hn), Aad::empty(), &mut enc_hdr)
                .map_err(|_| OutboundError::AuthRejected("vmess resp hdr auth failed".into()))?;
            if hp.is_empty() || hp[0] != self.expected_v {
                return Err(OutboundError::AuthRejected(
                    "vmess response verification byte mismatch".into(),
                ));
            }
            self.resp_header_done = true;
            Ok(())
        })
        .await
        .map_err(|_| OutboundError::Timeout("vmess resp header timed out".into()))?
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> AsyncRead for VmessStream<S> {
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
            if !this.resp_header_done {
                if this.rx_hdr_body_need == 0 {
                    while this.rx_hdr_len_pos < 18 {
                        let mut rbuf =
                            ReadBuf::new(&mut this.rx_hdr_len_buf[this.rx_hdr_len_pos..18]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rbuf.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF reading VMess response header length",
                                    )));
                                }
                                this.rx_hdr_len_pos += n;
                            }
                        }
                    }
                    let lk = vmess_kdf16(&this.resp_key, &[b"AEAD Resp Header Len Key"]);
                    let ln = vmess_kdf12(&this.resp_iv, &[b"AEAD Resp Header Len IV"]);
                    let len_aead = LessSafeKey::new(
                        UnboundKey::new(&AES_128_GCM, &lk)
                            .map_err(|_| io::Error::other("vmess resp len key"))?,
                    );
                    let mut len_buf = this.rx_hdr_len_buf;
                    let lp = len_aead
                        .open_in_place(Nonce::assume_unique_for_key(ln), Aad::empty(), &mut len_buf)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "vmess resp len auth failed",
                            )
                        })?;
                    let hdr_len = usize::from(u16::from_be_bytes([lp[0], lp[1]]));
                    if hdr_len < 4 || hdr_len > 1024 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "vmess resp header length invalid",
                        )));
                    }
                    this.rx_hdr_body_need = hdr_len + VMESS_TAG_LEN;
                    this.rx_hdr_body_buf.resize(this.rx_hdr_body_need, 0);
                    this.rx_hdr_body_pos = 0;
                }
                while this.rx_hdr_body_pos < this.rx_hdr_body_need {
                    let mut rbuf = ReadBuf::new(
                        &mut this.rx_hdr_body_buf[this.rx_hdr_body_pos..this.rx_hdr_body_need],
                    );
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF reading VMess response header body",
                                )));
                            }
                            this.rx_hdr_body_pos += n;
                        }
                    }
                }
                let hk = vmess_kdf16(&this.resp_key, &[b"AEAD Resp Header Key"]);
                let hn = vmess_kdf12(&this.resp_iv, &[b"AEAD Resp Header IV"]);
                let hdr_aead = LessSafeKey::new(
                    UnboundKey::new(&AES_128_GCM, &hk)
                        .map_err(|_| io::Error::other("vmess resp hdr key"))?,
                );
                let hp = hdr_aead
                    .open_in_place(
                        Nonce::assume_unique_for_key(hn),
                        Aad::empty(),
                        &mut this.rx_hdr_body_buf,
                    )
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "vmess resp hdr auth failed")
                    })?;
                if hp.is_empty() || hp[0] != this.expected_v {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vmess response verification byte mismatch",
                    )));
                }
                this.rx_hdr_body_buf.clear();
                this.resp_header_done = true;
            }
            if this.rx_body_need == 0 {
                while this.rx_len_pos < 2 {
                    let mut rbuf = ReadBuf::new(&mut this.rx_len_buf[this.rx_len_pos..2]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                if this.rx_len_pos == 0 {
                                    this.eof = true;
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated VMess chunk length",
                                )));
                            }
                            this.rx_len_pos += n;
                        }
                    }
                }
                let clen = usize::from(u16::from_be_bytes(this.rx_len_buf));
                this.rx_len_pos = 0;
                if clen == 0 || clen == VMESS_TAG_LEN {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                if clen < VMESS_TAG_LEN || clen > VMESS_CHUNK_MAX + 128 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess chunk length out of bounds",
                    )));
                }
                this.rx_body_buf.resize(clen, 0);
                this.rx_body_pos = 0;
                this.rx_body_need = clen;
            }
            while this.rx_body_pos < this.rx_body_need {
                let mut rbuf = ReadBuf::new(&mut this.rx_body_buf[this.rx_body_pos..this.rx_body_need]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated VMess chunk body",
                            )));
                        }
                        this.rx_body_pos += n;
                    }
                }
            }
            let pt = this.rx.open_chunk(&mut this.rx_body_buf[..this.rx_body_need])?;
            this.rx_body_need = 0;
            this.rx_body_pos = 0;
            this.plain_in = pt;
            this.plain_in_pos = 0;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> AsyncWrite for VmessStream<S> {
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
                        "write zero on VMess stream",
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
        let n = buf.len().min(VMESS_CHUNK_MAX);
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
                        "write zero on VMess stream",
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
                        "write zero flushing VMess stream",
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

impl<S: CancelableStream> CancelableStream for VmessStream<S> {
    fn cancel_io(&mut self) {
        self.inner.cancel_io();
    }
}

impl<S> AsyncReadWriteStream for VmessStream<S>
where
    S: AsyncRead + AsyncWrite + CancelableStream + Send + Unpin,
{
    fn cancel_immediately(&mut self) {
        self.inner.cancel_io();
    }
}

// ---------------------------------------------------------------------------
// 4. VmessDriver (OutboundDriver Implementation)
// ---------------------------------------------------------------------------

pub(crate) fn build_vmess_tls_connector(
    spki_pin: Option<&str>,
    transport: &VmessTransport,
) -> Result<TlsConnector, OutboundError> {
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
    match transport {
        VmessTransport::Ws { .. } => cfg.alpn_protocols = vec![b"http/1.1".to_vec()],
        VmessTransport::Grpc { .. } => cfg.alpn_protocols = vec![b"h2".to_vec()],
        VmessTransport::Tcp => {}
    }
    Ok(TlsConnector::from(Arc::new(cfg)))
}

pub struct VmessDriver {
    node: VmessNodeConfig,
    uuid_bytes: [u8; 16],
    cipher: VmessCipher,
    tls_connector: TlsConnector,
    probe_endpoints: TunnelProbeEndpoints,
    last_attestation: RwLock<Option<EgressAttestation>>,
    revoke_epoch: RevokeEpoch,
}

impl fmt::Debug for VmessDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmessDriver").field("node", &self.node).finish()
    }
}

impl VmessDriver {
    pub fn new(node: VmessNodeConfig) -> Result<Self, OutboundError> {
        node.validate().map_err(OutboundError::InvalidConfig)?;
        let uuid_bytes =
            parse_uuid_bytes(&node.uuid).map_err(|e| OutboundError::InvalidConfig(e.to_string()))?;
        let cipher = VmessCipher::parse(&node.cipher).map_err(OutboundError::InvalidConfig)?;
        let tls_connector = build_vmess_tls_connector(node.spki_sha256.as_deref(), &node.transport)?;
        Ok(Self {
            node,
            uuid_bytes,
            cipher,
            tls_connector,
            probe_endpoints: TunnelProbeEndpoints::default(),
            last_attestation: RwLock::new(None),
            revoke_epoch: RevokeEpoch::new(),
        })
    }

    pub fn from_hop_config(hop: &VmessHopConfig) -> Result<Self, OutboundError> {
        let node = VmessNodeConfig::from_hop_config(hop).map_err(OutboundError::InvalidConfig)?;
        Self::new(node)
    }
}

impl OutboundDriver for VmessDriver {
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
                .map_err(|_| OutboundError::Timeout(format!("vmess connect {addr_str} timed out")))?
                .map_err(|e| OutboundError::ConnectFailed(format!("{addr_str}: {e}")))?;
            let _ = tcp.set_nodelay(true);
            enable_tcp_keepalive(&tcp);

            let server_name = ServerName::try_from(self.node.sni.clone())
                .map_err(|_| OutboundError::InvalidConfig(format!("invalid SNI: {}", self.node.sni)))?;
            let tls = tokio::time::timeout_at(deadline, self.tls_connector.connect(server_name, tcp))
                .await
                .map_err(|_| OutboundError::Timeout("vmess TLS timed out".into()))?
                .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;

            let mut base = match &self.node.transport {
                VmessTransport::Tcp => {
                    let vs = vmess_handshake(tls, &self.uuid_bytes, self.cipher, &target, deadline).await?;
                    OutboundStream::boxed(vs)
                }
                VmessTransport::Ws { path, host } => {
                    let h = host.as_deref().unwrap_or(&self.node.sni);
                    let ws = WsStream::connect(tls, h, path, deadline).await?;
                    let vs = vmess_handshake(ws, &self.uuid_bytes, self.cipher, &target, deadline).await?;
                    OutboundStream::boxed(vs)
                }
                VmessTransport::Grpc { service_name } => {
                    let gs = grpc_gun_handshake(tls, &self.node.sni, service_name, deadline).await?;
                    let vs = vmess_handshake(gs, &self.uuid_bytes, self.cipher, &target, deadline).await?;
                    OutboundStream::boxed(vs)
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

    const UUID_STR: &str = "11223344-5566-7788-99aa-bbccddeeff00";

    #[test]
    fn aes128_matches_fips197_appendix_b() {
        let key: [u8; 16] = decode_hex("2b7e151628aed2a6abf7158809cf4f3c").unwrap().try_into().unwrap();
        let pt: [u8; 16] = decode_hex("3243f6a8885a308d313198a2e0370734").unwrap().try_into().unwrap();
        let ct = aes128_encrypt_block(&key, &pt);
        assert_eq!(encode_hex_lower(&ct), "3925841d02dc09fbdc118597196a0b32");
    }

    #[test]
    fn vmess_uri_enforces_tls_and_aead_zero_alter_id() {
        let good = serde_json::json!({
            "v": "2",
            "ps": "US-VMess",
            "add": "198.51.100.20",
            "port": "443",
            "id": UUID_STR,
            "aid": "0",
            "scy": "aes-128-gcm",
            "net": "ws",
            "path": "/vm",
            "host": "cdn.example.com",
            "tls": "tls",
            "sni": "cdn.example.com"
        });
        let uri = format!("vmess://{}", B64_STD.encode(good.to_string()));
        let cfg = VmessNodeConfig::from_uri(&uri).unwrap();
        assert_eq!(cfg.protocol_label(), "vmess-aead-ws-tls");
        assert!(!format!("{cfg:?}").contains(UUID_STR));

        let mut bad_aid = good.clone();
        bad_aid["aid"] = serde_json::json!("64");
        assert!(VmessNodeConfig::from_uri(&format!("vmess://{}", B64_STD.encode(bad_aid.to_string())))
            .unwrap_err()
            .contains("alterId must be 0"));

        let mut bad_tls = good;
        bad_tls["tls"] = serde_json::json!("");
        assert!(VmessNodeConfig::from_uri(&format!("vmess://{}", B64_STD.encode(bad_tls.to_string())))
            .unwrap_err()
            .contains("tls='tls' required"));
    }

    #[tokio::test]
    async fn vmess_aead_chunk_and_resp_header_roundtrip() {
        let target = validate_target_with_opts("example.com", 443, true).unwrap();
        let uuid = parse_uuid_bytes(UUID_STR).unwrap();
        for (cipher, corrupt_v) in [
            (VmessCipher::Aes128Gcm, false),
            (VmessCipher::ChaCha20Poly1305, false),
            (VmessCipher::Aes128Gcm, true),
        ] {
            let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
            let mut req_key = [0u8; 16];
            let mut req_iv = [0u8; 16];
            fill_random_bytes(&mut req_key).unwrap();
            fill_random_bytes(&mut req_iv).unwrap();
            let resp_v = 0x5au8;
            let hdr = build_vmess_aead_request_header(&uuid, cipher, &target, &req_key, &req_iv, resp_v).unwrap();
            let rk_hash = Sha256::digest(req_key);
            let riv_hash = Sha256::digest(req_iv);
            let mut resp_key = [0u8; 16];
            let mut resp_iv = [0u8; 16];
            resp_key.copy_from_slice(&rk_hash[..16]);
            resp_iv.copy_from_slice(&riv_hash[..16]);

            let srv = tokio::spawn(async move {
                // Skip client AEAD header length (16+18+8+len)
                let mut auth_id = [0u8; 16];
                server_io.read_exact(&mut auth_id).await.unwrap();
                let mut el = [0u8; 18];
                server_io.read_exact(&mut el).await.unwrap();
                let mut cn = [0u8; 8];
                server_io.read_exact(&mut cn).await.unwrap();
                let cmd_key = vmess_cmd_key(&uuid);
                let lk = vmess_kdf16(&cmd_key, &[b"VMess Header AEAD Key_Length", &auth_id, &cn]);
                let ln = vmess_kdf12(&cmd_key, &[b"VMess Header AEAD Nonce_Length", &auth_id, &cn]);
                let la = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &lk).unwrap());
                let mut elv = el.to_vec();
                let lp = la.open_in_place(Nonce::assume_unique_for_key(ln), Aad::empty(), &mut elv);
                // Re-open with auth_id AAD
                let _ = lp;
                let mut elv = el.to_vec();
                let lp = la.open_in_place(Nonce::assume_unique_for_key(ln), Aad::from(auth_id), &mut elv).unwrap();
                let hlen = usize::from(u16::from_be_bytes([lp[0], lp[1]]));
                let mut eh = vec![0u8; hlen + 16];
                server_io.read_exact(&mut eh).await.unwrap();

                // Encrypt AEAD response header
                let rlk = vmess_kdf16(&resp_key, &[b"AEAD Resp Header Len Key"]);
                let rln = vmess_kdf12(&resp_iv, &[b"AEAD Resp Header Len IV"]);
                let rla = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &rlk).unwrap());
                let mut rlb = 4u16.to_be_bytes().to_vec();
                rla.seal_in_place_append_tag(Nonce::assume_unique_for_key(rln), Aad::empty(), &mut rlb).unwrap();

                let rhk = vmess_kdf16(&resp_key, &[b"AEAD Resp Header Key"]);
                let rhn = vmess_kdf12(&resp_iv, &[b"AEAD Resp Header IV"]);
                let rha = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &rhk).unwrap());
                let mut rhb = vec![if corrupt_v { resp_v ^ 0xff } else { resp_v }, 0, 0, 0];
                rha.seal_in_place_append_tag(Nonce::assume_unique_for_key(rhn), Aad::empty(), &mut rhb).unwrap();

                server_io.write_all(&rlb).await.unwrap();
                server_io.write_all(&rhb).await.unwrap();
                server_io.flush().await.unwrap();
                if corrupt_v {
                    return;
                }

                // Echo 1 VMess ChunkStream frame
                let mut s_rx = VmessChunkCipher::new(cipher, &req_key, &req_iv).unwrap();
                let mut s_tx = VmessChunkCipher::new(cipher, &resp_key, &resp_iv).unwrap();
                let mut l2 = [0u8; 2];
                server_io.read_exact(&mut l2).await.unwrap();
                let clen = usize::from(u16::from_be_bytes(l2));
                let mut cb = vec![0u8; clen];
                server_io.read_exact(&mut cb).await.unwrap();
                let pt = s_rx.open_chunk(&mut cb).unwrap();
                server_io.write_all(&s_tx.seal_chunk(&pt).unwrap()).await.unwrap();
                server_io.shutdown().await.unwrap();
            });

            let mut client_io = client_io;
            client_io.write_all(&hdr).await.unwrap();
            client_io.flush().await.unwrap();
            let mut vs = VmessStream {
                inner: client_io,
                tx: VmessChunkCipher::new(cipher, &req_key, &req_iv).unwrap(),
                rx: VmessChunkCipher::new(cipher, &resp_key, &resp_iv).unwrap(),
                resp_key,
                resp_iv,
                expected_v: resp_v,
                resp_header_done: false,
                rx_hdr_len_buf: [0u8; 18],
                rx_hdr_len_pos: 0,
                rx_hdr_body_buf: Vec::new(),
                rx_hdr_body_pos: 0,
                rx_hdr_body_need: 0,
                plain_in: Vec::new(),
                plain_in_pos: 0,
                pending_out: Vec::new(),
                pending_out_pos: 0,
                pending_out_plain: 0,
                rx_len_buf: [0u8; 2],
                rx_len_pos: 0,
                rx_body_buf: Vec::new(),
                rx_body_pos: 0,
                rx_body_need: 0,
                eof: false,
            };
            let deadline = Instant::now() + Duration::from_secs(5);
            if corrupt_v {
                assert!(matches!(vs.read_response_header(deadline).await, Err(OutboundError::AuthRejected(_))));
            } else {
                vs.read_response_header(deadline).await.unwrap();
                let msg = b"hello vmess aead!";
                vs.write_all(msg).await.unwrap();
                vs.flush().await.unwrap();
                let mut got = vec![0u8; msg.len()];
                vs.read_exact(&mut got).await.unwrap();
                assert_eq!(got, msg);
            }
            let _ = srv.await;
        }
    }
}

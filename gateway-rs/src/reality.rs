//! Pure-Rust XTLS/REALITY TLS 1.3 client handshake and record stream.
//!
//! Security & design invariants:
//! - `#![forbid(unsafe_code)]`, zero external crates beyond `ring`, `base64`, `cm-proto`, `tokio`.
//! - Self-contained pure-Rust RFC 7748 X25519 scalar multiplication so a single
//!   ephemeral private scalar computes BOTH the REALITY auth shared secret
//!   (`X25519(ephem_priv, server_pbk)`) and the TLS 1.3 handshake key share
//!   (`X25519(ephem_priv, server_hello_pubkey)`). Verified against RFC 7748 §6.1
//!   and `ring::agreement::EphemeralPrivateKey`.
//! - Exact Chrome-like TLS 1.3 ClientHello with GREASE, X25519 key share,
//!   AES-256-GCM-sealed REALITY SessionID (`[1, 8, 24, 0, ts_u32_be, short_id_8]`,
//!   AAD = ClientHello with zeroed SessionID, nonce = `client_random[20..32]`),
//!   and padding >= 512 bytes.
//! - Supports all three mandatory TLS 1.3 cipher suites:
//!   `TLS_AES_128_GCM_SHA256` (`0x1301`), `TLS_AES_256_GCM_SHA384` (`0x1302`),
//!   and `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
//! - Fail-closed REALITY authentication: strictly requires the leaf Ed25519 cert
//!   signature to equal `HMAC-SHA512(auth_key, ed25519_pubkey)` in constant time
//!   AND verifies `CertificateVerify` with Ed25519. ZERO WebPKI fallback — a
//!   decoy website certificate is rejected before client `Finished` or any
//!   application byte is ever transmitted.
//! - Volatile zeroization (via `core::ptr::write_volatile`? No — `#![forbid(unsafe_code)]`
//!   so we use `std::hint::black_box` + overwriting loops on secret structs on `Drop`).

#![forbid(unsafe_code)]

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use cm_proto::auth::{ct_eq, decode_hex, fill_random_bytes};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use ring::digest::{Context as DigestContext, SHA256, SHA384};
use ring::hmac;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Instant;

const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_MAX_PLAINTEXT_LEN: usize = 16 * 1024;
const TLS_MAX_CIPHERTEXT_LEN: usize = TLS_MAX_PLAINTEXT_LEN + 256;
const TLS_MAX_HANDSHAKE_MSG_LEN: usize = 64 * 1024;

const CT_CHANGE_CIPHER_SPEC: u8 = 20;
const CT_ALERT: u8 = 21;
const CT_HANDSHAKE: u8 = 22;
const CT_APPLICATION_DATA: u8 = 23;

const HT_CLIENT_HELLO: u8 = 1;
const HT_SERVER_HELLO: u8 = 2;
const HT_NEW_SESSION_TICKET: u8 = 4;
const HT_ENCRYPTED_EXTENSIONS: u8 = 8;
const HT_CERTIFICATE: u8 = 11;
const HT_CERTIFICATE_VERIFY: u8 = 15;
const HT_FINISHED: u8 = 20;
const HT_KEY_UPDATE: u8 = 24;

const CS_AES_128_GCM_SHA256: u16 = 0x1301;
const CS_AES_256_GCM_SHA384: u16 = 0x1302;
const CS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const ED25519_OID: &[u8] = &[0x2b, 0x65, 0x70]; // 1.3.101.112

#[inline]
fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
        std::hint::black_box(&mut *b);
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// 1. Public REALITY Config
// ---------------------------------------------------------------------------

/// REALITY client authentication parameters (`security=reality`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityConfig {
    /// Server X25519 public key (`pbk`, base64url no-pad / padded / std, 32 non-zero bytes).
    pub public_key: String,
    /// Optional short ID (`sid`, 0..=16 even-length hex chars, 0..=8 bytes).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub short_id: String,
    /// Optional browser fingerprint hint (`fp` / `client-fingerprint`, e.g. `"chrome"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

impl fmt::Debug for RealityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityConfig")
            .field("public_key", &self.public_key)
            .field("short_id", &self.short_id)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

impl RealityConfig {
    pub fn decode_public_key(&self) -> Result<[u8; 32], String> {
        let s = self.public_key.trim();
        if s.is_empty() || s.len() > 64 {
            return Err("invalid REALITY public_key length".into());
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(s)
            .or_else(|_| URL_SAFE.decode(s))
            .or_else(|_| B64_STD.decode(s))
            .map_err(|_| "invalid base64 REALITY public_key".to_string())?;
        if decoded.len() != 32 {
            return Err("REALITY public_key must decode to 32 bytes".into());
        }
        if decoded.iter().all(|&b| b == 0) {
            return Err("REALITY public_key must not be all zeros".into());
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        Ok(out)
    }

    pub fn decode_short_id(&self) -> Result<Vec<u8>, String> {
        let s = self.short_id.trim();
        if s.is_empty() {
            return Ok(Vec::new());
        }
        if s.len() > 16 || s.len() % 2 != 0 {
            return Err("REALITY short_id must be 0..=16 even-length hex chars".into());
        }
        decode_hex(s).map_err(|_| "REALITY short_id must be valid hex".to_string())
    }

    pub fn validate(&self) -> Result<(), String> {
        let _ = self.decode_public_key()?;
        let _ = self.decode_short_id()?;
        if let Some(ref fp) = self.fingerprint {
            let f = fp.trim();
            if f.is_empty() || f.len() > 32 || !f.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return Err("invalid REALITY client fingerprint".into());
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 2. Pure-Rust RFC 7748 X25519 (GF(2^255-19), zero unsafe, zero extra deps)
// ---------------------------------------------------------------------------

/// 10-limb signed representation in radix 2^25.5 (alternating 26/25 bits),
/// guaranteeing carry-free products using `i128` without overflow.
/// Actually simpler & rock-solid: 16-limb `i64` representation (radix 2^16)
/// matching TweetNaCl's compact, easy-to-audit Montgomery ladder!
type Fe = [i64; 16];

const FE_121665: Fe = [
    0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const FE_ZERO: Fe = [0; 16];
const FE_ONE: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn fe_sel(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_unpack(n: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = i64::from(n[2 * i]) + (i64::from(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_pack(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_sel(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    out
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i128; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += i128::from(a[i]) * i128::from(b[j]);
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    for i in 0..16 {
        // Reduce gently into i64 range via carry propagation in i128 first
        let c = t[i] >> 16;
        if i < 15 {
            t[i + 1] += c;
        } else {
            t[0] += 38 * c;
        }
        t[i] -= c << 16;
    }
    for i in 0..16 {
        o[i] = t[i] as i64;
    }
    fe_carry(&mut o);
    fe_carry(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

/// Pure-Rust RFC 7748 X25519 scalar multiplication.
pub(crate) fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[31] = (z[31] & 127) | 64;
    z[0] &= 248;

    let x = fe_unpack(u_coord);
    let mut a = FE_ONE;
    let mut b = x;
    let mut c = FE_ZERO;
    let mut d = FE_ONE;

    for i in (0..=254).rev() {
        let r = i64::from((z[i >> 3] >> (i & 7)) & 1);
        fe_sel(&mut a, &mut b, r);
        fe_sel(&mut c, &mut d, r);
        let e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        c = fe_add(&b, &d);
        b = fe_sub(&b, &d);
        d = fe_sq(&e);
        let f = fe_sq(&a);
        a = fe_mul(&c, &a);
        c = fe_mul(&b, &e);
        let e2 = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        b = fe_sq(&a);
        c = fe_sub(&d, &f);
        a = fe_mul(&c, &FE_121665);
        a = fe_add(&a, &d);
        c = fe_mul(&c, &a);
        a = fe_mul(&d, &f);
        d = fe_mul(&b, &x);
        b = fe_sq(&e2);
        fe_sel(&mut a, &mut b, r);
        fe_sel(&mut c, &mut d, r);
    }

    let c_inv = fe_inv(&c);
    let res = fe_mul(&a, &c_inv);
    zeroize_slice(&mut z);
    fe_pack(&res)
}

pub(crate) fn x25519_public_key(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

// ---------------------------------------------------------------------------
// 3. TLS 1.3 Hash / HKDF / AEAD Primitives
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    fn from_u16(cs: u16) -> Option<Self> {
        match cs {
            CS_AES_128_GCM_SHA256 => Some(Self::Aes128GcmSha256),
            CS_AES_256_GCM_SHA384 => Some(Self::Aes256GcmSha384),
            CS_CHACHA20_POLY1305_SHA256 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hmac::HMAC_SHA256,
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
        }
    }

    fn aead_alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &AES_128_GCM,
            Self::Aes256GcmSha384 => &AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        }
    }
}

struct Transcript {
    suite: CipherSuite,
    data: Vec<u8>,
}

impl Transcript {
    fn new(suite: CipherSuite) -> Self {
        Self {
            suite,
            data: Vec::with_capacity(4096),
        }
    }

    fn update(&mut self, msg: &[u8]) {
        self.data.extend_from_slice(msg);
    }

    fn hash(&self) -> Vec<u8> {
        hash_bytes(self.suite, &self.data)
    }

    fn empty_hash(&self) -> Vec<u8> {
        hash_bytes(self.suite, &[])
    }
}

fn hash_bytes(suite: CipherSuite, data: &[u8]) -> Vec<u8> {
    match suite {
        CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
            let mut ctx = DigestContext::new(&SHA256);
            ctx.update(data);
            ctx.finish().as_ref().to_vec()
        }
        CipherSuite::Aes256GcmSha384 => {
            let mut ctx = DigestContext::new(&SHA384);
            ctx.update(data);
            ctx.finish().as_ref().to_vec()
        }
    }
}

fn hkdf_extract(alg: hmac::Algorithm, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(alg, salt);
    hmac::sign(&key, ikm).as_ref().to_vec()
}

fn hkdf_expand(alg: hmac::Algorithm, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let key = hmac::Key::new(alg, prk);
    let mut out = Vec::with_capacity(len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < len {
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(&prev);
        ctx.update(info);
        ctx.update(&[counter]);
        prev = ctx.sign().as_ref().to_vec();
        let take = (len - out.len()).min(prev.len());
        out.extend_from_slice(&prev[..take]);
        counter = counter.wrapping_add(1);
    }
    zeroize_slice(&mut prev);
    out
}

fn hkdf_expand_label(
    suite: CipherSuite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    length: usize,
) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(suite.hmac_alg(), secret, &info, length)
}

fn derive_secret(suite: CipherSuite, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
    hkdf_expand_label(suite, secret, label, transcript_hash, suite.hash_len())
}

struct TrafficCipher {
    suite: CipherSuite,
    secret: Vec<u8>,
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl Drop for TrafficCipher {
    fn drop(&mut self) {
        zeroize_slice(&mut self.secret);
        zeroize_slice(&mut self.iv);
    }
}

impl TrafficCipher {
    fn new(suite: CipherSuite, secret: Vec<u8>) -> Result<Self, String> {
        let mut raw_key = hkdf_expand_label(suite, &secret, b"key", b"", suite.key_len());
        let iv_vec = hkdf_expand_label(suite, &secret, b"iv", b"", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        let unbound = UnboundKey::new(suite.aead_alg(), &raw_key)
            .map_err(|_| "failed to construct TLS 1.3 AEAD key".to_string())?;
        zeroize_slice(&mut raw_key);
        Ok(Self {
            suite,
            secret,
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        })
    }

    fn update_key(&mut self) -> Result<(), String> {
        let next_secret =
            hkdf_expand_label(self.suite, &self.secret, b"traffic upd", b"", self.suite.hash_len());
        let refreshed = Self::new(self.suite, next_secret)?;
        *self = refreshed;
        Ok(())
    }

    fn next_nonce(&mut self) -> Nonce {
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq = self.seq.wrapping_add(1);
        Nonce::assume_unique_for_key(nonce)
    }

    fn seal_record(&mut self, content_type: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
        let ct_len = payload.len() + 1 + 16;
        let header = [
            CT_APPLICATION_DATA,
            0x03,
            0x03,
            ((ct_len >> 8) & 0xff) as u8,
            (ct_len & 0xff) as u8,
        ];
        let mut in_out = Vec::with_capacity(ct_len);
        in_out.extend_from_slice(payload);
        in_out.push(content_type);
        let nonce = self.next_nonce();
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(header), &mut in_out)
            .map_err(|_| "TLS 1.3 AEAD seal failed".to_string())?;
        let mut out = Vec::with_capacity(TLS_RECORD_HEADER_LEN + in_out.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    fn open_record(&mut self, header: &[u8; 5], ciphertext: &mut [u8]) -> Result<(u8, Vec<u8>), String> {
        let nonce = self.next_nonce();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(*header), ciphertext)
            .map_err(|_| "TLS 1.3 AEAD decryption failed".to_string())?;
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err("TLS 1.3 decrypted record missing content type".into());
        }
        let ct = plain[end - 1];
        Ok((ct, plain[..end - 1].to_vec()))
    }
}

// ---------------------------------------------------------------------------
// 4. REALITY ClientHello Builder & ServerHello Parser
// ---------------------------------------------------------------------------

fn push_ext(exts: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    exts.extend_from_slice(&ext_type.to_be_bytes());
    exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
    exts.extend_from_slice(body);
}

fn unix_secs_u32() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;

enum ServerKeyShare {
    X25519([u8; 32]),
    X25519MlKem768 {
        ct: [u8; crate::mlkem768::CT_LEN],
        x25519_pub: [u8; 32],
    },
}

/// Build an XTLS/REALITY Chrome-like TLS 1.3 ClientHello with hybrid PQ
/// `X25519MLKEM768` (`0x11ec`) + `X25519` (`0x001d`) key shares and
/// AES-256-GCM-sealed SessionID.
/// Returns `(tls_record_bytes, client_hello_hs_bytes, auth_key, client_priv, mlkem_dk)`.
pub(crate) fn build_reality_client_hello(
    sni: &str,
    alpn_list: &[String],
    server_pbk: &[u8; 32],
    short_id: &[u8],
    timestamp_override: Option<u32>,
) -> Result<
    (
        Vec<u8>,
        Vec<u8>,
        [u8; 32],
        [u8; 32],
        [u8; crate::mlkem768::DK_LEN],
    ),
    String,
> {
    if short_id.len() > 8 {
        return Err("REALITY short_id exceeds 8 bytes".into());
    }
    let mut client_random = [0u8; 32];
    fill_random_bytes(&mut client_random).map_err(|e| e.to_string())?;
    let mut client_priv = [0u8; 32];
    fill_random_bytes(&mut client_priv).map_err(|e| e.to_string())?;
    let ephem_pub = x25519_public_key(&client_priv);
    let (mlkem_ek, mlkem_dk) = crate::mlkem768::keygen()?;

    let mut shared = x25519(&client_priv, server_pbk);
    let mut prk = hkdf_extract(hmac::HMAC_SHA256, &client_random[0..20], &shared);
    let auth_key_vec = hkdf_expand(hmac::HMAC_SHA256, &prk, b"REALITY", 32);
    let mut auth_key = [0u8; 32];
    auth_key.copy_from_slice(&auth_key_vec);
    zeroize_slice(&mut shared);
    zeroize_slice(&mut prk);

    let mut exts = Vec::with_capacity(512);
    // GREASE
    push_ext(&mut exts, 0x1a1a, &[]);
    // server_name (DNS only per RFC 6066)
    if !sni.is_empty() && sni.parse::<std::net::IpAddr>().is_err() {
        let mut sni_body = Vec::with_capacity(5 + sni.len());
        let list_len = (3 + sni.len()) as u16;
        sni_body.extend_from_slice(&list_len.to_be_bytes());
        sni_body.push(0x00); // host_name
        sni_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_body.extend_from_slice(sni.as_bytes());
        push_ext(&mut exts, 0x0000, &sni_body);
    }
    // extended_master_secret
    push_ext(&mut exts, 0x0017, &[]);
    // renegotiation_info
    push_ext(&mut exts, 0xff01, &[0x00]);
    // supported_groups (GREASE, X25519MLKEM768, x25519, secp256r1)
    push_ext(
        &mut exts,
        0x000a,
        &[0x00, 0x08, 0x2a, 0x2a, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17],
    );
    // ec_point_formats
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);
    // session_ticket
    push_ext(&mut exts, 0x0023, &[]);
    // ALPN
    if !alpn_list.is_empty() {
        let mut inner = Vec::new();
        for p in alpn_list {
            inner.push(p.len() as u8);
            inner.extend_from_slice(p.as_bytes());
        }
        let mut alpn_body = Vec::with_capacity(2 + inner.len());
        alpn_body.extend_from_slice(&(inner.len() as u16).to_be_bytes());
        alpn_body.extend_from_slice(&inner);
        push_ext(&mut exts, 0x0010, &alpn_body);
    }
    // status_request (OCSP)
    push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);
    // signature_algorithms
    push_ext(
        &mut exts,
        0x000d,
        &[
            0x00, 0x10, // 16 bytes
            0x08, 0x07, // ed25519
            0x04, 0x03, // ecdsa_secp256r1_sha256
            0x08, 0x04, // rsa_pss_rsae_sha256
            0x05, 0x03, // ecdsa_secp384r1_sha384
            0x08, 0x05, // rsa_pss_rsae_sha384
            0x08, 0x06, // rsa_pss_rsae_sha512
            0x04, 0x01, // rsa_pkcs1_sha256
            0x05, 0x01, // rsa_pkcs1_sha384
        ],
    );
    // signed_certificate_timestamp
    push_ext(&mut exts, 0x0012, &[]);
    // key_share (GREASE + X25519MLKEM768 + X25519) — Xray 26+ & sing-box 1.14+
    // strictly require X25519MLKEM768 before optional X25519.
    let pq_len = crate::mlkem768::EK_LEN + 32; // 1216 bytes
    let shares_len = 5 + (4 + pq_len) + (4 + 32);
    let mut ks = Vec::with_capacity(2 + shares_len);
    ks.extend_from_slice(&(shares_len as u16).to_be_bytes());
    ks.extend_from_slice(&[0x2a, 0x2a, 0x00, 0x01, 0x00]);
    ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    ks.extend_from_slice(&(pq_len as u16).to_be_bytes());
    ks.extend_from_slice(&mlkem_ek);
    ks.extend_from_slice(&ephem_pub);
    ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(&ephem_pub);
    push_ext(&mut exts, 0x0033, &ks);
    // psk_key_exchange_modes (psk_dhe_ke)
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);
    // supported_versions (GREASE + TLS 1.3)
    push_ext(&mut exts, 0x002b, &[0x04, 0x4a, 0x4a, 0x03, 0x04]);
    // trailing GREASE
    push_ext(&mut exts, 0x5a5a, &[0x00]);

    // Assemble body with 32-byte zeroed session_id first (for AAD & padding length calculation)
    let base_body_len = 2 + 32 + 1 + 32 + 2 + 8 + 2 + 2 + exts.len();
    // 4-byte handshake header + body; pad total handshake message to >= 512 bytes
    if 4 + base_body_len < 512 {
        let deficit = 512 - (4 + base_body_len);
        let pad_len = deficit.saturating_sub(4);
        let pad = vec![0u8; pad_len];
        push_ext(&mut exts, 0x0015, &pad);
    }

    let mut hs_body = Vec::with_capacity(base_body_len + 64);
    hs_body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    hs_body.extend_from_slice(&client_random);
    hs_body.push(32); // session_id len
    hs_body.extend_from_slice(&[0u8; 32]); // zeroed session_id placeholder
    // cipher_suites (GREASE + 1.3 suites)
    hs_body.extend_from_slice(&8u16.to_be_bytes());
    hs_body.extend_from_slice(&[0x0a, 0x0a]);
    hs_body.extend_from_slice(&CS_AES_128_GCM_SHA256.to_be_bytes());
    hs_body.extend_from_slice(&CS_AES_256_GCM_SHA384.to_be_bytes());
    hs_body.extend_from_slice(&CS_CHACHA20_POLY1305_SHA256.to_be_bytes());
    // compression_methods
    hs_body.extend_from_slice(&[0x01, 0x00]);
    // extensions
    hs_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    hs_body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + hs_body.len());
    hs.push(HT_CLIENT_HELLO);
    let hl = hs_body.len();
    hs.push(((hl >> 16) & 0xff) as u8);
    hs.push(((hl >> 8) & 0xff) as u8);
    hs.push((hl & 0xff) as u8);
    hs.extend_from_slice(&hs_body);

    // Seal REALITY payload into session_id using zeroed-session_id ClientHello as AAD
    let ts = timestamp_override.unwrap_or_else(unix_secs_u32);
    let mut pt = [0u8; 16];
    pt[0] = 1; // Xray-core v1.8.24 compatible version marker
    pt[1] = 8;
    pt[2] = 24;
    pt[3] = 0;
    pt[4..8].copy_from_slice(&ts.to_be_bytes());
    pt[8..8 + short_id.len()].copy_from_slice(short_id);

    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&client_random[20..32]);
    let unbound = UnboundKey::new(&AES_256_GCM, &auth_key)
        .map_err(|_| "REALITY AES-256-GCM key error".to_string())?;
    let aead = LessSafeKey::new(unbound);
    let mut sealed = pt.to_vec();
    aead.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(hs.as_slice()),
        &mut sealed,
    )
    .map_err(|_| "REALITY session_id seal failed".to_string())?;
    debug_assert_eq!(sealed.len(), 32);
    // Offset in `hs`: 4 (hs header) + 2 (version) + 32 (random) + 1 (sid len) = 39
    hs[39..71].copy_from_slice(&sealed);

    let mut rec = Vec::with_capacity(TLS_RECORD_HEADER_LEN + hs.len());
    rec.push(CT_HANDSHAKE);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);

    Ok((rec, hs, auth_key, client_priv, mlkem_dk))
}

fn parse_server_hello(hs_body: &[u8]) -> Result<(CipherSuite, ServerKeyShare), String> {
    if hs_body.len() < 35 {
        return Err("ServerHello too short".into());
    }
    let mut pos = 2 + 32; // legacy_version + random
    let sid_len = usize::from(hs_body[pos]);
    pos += 1;
    if pos + sid_len + 3 > hs_body.len() {
        return Err("ServerHello truncated at session_id/cipher".into());
    }
    pos += sid_len;
    let cs_u16 = u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]);
    pos += 2;
    let suite = CipherSuite::from_u16(cs_u16)
        .ok_or_else(|| format!("unsupported TLS 1.3 cipher suite: 0x{cs_u16:04x}"))?;
    let comp = hs_body[pos];
    pos += 1;
    if comp != 0 {
        return Err("ServerHello non-zero compression method".into());
    }
    if pos + 2 > hs_body.len() {
        return Err("ServerHello missing extensions".into());
    }
    let exts_len = usize::from(u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]));
    pos += 2;
    let exts_end = pos + exts_len;
    if exts_end > hs_body.len() {
        return Err("ServerHello extensions truncated".into());
    }

    let mut tls13_ok = false;
    let mut server_share: Option<ServerKeyShare> = None;

    while pos + 4 <= exts_end {
        let etype = u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]);
        let elen = usize::from(u16::from_be_bytes([hs_body[pos + 2], hs_body[pos + 3]]));
        pos += 4;
        if pos + elen > exts_end {
            return Err("ServerHello extension body truncated".into());
        }
        let body = &hs_body[pos..pos + elen];
        pos += elen;

        match etype {
            0x002b => {
                // supported_versions
                if body == [0x03, 0x04] {
                    tls13_ok = true;
                } else {
                    return Err("server did not negotiate TLS 1.3".into());
                }
            }
            0x0033 => {
                // key_share: accept X25519 (32B) or hybrid PQ X25519MLKEM768 (1088B ct + 32B pub)
                if body.len() < 4 {
                    return Err("ServerHello key_share truncated".into());
                }
                let group = u16::from_be_bytes([body[0], body[1]]);
                let klen = usize::from(u16::from_be_bytes([body[2], body[3]]));
                if body.len() != 4 + klen {
                    return Err("ServerHello key_share length mismatch".into());
                }
                match group {
                    GROUP_X25519 if klen == 32 => {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&body[4..36]);
                        server_share = Some(ServerKeyShare::X25519(pk));
                    }
                    GROUP_X25519_MLKEM768 if klen == crate::mlkem768::CT_LEN + 32 => {
                        let mut ct = [0u8; crate::mlkem768::CT_LEN];
                        ct.copy_from_slice(&body[4..4 + crate::mlkem768::CT_LEN]);
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&body[4 + crate::mlkem768::CT_LEN..]);
                        server_share = Some(ServerKeyShare::X25519MlKem768 { ct, x25519_pub: pk });
                    }
                    _ => {
                        return Err(format!("unexpected ServerHello key_share group=0x{group:04x} len={klen}"));
                    }
                }
            }
            _ => {}
        }
    }

    if !tls13_ok {
        return Err("ServerHello missing TLS 1.3 supported_versions".into());
    }
    let share = server_share.ok_or_else(|| "ServerHello missing supported key_share".to_string())?;
    Ok((suite, share))
}

// ---------------------------------------------------------------------------
// 5. Minimal Strict DER Parser for REALITY Leaf Ed25519 Certificate Verification
// ---------------------------------------------------------------------------

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated DER TLV".into());
    }
    let tag = input[0];
    let b1 = input[1];
    let (len, hdr_len) = if (b1 & 0x80) == 0 {
        (usize::from(b1), 2)
    } else {
        let count = usize::from(b1 & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err("invalid DER length encoding".into());
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | usize::from(input[2 + i]);
        }
        (len, 2 + count)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_string())?;
    if end > input.len() {
        return Err("DER value truncated".into());
    }
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

/// Extract `(ed25519_pubkey[32], cert_signature[64])` from a leaf DER X.509 certificate.
fn extract_leaf_ed25519_and_sig(cert_der: &[u8]) -> Result<([u8; 32], [u8; 64]), String> {
    let (outer_tag, outer_val, trailing) = read_der_tlv(cert_der)?;
    if outer_tag != 0x30 || !trailing.is_empty() {
        return Err("leaf certificate is not a valid DER SEQUENCE".into());
    }
    let (tbs_tag, tbs_val, rest) = read_der_tlv(outer_val)?;
    if tbs_tag != 0x30 {
        return Err("missing TBSCertificate SEQUENCE".into());
    }
    let (sig_alg_tag, _sig_alg_val, rest) = read_der_tlv(rest)?;
    if sig_alg_tag != 0x30 {
        return Err("missing certificate signatureAlgorithm SEQUENCE".into());
    }
    let (sig_tag, sig_bits, rest) = read_der_tlv(rest)?;
    if sig_tag != 0x03 || !rest.is_empty() || sig_bits.len() != 65 || sig_bits[0] != 0 {
        return Err("REALITY leaf certificate signature must be a 64-byte Ed25519 BIT STRING".into());
    }
    let mut cert_sig = [0u8; 64];
    cert_sig.copy_from_slice(&sig_bits[1..65]);

    // Walk TBSCertificate fields to reach SubjectPublicKeyInfo
    let mut p = tbs_val;
    // Optional [0] EXPLICIT version
    if !p.is_empty() && p[0] == 0xa0 {
        let (_, _, next) = read_der_tlv(p)?;
        p = next;
    }
    // Skip serial, signature, issuer, validity, subject (5 TLVs)
    for _ in 0..5 {
        let (_, _, next) = read_der_tlv(p)?;
        p = next;
    }
    let (spki_tag, spki_val, _) = read_der_tlv(p)?;
    if spki_tag != 0x30 {
        return Err("missing SubjectPublicKeyInfo SEQUENCE".into());
    }
    let (alg_tag, alg_val, spki_rest) = read_der_tlv(spki_val)?;
    if alg_tag != 0x30 {
        return Err("invalid SPKI algorithm SEQUENCE".into());
    }
    let (oid_tag, oid_val, _) = read_der_tlv(alg_val)?;
    if oid_tag != 0x06 || oid_val != ED25519_OID {
        return Err("REALITY leaf certificate must use Ed25519 public key".into());
    }
    let (pk_tag, pk_bits, pk_rest) = read_der_tlv(spki_rest)?;
    if pk_tag != 0x03 || !pk_rest.is_empty() || pk_bits.len() != 33 || pk_bits[0] != 0 {
        return Err("invalid Ed25519 SubjectPublicKey BIT STRING".into());
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&pk_bits[1..33]);
    Ok((pubkey, cert_sig))
}

fn parse_certificate_msg_leaf(body: &[u8]) -> Result<&[u8], String> {
    if body.len() < 4 {
        return Err("Certificate message too short".into());
    }
    let ctx_len = usize::from(body[0]);
    let mut pos = 1 + ctx_len;
    if pos + 3 > body.len() {
        return Err("Certificate list truncated".into());
    }
    let list_len = (usize::from(body[pos]) << 16)
        | (usize::from(body[pos + 1]) << 8)
        | usize::from(body[pos + 2]);
    pos += 3;
    if pos + list_len > body.len() || list_len < 3 {
        return Err("Certificate list length invalid".into());
    }
    let cert_len = (usize::from(body[pos]) << 16)
        | (usize::from(body[pos + 1]) << 8)
        | usize::from(body[pos + 2]);
    pos += 3;
    if pos + cert_len > body.len() {
        return Err("Leaf certificate DER truncated".into());
    }
    Ok(&body[pos..pos + cert_len])
}

fn verify_reality_cert_and_cv(
    auth_key: &[u8; 32],
    leaf_der: &[u8],
    cv_body: &[u8],
    transcript_before_cv: &[u8],
) -> Result<(), String> {
    let (ed25519_pub, cert_sig) = extract_leaf_ed25519_and_sig(leaf_der)?;
    let mac_key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    let expected_sig = hmac::sign(&mac_key, &ed25519_pub);
    if !ct_eq(&cert_sig, expected_sig.as_ref()) {
        return Err("REALITY server certificate HMAC mismatch (decoy fallback or MITM)".into());
    }

    if cv_body.len() < 4 {
        return Err("CertificateVerify too short".into());
    }
    let scheme = u16::from_be_bytes([cv_body[0], cv_body[1]]);
    let sig_len = usize::from(u16::from_be_bytes([cv_body[2], cv_body[3]]));
    if scheme != 0x0807 || sig_len != 64 || cv_body.len() != 4 + sig_len {
        return Err("REALITY CertificateVerify must be Ed25519 (0x0807)".into());
    }
    let mut signed_msg = Vec::with_capacity(64 + 34 + transcript_before_cv.len());
    signed_msg.extend_from_slice(&[0x20u8; 64]);
    signed_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    signed_msg.extend_from_slice(transcript_before_cv);

    UnparsedPublicKey::new(&ED25519, &ed25519_pub)
        .verify(&signed_msg, &cv_body[4..])
        .map_err(|_| "REALITY CertificateVerify Ed25519 signature invalid".to_string())
}

// ---------------------------------------------------------------------------
// 6. TLS 1.3 Handshake Runner & RealityTlsStream<S>
// ---------------------------------------------------------------------------

async fn read_tls_record<S: AsyncRead + Unpin>(
    io: &mut S,
) -> Result<([u8; 5], Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    io.read_exact(&mut hdr)
        .await
        .map_err(|e| format!("TLS record header read failed: {e}"))?;
    let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    if len > TLS_MAX_CIPHERTEXT_LEN {
        return Err("TLS record exceeded maximum ciphertext size".into());
    }
    let mut body = vec![0u8; len];
    io.read_exact(&mut body)
        .await
        .map_err(|e| format!("TLS record body read failed: {e}"))?;
    Ok((hdr, body))
}

struct HandshakeReader<'a, S> {
    io: &'a mut S,
    cipher: TrafficCipher,
    hs_buf: Vec<u8>,
}

impl<'a, S: AsyncRead + Unpin> HandshakeReader<'a, S> {
    async fn next_msg(&mut self) -> Result<(u8, Vec<u8>, Vec<u8>), String> {
        loop {
            if self.hs_buf.len() >= 4 {
                let ht = self.hs_buf[0];
                let len = (usize::from(self.hs_buf[1]) << 16)
                    | (usize::from(self.hs_buf[2]) << 8)
                    | usize::from(self.hs_buf[3]);
                if len > TLS_MAX_HANDSHAKE_MSG_LEN {
                    return Err("TLS handshake message too large".into());
                }
                let total = 4 + len;
                if self.hs_buf.len() >= total {
                    let full: Vec<u8> = self.hs_buf.drain(..total).collect();
                    let body = full[4..].to_vec();
                    return Ok((ht, body, full));
                }
            }
            let (hdr, mut ct) = read_tls_record(self.io).await?;
            if hdr[0] == CT_CHANGE_CIPHER_SPEC {
                continue;
            }
            if hdr[0] == CT_ALERT {
                return Err("server sent plaintext alert during REALITY handshake".into());
            }
            if hdr[0] != CT_APPLICATION_DATA {
                return Err(format!("unexpected TLS record type {} during handshake", hdr[0]));
            }
            let (inner_ct, plain) = self.cipher.open_record(&hdr, &mut ct)?;
            match inner_ct {
                CT_HANDSHAKE => self.hs_buf.extend_from_slice(&plain),
                CT_ALERT => return Err("server sent encrypted alert during REALITY handshake".into()),
                _ => return Err("unexpected inner TLS content type during handshake".into()),
            }
        }
    }
}

/// Complete an XTLS/REALITY TLS 1.3 handshake over an already-connected stream `io`.
pub async fn reality_connect<S>(
    mut io: S,
    sni: &str,
    alpn_list: &[String],
    config: &RealityConfig,
    deadline: Instant,
) -> Result<RealityTlsStream<S>, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let server_pbk = config.decode_public_key()?;
    let short_id = config.decode_short_id()?;
    let (ch_record, ch_hs, mut auth_key, mut client_priv, mut mlkem_dk) =
        build_reality_client_hello(sni, alpn_list, &server_pbk, &short_id, None)?;

    let rem = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_millis(1));

    let res = tokio::time::timeout(rem, async {
        io.write_all(&ch_record)
            .await
            .map_err(|e| format!("failed to send REALITY ClientHello: {e}"))?;
        io.flush()
            .await
            .map_err(|e| format!("failed to flush REALITY ClientHello: {e}"))?;

        // Read ServerHello (allow leading dummy CCS)
        let mut sh_buf = Vec::new();
        let sh_hs = loop {
            if sh_buf.len() >= 4 {
                let len = (usize::from(sh_buf[1]) << 16)
                    | (usize::from(sh_buf[2]) << 8)
                    | usize::from(sh_buf[3]);
                if sh_buf.len() >= 4 + len {
                    break sh_buf.drain(..4 + len).collect::<Vec<u8>>();
                }
            }
            let (hdr, body) = read_tls_record(&mut io).await?;
            if hdr[0] == CT_CHANGE_CIPHER_SPEC {
                continue;
            }
            if hdr[0] == CT_ALERT {
                return Err("server rejected REALITY ClientHello with alert".into());
            }
            if hdr[0] != CT_HANDSHAKE {
                return Err("expected TLS ServerHello record".into());
            }
            sh_buf.extend_from_slice(&body);
        };
        if sh_hs[0] != HT_SERVER_HELLO {
            return Err("expected ServerHello handshake message".into());
        }
        let (suite, server_share) = parse_server_hello(&sh_hs[4..])?;

        let mut transcript = Transcript::new(suite);
        transcript.update(&ch_hs);
        transcript.update(&sh_hs);
        let h_ch_sh = transcript.hash();

        let mut shared_hs = match server_share {
            ServerKeyShare::X25519(server_pub) => x25519(&client_priv, &server_pub).to_vec(),
            ServerKeyShare::X25519MlKem768 { ct, x25519_pub } => {
                let mut mlkem_ss = crate::mlkem768::decaps(&mlkem_dk, &ct);
                let mut x_ss = x25519(&client_priv, &x25519_pub);
                let mut combined = Vec::with_capacity(64);
                combined.extend_from_slice(&mlkem_ss);
                combined.extend_from_slice(&x_ss);
                zeroize_slice(&mut mlkem_ss);
                zeroize_slice(&mut x_ss);
                combined
            }
        };
        zeroize_slice(&mut client_priv);
        zeroize_slice(&mut mlkem_dk);

        let zeros = vec![0u8; suite.hash_len()];
        let early_secret = hkdf_extract(suite.hmac_alg(), &zeros, &zeros);
        let derived1 = derive_secret(suite, &early_secret, b"derived", &transcript.empty_hash());
        let mut handshake_secret = hkdf_extract(suite.hmac_alg(), &derived1, &shared_hs);
        zeroize_slice(&mut shared_hs);

        let client_hs_secret = derive_secret(suite, &handshake_secret, b"c hs traffic", &h_ch_sh);
        let server_hs_secret = derive_secret(suite, &handshake_secret, b"s hs traffic", &h_ch_sh);
        let mut client_hs_cipher = TrafficCipher::new(suite, client_hs_secret.clone())?;
        let server_hs_cipher = TrafficCipher::new(suite, server_hs_secret.clone())?;

        let mut hs_reader = HandshakeReader {
            io: &mut io,
            cipher: server_hs_cipher,
            hs_buf: Vec::new(),
        };

        // 1. EncryptedExtensions
        let (ht, _ee_body, ee_full) = hs_reader.next_msg().await?;
        if ht != HT_ENCRYPTED_EXTENSIONS {
            return Err("expected EncryptedExtensions".into());
        }
        transcript.update(&ee_full);

        // 2. Certificate
        let (ht, cert_body, cert_full) = hs_reader.next_msg().await?;
        if ht != HT_CERTIFICATE {
            return Err("expected Certificate".into());
        }
        let leaf_der = parse_certificate_msg_leaf(&cert_body)?.to_vec();
        transcript.update(&cert_full);
        let h_before_cv = transcript.hash();

        // 3. CertificateVerify — verify REALITY cert HMAC + Ed25519 signature fail-closed!
        let (ht, cv_body, cv_full) = hs_reader.next_msg().await?;
        if ht != HT_CERTIFICATE_VERIFY {
            return Err("expected CertificateVerify".into());
        }
        verify_reality_cert_and_cv(&auth_key, &leaf_der, &cv_body, &h_before_cv)?;
        zeroize_slice(&mut auth_key);
        transcript.update(&cv_full);
        let h_before_sf = transcript.hash();

        // 4. Server Finished
        let (ht, sf_body, sf_full) = hs_reader.next_msg().await?;
        if ht != HT_FINISHED {
            return Err("expected server Finished".into());
        }
        let server_fin_key = hkdf_expand_label(suite, &server_hs_secret, b"finished", b"", suite.hash_len());
        let expected_sf = hmac::sign(&hmac::Key::new(suite.hmac_alg(), &server_fin_key), &h_before_sf);
        if !ct_eq(&sf_body, expected_sf.as_ref()) {
            return Err("TLS 1.3 server Finished MAC mismatch".into());
        }
        transcript.update(&sf_full);
        let h_ch_sf = transcript.hash();

        // 5. Send Client Finished
        let client_fin_key = hkdf_expand_label(suite, &client_hs_secret, b"finished", b"", suite.hash_len());
        let cf_mac = hmac::sign(&hmac::Key::new(suite.hmac_alg(), &client_fin_key), &h_ch_sf);
        let mut cf_hs = Vec::with_capacity(4 + cf_mac.as_ref().len());
        cf_hs.push(HT_FINISHED);
        let cflen = cf_mac.as_ref().len();
        cf_hs.push(((cflen >> 16) & 0xff) as u8);
        cf_hs.push(((cflen >> 8) & 0xff) as u8);
        cf_hs.push((cflen & 0xff) as u8);
        cf_hs.extend_from_slice(cf_mac.as_ref());

        // Dummy ChangeCipherSpec for middlebox compatibility, followed by encrypted Finished
        let leftover_hs = std::mem::take(&mut hs_reader.hs_buf);
        drop(hs_reader);
        let ccs = [CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];
        let cf_record = client_hs_cipher.seal_record(CT_HANDSHAKE, &cf_hs)?;
        io.write_all(&ccs)
            .await
            .map_err(|e| format!("failed to send CCS: {e}"))?;
        io.write_all(&cf_record)
            .await
            .map_err(|e| format!("failed to send client Finished: {e}"))?;
        io.flush()
            .await
            .map_err(|e| format!("failed to flush client Finished: {e}"))?;

        // 6. Derive Application Traffic Secrets
        let derived2 = derive_secret(suite, &handshake_secret, b"derived", &transcript.empty_hash());
        zeroize_slice(&mut handshake_secret);
        let mut master_secret = hkdf_extract(suite.hmac_alg(), &derived2, &zeros);
        let client_app_secret = derive_secret(suite, &master_secret, b"c ap traffic", &h_ch_sf);
        let server_app_secret = derive_secret(suite, &master_secret, b"s ap traffic", &h_ch_sf);
        zeroize_slice(&mut master_secret);

        let write_cipher = TrafficCipher::new(suite, client_app_secret)?;
        let read_cipher = TrafficCipher::new(suite, server_app_secret)?;

        Ok::<_, String>(RealityTlsStream {
            io,
            read_cipher,
            write_cipher,
            rec_in: Vec::new(),
            rec_in_pos: 0,
            plain_in: Vec::new(),
            plain_in_pos: 0,
            post_hs_buf: leftover_hs,
            pending_out: Vec::new(),
            pending_out_pos: 0,
            pending_out_plain_len: 0,
            pending_ctrl: Vec::new(),
            pending_ctrl_pos: 0,
            eof: false,
        })
    })
    .await
    .map_err(|_| "REALITY TLS 1.3 handshake timed out".to_string())??;

    Ok(res)
}

/// Encrypted TLS 1.3 application stream returned by [`reality_connect`].
pub struct RealityTlsStream<S> {
    io: S,
    read_cipher: TrafficCipher,
    write_cipher: TrafficCipher,
    rec_in: Vec<u8>,
    rec_in_pos: usize,
    plain_in: Vec<u8>,
    plain_in_pos: usize,
    post_hs_buf: Vec<u8>,
    pending_out: Vec<u8>,
    pending_out_pos: usize,
    pending_out_plain_len: usize,
    pending_ctrl: Vec<u8>,
    pending_ctrl_pos: usize,
    eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> RealityTlsStream<S> {
    pub(crate) fn inner_mut(&mut self) -> &mut S {
        &mut self.io
    }

    fn handle_post_handshake(&mut self, data: &[u8]) -> io::Result<()> {
        self.post_hs_buf.extend_from_slice(data);
        while self.post_hs_buf.len() >= 4 {
            let ht = self.post_hs_buf[0];
            let len = (usize::from(self.post_hs_buf[1]) << 16)
                | (usize::from(self.post_hs_buf[2]) << 8)
                | usize::from(self.post_hs_buf[3]);
            if len > TLS_MAX_HANDSHAKE_MSG_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized TLS 1.3 post-handshake message",
                ));
            }
            if self.post_hs_buf.len() < 4 + len {
                break;
            }
            let msg: Vec<u8> = self.post_hs_buf.drain(..4 + len).collect();
            match ht {
                HT_NEW_SESSION_TICKET => {
                    // Safely ignore session tickets
                }
                HT_KEY_UPDATE => {
                    if msg.len() != 5 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed TLS 1.3 KeyUpdate",
                        ));
                    }
                    let req = msg[4];
                    self.read_cipher
                        .update_key()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    if req == 1 {
                        let resp = self
                            .write_cipher
                            .seal_record(CT_HANDSHAKE, &[HT_KEY_UPDATE, 0, 0, 1, 0])
                            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                        self.pending_ctrl.extend_from_slice(&resp);
                        self.write_cipher
                            .update_key()
                            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                    } else if req != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid TLS 1.3 KeyUpdate request byte",
                        ));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn poll_flush_ctrl(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_ctrl_pos < self.pending_ctrl.len() {
            match Pin::new(&mut self.io)
                .poll_write(cx, &self.pending_ctrl[self.pending_ctrl_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on TLS control record",
                    )));
                }
                Poll::Ready(Ok(n)) => self.pending_ctrl_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending_ctrl.clear();
        self.pending_ctrl_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_out_pos < self.pending_out.len() {
            match Pin::new(&mut self.io)
                .poll_write(cx, &self.pending_out[self.pending_out_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on TLS record",
                    )));
                }
                Poll::Ready(Ok(n)) => self.pending_out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending_out.clear();
        self.pending_out_pos = 0;
        self.pending_out_plain_len = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityTlsStream<S> {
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

            // Read 5-byte TLS record header first
            while this.rec_in_pos < TLS_RECORD_HEADER_LEN {
                if this.rec_in.len() < TLS_RECORD_HEADER_LEN {
                    this.rec_in.resize(TLS_RECORD_HEADER_LEN, 0);
                }
                let mut tmp = ReadBuf::new(&mut this.rec_in[this.rec_in_pos..TLS_RECORD_HEADER_LEN]);
                match Pin::new(&mut this.io).poll_read(cx, &mut tmp) {
                    Poll::Ready(Ok(())) => {
                        let filled = tmp.filled().len();
                        if filled == 0 {
                            if this.rec_in_pos == 0 {
                                this.eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated TLS 1.3 record header",
                            )));
                        }
                        this.rec_in_pos += filled;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            let ct_len = usize::from(u16::from_be_bytes([this.rec_in[3], this.rec_in[4]]));
            if ct_len > TLS_MAX_CIPHERTEXT_LEN {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.3 record exceeds maximum ciphertext length",
                )));
            }
            let total = TLS_RECORD_HEADER_LEN + ct_len;
            if this.rec_in.len() < total {
                this.rec_in.resize(total, 0);
            }
            while this.rec_in_pos < total {
                let mut tmp = ReadBuf::new(&mut this.rec_in[this.rec_in_pos..total]);
                match Pin::new(&mut this.io).poll_read(cx, &mut tmp) {
                    Poll::Ready(Ok(())) => {
                        let filled = tmp.filled().len();
                        if filled == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated TLS 1.3 record body",
                            )));
                        }
                        this.rec_in_pos += filled;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            let mut hdr = [0u8; 5];
            hdr.copy_from_slice(&this.rec_in[..5]);
            let body = &mut this.rec_in[5..total];
            let rec_type = hdr[0];

            if rec_type == CT_CHANGE_CIPHER_SPEC {
                this.rec_in_pos = 0;
                continue;
            }
            if rec_type == CT_ALERT {
                if body.len() >= 2 && body[1] == 0 {
                    this.eof = true;
                    this.rec_in_pos = 0;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "TLS 1.3 peer alert",
                )));
            }
            if rec_type != CT_APPLICATION_DATA {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected TLS 1.3 record type",
                )));
            }

            let (inner_ct, plain) = this
                .read_cipher
                .open_record(&hdr, body)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            this.rec_in_pos = 0;

            match inner_ct {
                CT_APPLICATION_DATA => {
                    if !plain.is_empty() {
                        this.plain_in = plain;
                        this.plain_in_pos = 0;
                    }
                }
                CT_HANDSHAKE => {
                    this.handle_post_handshake(&plain)?;
                }
                CT_ALERT => {
                    if plain.len() >= 2 && plain[1] == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "TLS 1.3 encrypted alert",
                    )));
                }
                _ => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid TLS 1.3 inner content type",
                    )));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RealityTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.pending_ctrl.is_empty() {
            match this.poll_flush_ctrl(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !this.pending_out.is_empty() {
            let written_plain = this.pending_out_plain_len;
            return match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(written_plain)),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            };
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(TLS_MAX_PLAINTEXT_LEN);
        let record = this
            .write_cipher
            .seal_record(CT_APPLICATION_DATA, &buf[..n])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        this.pending_out = record;
        this.pending_out_pos = 0;
        this.pending_out_plain_len = n;
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pending_ctrl.is_empty() {
            match this.poll_flush_ctrl(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        if !this.pending_out.is_empty() {
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pending_ctrl.is_empty() {
            match this.poll_flush_ctrl(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        if !this.pending_out.is_empty() {
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        if this.pending_out.is_empty() {
            if let Ok(alert) = this.write_cipher.seal_record(CT_ALERT, &[1, 0]) {
                this.pending_ctrl = alert;
                this.pending_ctrl_pos = 0;
                let _ = this.poll_flush_ctrl(cx);
            }
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// 7. Unit Tests (RFC 7748 + In-Process Xray REALITY Mock Server)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn x25519_matches_rfc7748_and_ring() {
        // RFC 7748 §6.1 test vector
        let alice_priv = decode_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .unwrap();
        let bob_pub = decode_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
            .unwrap();
        let expected_shared = decode_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
            .unwrap();

        let mut ap = [0u8; 32];
        ap.copy_from_slice(&alice_priv);
        let mut bp = [0u8; 32];
        bp.copy_from_slice(&bob_pub);
        assert_eq!(x25519(&ap, &bp).as_slice(), expected_shared.as_slice());

        // Cross-check DH commutativity with ring's X25519
        let rng = ring::rand::SystemRandom::new();
        let ring_priv = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::X25519, &rng)
            .unwrap();
        let ring_pub: [u8; 32] = ring_priv.compute_public_key().unwrap().as_ref().try_into().unwrap();
        let my_pub = x25519_public_key(&ap);
        let shared_ours = x25519(&ap, &ring_pub);
        let shared_ring = ring::agreement::agree_ephemeral(
            ring_priv,
            &ring::agreement::UnparsedPublicKey::new(&ring::agreement::X25519, my_pub),
            |k| k.to_vec(),
        )
        .unwrap();
        assert_eq!(shared_ours.as_slice(), shared_ring.as_slice());
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let l = content.len();
        if l < 128 {
            out.push(l as u8);
        } else if l < 256 {
            out.push(0x81);
            out.push(l as u8);
        } else {
            out.push(0x82);
            out.push((l >> 8) as u8);
            out.push((l & 0xff) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn build_minimal_ed25519_cert(ed_pub: &[u8], sig: &[u8]) -> Vec<u8> {
        let alg = der_tlv(0x30, &der_tlv(0x06, ED25519_OID));
        let mut spki_inner = alg.clone();
        let mut pk_bits = vec![0x00];
        pk_bits.extend_from_slice(ed_pub);
        spki_inner.extend_from_slice(&der_tlv(0x03, &pk_bits));
        let spki = der_tlv(0x30, &spki_inner);

        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&der_tlv(0x02, &[0x01])); // serial
        tbs_inner.extend_from_slice(&alg); // sig alg
        tbs_inner.extend_from_slice(&der_tlv(0x30, &[])); // issuer
        tbs_inner.extend_from_slice(&der_tlv(0x30, &[])); // validity
        tbs_inner.extend_from_slice(&der_tlv(0x30, &[])); // subject
        tbs_inner.extend_from_slice(&spki);
        let tbs = der_tlv(0x30, &tbs_inner);

        let mut cert_inner = tbs;
        cert_inner.extend_from_slice(&alg);
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(sig);
        cert_inner.extend_from_slice(&der_tlv(0x03, &sig_bits));
        der_tlv(0x30, &cert_inner)
    }

    async fn run_mock_reality_server<S: AsyncRead + AsyncWrite + Unpin>(
        mut io: S,
        server_priv: [u8; 32],
        expected_short_id: Vec<u8>,
        suite_u16: u16,
        decoy_cert: bool,
    ) -> Result<(), String> {
        let suite = CipherSuite::from_u16(suite_u16).unwrap();
        let (_hdr, body) = read_tls_record(&mut io).await?;
        let ch_hs = body;
        assert_eq!(ch_hs[0], HT_CLIENT_HELLO);
        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&ch_hs[6..38]);
        let mut sealed_sid = [0u8; 32];
        sealed_sid.copy_from_slice(&ch_hs[39..71]);

        // Extract X25519 client public key from ClientHello key_share extension
        let mut pos = 71;
        let cs_len = usize::from(u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]));
        pos += 2 + cs_len;
        let comp_len = usize::from(ch_hs[pos]);
        pos += 1 + comp_len;
        let exts_len = usize::from(u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]));
        pos += 2;
        let exts_end = pos + exts_len;
        let mut client_pub = None;
        while pos + 4 <= exts_end {
            let etype = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]);
            let elen = usize::from(u16::from_be_bytes([ch_hs[pos + 2], ch_hs[pos + 3]]));
            pos += 4;
            if etype == 0x0033 {
                let mut kp = pos + 2;
                while kp + 4 <= pos + elen {
                    let g = u16::from_be_bytes([ch_hs[kp], ch_hs[kp + 1]]);
                    let kl = usize::from(u16::from_be_bytes([ch_hs[kp + 2], ch_hs[kp + 3]]));
                    kp += 4;
                    if g == 0x001d && kl == 32 {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&ch_hs[kp..kp + 32]);
                        client_pub = Some(pk);
                    }
                    kp += kl;
                }
            }
            pos += elen;
        }
        let client_pub = client_pub.unwrap();

        // Compute REALITY auth_key & decrypt session_id
        let shared = x25519(&server_priv, &client_pub);
        let prk = hkdf_extract(hmac::HMAC_SHA256, &client_random[0..20], &shared);
        let auth_key_vec = hkdf_expand(hmac::HMAC_SHA256, &prk, b"REALITY", 32);
        let mut auth_key = [0u8; 32];
        auth_key.copy_from_slice(&auth_key_vec);

        let mut aad = ch_hs.clone();
        aad[39..71].fill(0);
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&client_random[20..32]);
        let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &auth_key).unwrap());
        let mut sid_valid = false;
        let mut sid_buf = sealed_sid.to_vec();
        if let Ok(pt) = aead.open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad.as_slice()),
            &mut sid_buf,
        ) {
            let mut want = [0u8; 8];
            want[..expected_short_id.len()].copy_from_slice(&expected_short_id);
            if pt.len() == 16 && pt[8..16] == want {
                sid_valid = true;
            }
        }
        let emit_decoy = decoy_cert || !sid_valid;

        // ServerHello
        let mut sh_priv = [0u8; 32];
        fill_random_bytes(&mut sh_priv).unwrap();
        let sh_pub = x25519_public_key(&sh_priv);
        let mut sh_exts = Vec::new();
        push_ext(&mut sh_exts, 0x002b, &[0x03, 0x04]);
        let mut ks = vec![0x00, 0x1d, 0x00, 0x20];
        ks.extend_from_slice(&sh_pub);
        push_ext(&mut sh_exts, 0x0033, &ks);

        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&[0x03, 0x03]);
        sh_body.extend_from_slice(&[0x42u8; 32]);
        sh_body.push(32);
        sh_body.extend_from_slice(&sealed_sid);
        sh_body.extend_from_slice(&suite_u16.to_be_bytes());
        sh_body.push(0x00);
        sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&sh_exts);

        let mut sh_hs = vec![HT_SERVER_HELLO, 0, (sh_body.len() >> 8) as u8, (sh_body.len() & 0xff) as u8];
        sh_hs.extend_from_slice(&sh_body);
        let mut sh_rec = vec![CT_HANDSHAKE, 0x03, 0x03, (sh_hs.len() >> 8) as u8, (sh_hs.len() & 0xff) as u8];
        sh_rec.extend_from_slice(&sh_hs);
        io.write_all(&sh_rec).await.unwrap();

        let mut transcript = Transcript::new(suite);
        transcript.update(&ch_hs);
        transcript.update(&sh_hs);
        let h_ch_sh = transcript.hash();

        let shared_hs = x25519(&sh_priv, &client_pub);
        let zeros = vec![0u8; suite.hash_len()];
        let early = hkdf_extract(suite.hmac_alg(), &zeros, &zeros);
        let d1 = derive_secret(suite, &early, b"derived", &transcript.empty_hash());
        let hs_secret = hkdf_extract(suite.hmac_alg(), &d1, &shared_hs);
        let c_hs_s = derive_secret(suite, &hs_secret, b"c hs traffic", &h_ch_sh);
        let s_hs_s = derive_secret(suite, &hs_secret, b"s hs traffic", &h_ch_sh);
        let mut c_hs = TrafficCipher::new(suite, c_hs_s.clone()).unwrap();
        let mut s_hs = TrafficCipher::new(suite, s_hs_s.clone()).unwrap();

        // EncryptedExtensions
        let ee_hs = vec![HT_ENCRYPTED_EXTENSIONS, 0, 0, 2, 0, 0];
        io.write_all(&s_hs.seal_record(CT_HANDSHAKE, &ee_hs).unwrap()).await.unwrap();
        transcript.update(&ee_hs);

        // Certificate (Ed25519 signed with HMAC-SHA512(auth_key, ed_pub), or decoy random sig)
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let ed_pub = kp.public_key().as_ref();
        let cert_sig = if emit_decoy {
            vec![0xaa; 64]
        } else {
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, &auth_key), ed_pub)
                .as_ref()
                .to_vec()
        };
        let leaf_der = build_minimal_ed25519_cert(ed_pub, &cert_sig);
        let mut cert_body = vec![0x00]; // ctx len
        let list_len = 3 + leaf_der.len() + 2;
        cert_body.extend_from_slice(&[(list_len >> 16) as u8, (list_len >> 8) as u8, (list_len & 0xff) as u8]);
        let cl = leaf_der.len();
        cert_body.extend_from_slice(&[(cl >> 16) as u8, (cl >> 8) as u8, (cl & 0xff) as u8]);
        cert_body.extend_from_slice(&leaf_der);
        cert_body.extend_from_slice(&[0x00, 0x00]); // empty cert extensions
        let mut cert_hs = vec![HT_CERTIFICATE, (cert_body.len() >> 16) as u8, (cert_body.len() >> 8) as u8, (cert_body.len() & 0xff) as u8];
        cert_hs.extend_from_slice(&cert_body);
        io.write_all(&s_hs.seal_record(CT_HANDSHAKE, &cert_hs).unwrap()).await.unwrap();
        transcript.update(&cert_hs);

        // CertificateVerify
        let mut cv_msg = Vec::new();
        cv_msg.extend_from_slice(&[0x20u8; 64]);
        cv_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
        cv_msg.extend_from_slice(&transcript.hash());
        let cv_sig = kp.sign(&cv_msg);
        let mut cv_body = vec![0x08, 0x07, 0x00, 64];
        cv_body.extend_from_slice(cv_sig.as_ref());
        let mut cv_hs = vec![HT_CERTIFICATE_VERIFY, 0, 0, cv_body.len() as u8];
        cv_hs.extend_from_slice(&cv_body);
        io.write_all(&s_hs.seal_record(CT_HANDSHAKE, &cv_hs).unwrap()).await.unwrap();
        transcript.update(&cv_hs);

        // Server Finished
        let sf_key = hkdf_expand_label(suite, &s_hs_s, b"finished", b"", suite.hash_len());
        let sf_mac = hmac::sign(&hmac::Key::new(suite.hmac_alg(), &sf_key), &transcript.hash());
        let mut sf_hs = vec![HT_FINISHED, 0, 0, sf_mac.as_ref().len() as u8];
        sf_hs.extend_from_slice(sf_mac.as_ref());
        io.write_all(&s_hs.seal_record(CT_HANDSHAKE, &sf_hs).unwrap()).await.unwrap();
        transcript.update(&sf_hs);
        let h_ch_sf = transcript.hash();
        io.flush().await.unwrap();

        // Expect CCS + Client Finished (will EOF/err when client rejects decoy!)
        let _ccs = read_tls_record(&mut io).await?;
        let (cf_hdr, mut cf_ct) = read_tls_record(&mut io).await?;
        let (_ct, _cf_plain) = c_hs.open_record(&cf_hdr, &mut cf_ct)?;

        // Derive app keys & echo
        let d2 = derive_secret(suite, &hs_secret, b"derived", &transcript.empty_hash());
        let master = hkdf_extract(suite.hmac_alg(), &d2, &zeros);
        let mut c_app = TrafficCipher::new(suite, derive_secret(suite, &master, b"c ap traffic", &h_ch_sf)).unwrap();
        let mut s_app = TrafficCipher::new(suite, derive_secret(suite, &master, b"s ap traffic", &h_ch_sf)).unwrap();

        let (hdr, mut ct) = read_tls_record(&mut io).await?;
        let (inner_ct, plain) = c_app.open_record(&hdr, &mut ct)?;
        assert_eq!(inner_ct, CT_APPLICATION_DATA);
        io.write_all(&s_app.seal_record(CT_APPLICATION_DATA, &plain).unwrap()).await.unwrap();
        io.flush().await.unwrap();
        Ok(())
    }

    #[tokio::test]
    async fn reality_handshake_all_three_suites_and_fail_closed_cases() {
        let mut server_priv = [0u8; 32];
        fill_random_bytes(&mut server_priv).unwrap();
        let server_pub = x25519_public_key(&server_priv);
        let pbk_b64 = URL_SAFE_NO_PAD.encode(server_pub);
        let cfg = RealityConfig {
            public_key: pbk_b64,
            short_id: "0123abcd".into(),
            fingerprint: Some("chrome".into()),
        };

        // 1. All 3 TLS 1.3 cipher suites succeed & echo cleanly
        for suite in [CS_AES_128_GCM_SHA256, CS_AES_256_GCM_SHA384, CS_CHACHA20_POLY1305_SHA256] {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(run_mock_reality_server(
                s_io,
                server_priv,
                vec![0x01, 0x23, 0xab, 0xcd],
                suite,
                false,
            ));
            let mut stream = reality_connect(
                c_io,
                "www.microsoft.com",
                &["h2".into(), "http/1.1".into()],
                &cfg,
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .expect("reality_connect");
            let msg = b"REALITY TLS 1.3 echo payload";
            stream.write_all(msg).await.unwrap();
            stream.flush().await.unwrap();
            let mut got = vec![0u8; msg.len()];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, msg);
            let _ = srv.await;
        }

        // 2. Wrong public_key fails closed
        let bad_pbk = URL_SAFE_NO_PAD.encode([0x55u8; 32]);
        let bad_pbk_cfg = RealityConfig {
            public_key: bad_pbk,
            short_id: "0123abcd".into(),
            fingerprint: None,
        };
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let _srv = tokio::spawn(run_mock_reality_server(
            s_io,
            server_priv,
            vec![0x01, 0x23, 0xab, 0xcd],
            CS_AES_128_GCM_SHA256,
            false,
        ));
        let err = reality_connect(
            c_io,
            "www.microsoft.com",
            &[],
            &bad_pbk_cfg,
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .err()
        .unwrap();
        assert!(err.contains("HMAC mismatch"), "unexpected err: {err}");

        // 3. Wrong short_id fails closed
        let bad_sid_cfg = RealityConfig {
            public_key: cfg.public_key.clone(),
            short_id: "deadbeef".into(),
            fingerprint: None,
        };
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let _srv = tokio::spawn(run_mock_reality_server(
            s_io,
            server_priv,
            vec![0x01, 0x23, 0xab, 0xcd],
            CS_AES_128_GCM_SHA256,
            false,
        ));
        let err = reality_connect(
            c_io,
            "www.microsoft.com",
            &[],
            &bad_sid_cfg,
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .err()
        .unwrap();
        assert!(err.contains("HMAC mismatch"), "unexpected err: {err}");

        // 4. Decoy website certificate fails closed
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let _srv = tokio::spawn(run_mock_reality_server(
            s_io,
            server_priv,
            vec![0x01, 0x23, 0xab, 0xcd],
            CS_AES_128_GCM_SHA256,
            true,
        ));
        let err = reality_connect(
            c_io,
            "www.microsoft.com",
            &[],
            &cfg,
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .err()
        .unwrap();
        assert!(err.contains("HMAC mismatch"), "unexpected err: {err}");
    }
}

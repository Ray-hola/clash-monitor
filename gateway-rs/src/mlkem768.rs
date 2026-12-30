//! Pure-Rust FIPS 203 ML-KEM-768 + Keccak-f[1600] (SHA3-256/512, SHAKE128/256).
//!
//! Zero external crates, zero `unsafe` code (`#![forbid(unsafe_code)]`).
//! Used by [`crate::reality`] to negotiate TLS 1.3 hybrid post-quantum
//! `X25519MLKEM768` (`0x11ec`) required by Xray-core 26+ and sing-box 1.14+.

#![forbid(unsafe_code)]

use cm_proto::auth::{ct_eq, fill_random_bytes};

pub const EK_LEN: usize = 1184;
pub const DK_LEN: usize = 2400;
pub const CT_LEN: usize = 1088;
pub const SS_LEN: usize = 32;

const N: usize = 256;
const K: usize = 3;
const Q: u16 = 3329;
const Q_U32: u32 = 3329;
const INV_128: u16 = 3303; // 128 * 3303 ≡ 1 (mod 3329)

#[inline]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// 1. Keccak-f[1600] + FIPS 202 (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
// ---------------------------------------------------------------------------

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_ROT: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        // Theta
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        // Rho and Pi
        let mut t = st[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let next = st[j];
            st[j] = t.rotate_left(KECCAK_ROT[i]);
            t = next;
        }
        // Chi
        for j in (0..25).step_by(5) {
            let row = [st[j], st[j + 1], st[j + 2], st[j + 3], st[j + 4]];
            for i in 0..5 {
                st[j + i] = row[i] ^ ((!row[(i + 1) % 5]) & row[(i + 2) % 5]);
            }
        }
        // Iota
        st[0] ^= rc;
    }
}

struct KeccakSponge {
    st: [u64; 25],
    buf: [u8; 168],
    pos: usize,
    rate: usize,
}

impl KeccakSponge {
    fn new(rate: usize) -> Self {
        Self {
            st: [0u64; 25],
            buf: [0u8; 168],
            pos: 0,
            rate,
        }
    }

    fn absorb_block(&mut self) {
        let words = self.rate / 8;
        for i in 0..words {
            let w = u64::from_le_bytes(self.buf[i * 8..i * 8 + 8].try_into().unwrap());
            self.st[i] ^= w;
        }
        keccak_f1600(&mut self.st);
        self.pos = 0;
    }

    fn update(&mut self, data: &[u8]) {
        let mut off = 0;
        while off < data.len() {
            let take = (self.rate - self.pos).min(data.len() - off);
            self.buf[self.pos..self.pos + take].copy_from_slice(&data[off..off + take]);
            self.pos += take;
            off += take;
            if self.pos == self.rate {
                self.absorb_block();
            }
        }
    }

    fn finalize(mut self, domain: u8) -> Self {
        self.buf[self.pos..self.rate].fill(0);
        self.buf[self.pos] |= domain;
        self.buf[self.rate - 1] |= 0x80;
        self.absorb_block();
        self
    }

    fn squeeze_block(&mut self) {
        let words = self.rate / 8;
        for i in 0..words {
            self.buf[i * 8..i * 8 + 8].copy_from_slice(&self.st[i].to_le_bytes());
        }
        keccak_f1600(&mut self.st);
        self.pos = 0;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        let mut off = 0;
        while off < out.len() {
            if self.pos == 0 {
                self.squeeze_block();
            }
            let take = (self.rate - self.pos).min(out.len() - off);
            out[off..off + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            off += take;
            if self.pos == self.rate {
                self.pos = 0;
            }
        }
    }
}

pub(crate) fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut s = KeccakSponge::new(136);
    s.update(data);
    let mut s = s.finalize(0x06);
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

#[cfg(test)]
pub(crate) fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut s = KeccakSponge::new(72);
    s.update(data);
    let mut s = s.finalize(0x06);
    let mut out = [0u8; 64];
    s.squeeze(&mut out);
    out
}

fn sha3_512_pair(a: &[u8], b: &[u8]) -> [u8; 64] {
    let mut s = KeccakSponge::new(72);
    s.update(a);
    s.update(b);
    let mut s = s.finalize(0x06);
    let mut out = [0u8; 64];
    s.squeeze(&mut out);
    out
}

#[cfg(test)]
pub(crate) fn shake128(data: &[u8], out: &mut [u8]) {
    let mut s = KeccakSponge::new(168);
    s.update(data);
    let mut s = s.finalize(0x1f);
    s.squeeze(out);
}

pub(crate) fn shake256(data: &[u8], out: &mut [u8]) {
    let mut s = KeccakSponge::new(136);
    s.update(data);
    let mut s = s.finalize(0x1f);
    s.squeeze(out);
}

fn shake256_pair(a: &[u8], b: &[u8], out: &mut [u8]) {
    let mut s = KeccakSponge::new(136);
    s.update(a);
    s.update(b);
    let mut s = s.finalize(0x1f);
    s.squeeze(out);
}

// ---------------------------------------------------------------------------
// 2. Field Arithmetic mod q = 3329 & NTT / InvNTT
// ---------------------------------------------------------------------------

type Poly = [u16; N];

const fn bitrev7(mut x: usize) -> usize {
    let mut r = 0;
    let mut i = 0;
    while i < 7 {
        r = (r << 1) | (x & 1);
        x >>= 1;
        i += 1;
    }
    r
}

const fn pow_mod_q(mut base: u32, mut exp: usize) -> u16 {
    let mut acc: u32 = 1;
    base %= Q_U32;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = (acc * base) % Q_U32;
        }
        base = (base * base) % Q_U32;
        exp >>= 1;
    }
    acc as u16
}

const fn build_zetas() -> [u16; 128] {
    let mut out = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = pow_mod_q(17, bitrev7(i));
        i += 1;
    }
    out
}

const fn build_gammas() -> [u16; 128] {
    let mut out = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = pow_mod_q(17, 2 * bitrev7(i) + 1);
        i += 1;
    }
    out
}

const ZETAS: [u16; 128] = build_zetas();
const GAMMAS: [u16; 128] = build_gammas();

#[inline]
fn add_mod(a: u16, b: u16) -> u16 {
    let s = a + b;
    if s >= Q { s - Q } else { s }
}

#[inline]
fn sub_mod(a: u16, b: u16) -> u16 {
    if a >= b { a - b } else { a + Q - b }
}

#[inline]
fn mul_mod(a: u16, b: u16) -> u16 {
    ((u32::from(a) * u32::from(b)) % Q_U32) as u16
}

fn ntt(f: &mut Poly) {
    let mut i = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = mul_mod(zeta, f[j + len]);
                f[j + len] = sub_mod(f[j], t);
                f[j] = add_mod(f[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

fn inv_ntt(f: &mut Poly) {
    let mut i = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = ZETAS[i];
            i = i.saturating_sub(1);
            for j in start..start + len {
                let t = f[j];
                f[j] = add_mod(t, f[j + len]);
                f[j + len] = mul_mod(zeta, sub_mod(f[j + len], t));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in f.iter_mut() {
        *coeff = mul_mod(*coeff, INV_128);
    }
}

fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let mut h = [0u16; N];
    for i in 0..128 {
        let a0 = f[2 * i];
        let a1 = f[2 * i + 1];
        let b0 = g[2 * i];
        let b1 = g[2 * i + 1];
        let gamma = GAMMAS[i];
        h[2 * i] = add_mod(mul_mod(a0, b0), mul_mod(mul_mod(a1, b1), gamma));
        h[2 * i + 1] = add_mod(mul_mod(a0, b1), mul_mod(a1, b0));
    }
    h
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = add_mod(a[i], b[i]);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = sub_mod(a[i], b[i]);
    }
    out
}

// ---------------------------------------------------------------------------
// 3. Sampling, Compression & Byte Encoding (FIPS 203 Alg. 4–8)
// ---------------------------------------------------------------------------

fn sample_ntt(rho: &[u8; 32], b1: u8, b2: u8) -> Poly {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = b1;
    seed[33] = b2;
    let mut s = KeccakSponge::new(168);
    s.update(&seed);
    let mut s = s.finalize(0x1f);

    let mut out = [0u16; N];
    let mut j = 0usize;
    let mut block = [0u8; 168];
    while j < N {
        s.squeeze(&mut block);
        let mut idx = 0usize;
        while idx + 2 < block.len() && j < N {
            let d1 = u16::from(block[idx]) | ((u16::from(block[idx + 1]) & 0x0f) << 8);
            let d2 = (u16::from(block[idx + 1]) >> 4) | (u16::from(block[idx + 2]) << 4);
            idx += 3;
            if d1 < Q {
                out[j] = d1;
                j += 1;
            }
            if d2 < Q && j < N {
                out[j] = d2;
                j += 1;
            }
        }
    }
    out
}

fn sample_cbd2(sigma: &[u8; 32], nonce: u8) -> Poly {
    let mut seed = [0u8; 33];
    seed[..32].copy_from_slice(sigma);
    seed[32] = nonce;
    let mut buf = [0u8; 128]; // 64 * eta2 = 128 bytes
    shake256(&seed, &mut buf);
    let mut out = [0u16; N];
    for i in 0..N {
        let bit_off = 4 * i;
        let byte = buf[bit_off / 8];
        let nib = if (bit_off % 8) == 0 { byte & 0x0f } else { byte >> 4 };
        let x = (nib & 1) + ((nib >> 1) & 1);
        let y = ((nib >> 2) & 1) + ((nib >> 3) & 1);
        out[i] = sub_mod(u16::from(x), u16::from(y));
    }
    zeroize_bytes(&mut buf);
    out
}

#[inline]
fn compress(x: u16, d: u32) -> u16 {
    let num = (u32::from(x) << d) + 1664;
    ((num / Q_U32) & ((1u32 << d) - 1)) as u16
}

#[inline]
fn decompress(y: u16, d: u32) -> u16 {
    ((Q_U32 * u32::from(y) + (1u32 << (d - 1))) >> d) as u16
}

fn byte_encode(f: &Poly, d: u32, out: &mut [u8]) {
    out.fill(0);
    let mut bit_pos = 0usize;
    for &coeff in f.iter() {
        let mut a = u32::from(coeff);
        for _ in 0..d {
            out[bit_pos / 8] |= ((a & 1) as u8) << (bit_pos % 8);
            a >>= 1;
            bit_pos += 1;
        }
    }
}

fn byte_decode(bytes: &[u8], d: u32) -> Poly {
    let mut out = [0u16; N];
    let mut bit_pos = 0usize;
    for coeff in out.iter_mut() {
        let mut val = 0u16;
        for b in 0..d {
            let bit = u16::from((bytes[bit_pos / 8] >> (bit_pos % 8)) & 1);
            val |= bit << b;
            bit_pos += 1;
        }
        *coeff = if d == 12 { val % Q } else { val };
    }
    out
}

// ---------------------------------------------------------------------------
// 4. K-PKE & ML-KEM-768 (FIPS 203 Alg. 13–21)
// ---------------------------------------------------------------------------

fn kpke_keygen(d: &[u8; 32]) -> ([u8; EK_LEN], [u8; 1152]) {
    let mut g = sha3_512_pair(d, &[K as u8]);
    let rho: [u8; 32] = g[..32].try_into().unwrap();
    let sigma: [u8; 32] = g[32..64].try_into().unwrap();
    zeroize_bytes(&mut g);

    let mut nonce = 0u8;
    let mut s_hat = [[0u16; N]; K];
    for p in s_hat.iter_mut() {
        *p = sample_cbd2(&sigma, nonce);
        ntt(p);
        nonce += 1;
    }
    let mut e_hat = [[0u16; N]; K];
    for p in e_hat.iter_mut() {
        *p = sample_cbd2(&sigma, nonce);
        ntt(p);
        nonce += 1;
    }

    let mut ek = [0u8; EK_LEN];
    for i in 0..K {
        let mut t_i = e_hat[i];
        for j in 0..K {
            let a_ij = sample_ntt(&rho, j as u8, i as u8);
            let prod = multiply_ntts(&a_ij, &s_hat[j]);
            t_i = poly_add(&t_i, &prod);
        }
        byte_encode(&t_i, 12, &mut ek[i * 384..(i + 1) * 384]);
    }
    ek[384 * K..].copy_from_slice(&rho);

    let mut dk_pke = [0u8; 1152];
    for i in 0..K {
        byte_encode(&s_hat[i], 12, &mut dk_pke[i * 384..(i + 1) * 384]);
    }
    (ek, dk_pke)
}

fn kpke_encrypt(ek: &[u8; EK_LEN], m: &[u8; 32], r: &[u8; 32]) -> [u8; CT_LEN] {
    let mut t_hat = [[0u16; N]; K];
    for i in 0..K {
        t_hat[i] = byte_decode(&ek[i * 384..(i + 1) * 384], 12);
    }
    let rho: [u8; 32] = ek[384 * K..].try_into().unwrap();

    let mut nonce = 0u8;
    let mut y_hat = [[0u16; N]; K];
    for p in y_hat.iter_mut() {
        *p = sample_cbd2(r, nonce);
        ntt(p);
        nonce += 1;
    }
    let mut e1 = [[0u16; N]; K];
    for p in e1.iter_mut() {
        *p = sample_cbd2(r, nonce);
        nonce += 1;
    }
    let e2 = sample_cbd2(r, nonce);

    let mut ct = [0u8; CT_LEN];
    for i in 0..K {
        let mut acc = [0u16; N];
        for j in 0..K {
            let a_ji = sample_ntt(&rho, i as u8, j as u8); // transpose A^T
            let prod = multiply_ntts(&a_ji, &y_hat[j]);
            acc = poly_add(&acc, &prod);
        }
        inv_ntt(&mut acc);
        let mut u_i = poly_add(&acc, &e1[i]);
        for c in u_i.iter_mut() {
            *c = compress(*c, 10);
        }
        byte_encode(&u_i, 10, &mut ct[i * 320..(i + 1) * 320]);
    }

    let mut v_acc = [0u16; N];
    for j in 0..K {
        let prod = multiply_ntts(&t_hat[j], &y_hat[j]);
        v_acc = poly_add(&v_acc, &prod);
    }
    inv_ntt(&mut v_acc);
    let mu_bits = byte_decode(m, 1);
    let mut mu = [0u16; N];
    for i in 0..N {
        mu[i] = decompress(mu_bits[i], 1);
    }
    let mut v = poly_add(&poly_add(&v_acc, &e2), &mu);
    for c in v.iter_mut() {
        *c = compress(*c, 4);
    }
    byte_encode(&v, 4, &mut ct[320 * K..]);
    ct
}

fn kpke_decrypt(dk_pke: &[u8; 1152], ct: &[u8; CT_LEN]) -> [u8; 32] {
    let mut u_hat = [[0u16; N]; K];
    for i in 0..K {
        let mut u_i = byte_decode(&ct[i * 320..(i + 1) * 320], 10);
        for c in u_i.iter_mut() {
            *c = decompress(*c, 10);
        }
        ntt(&mut u_i);
        u_hat[i] = u_i;
    }
    let mut v = byte_decode(&ct[320 * K..], 4);
    for c in v.iter_mut() {
        *c = decompress(*c, 4);
    }

    let mut acc = [0u16; N];
    for i in 0..K {
        let s_i = byte_decode(&dk_pke[i * 384..(i + 1) * 384], 12);
        let prod = multiply_ntts(&s_i, &u_hat[i]);
        acc = poly_add(&acc, &prod);
    }
    inv_ntt(&mut acc);
    let mut w = poly_sub(&v, &acc);
    for c in w.iter_mut() {
        *c = compress(*c, 1);
    }
    let mut m = [0u8; 32];
    byte_encode(&w, 1, &mut m);
    m
}

/// Deterministic FIPS 203 ML-KEM-768 key generation from seeds `(d, z)`.
pub fn keygen_from_seed(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_LEN], [u8; DK_LEN]) {
    let (ek, dk_pke) = kpke_keygen(d);
    let h_ek = sha3_256(&ek);
    let mut dk = [0u8; DK_LEN];
    dk[..1152].copy_from_slice(&dk_pke);
    dk[1152..1152 + EK_LEN].copy_from_slice(&ek);
    dk[1152 + EK_LEN..1152 + EK_LEN + 32].copy_from_slice(&h_ek);
    dk[1152 + EK_LEN + 32..].copy_from_slice(z);
    (ek, dk)
}

/// Generate a fresh randomized ML-KEM-768 keypair using the OS CSPRNG.
pub fn keygen() -> Result<([u8; EK_LEN], [u8; DK_LEN]), String> {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    fill_random_bytes(&mut d).map_err(|e| format!("ML-KEM CSPRNG failed: {e}"))?;
    fill_random_bytes(&mut z).map_err(|e| format!("ML-KEM CSPRNG failed: {e}"))?;
    let pair = keygen_from_seed(&d, &z);
    zeroize_bytes(&mut d);
    zeroize_bytes(&mut z);
    Ok(pair)
}

/// Deterministic FIPS 203 ML-KEM-768 encapsulation (used by tests & decaps re-encrypt).
#[cfg(test)]
pub fn encaps_with_seed(ek: &[u8; EK_LEN], m: &[u8; 32]) -> ([u8; CT_LEN], [u8; SS_LEN]) {
    let h_ek = sha3_256(ek);
    let mut kr = sha3_512_pair(m, &h_ek);
    let k: [u8; 32] = kr[..32].try_into().unwrap();
    let r: [u8; 32] = kr[32..64].try_into().unwrap();
    zeroize_bytes(&mut kr);
    let ct = kpke_encrypt(ek, m, &r);
    (ct, k)
}

/// FIPS 203 ML-KEM-768 decapsulation with constant-time implicit rejection.
pub fn decaps(dk: &[u8; DK_LEN], ct: &[u8; CT_LEN]) -> [u8; SS_LEN] {
    let dk_pke: &[u8; 1152] = dk[..1152].try_into().unwrap();
    let ek_pke: &[u8; EK_LEN] = dk[1152..1152 + EK_LEN].try_into().unwrap();
    let h: &[u8; 32] = dk[1152 + EK_LEN..1152 + EK_LEN + 32].try_into().unwrap();
    let z: &[u8; 32] = dk[1152 + EK_LEN + 32..].try_into().unwrap();

    let mut m_prime = kpke_decrypt(dk_pke, ct);
    let mut kr = sha3_512_pair(&m_prime, h);
    let k_prime: [u8; 32] = kr[..32].try_into().unwrap();
    let mut r_prime: [u8; 32] = kr[32..64].try_into().unwrap();
    zeroize_bytes(&mut kr);

    let ct_prime = kpke_encrypt(ek_pke, &m_prime, &r_prime);
    zeroize_bytes(&mut m_prime);
    zeroize_bytes(&mut r_prime);

    let mut k_bar = [0u8; 32];
    shake256_pair(z, ct, &mut k_bar);

    let match_ok = ct_eq(ct, &ct_prime);
    let mask = if match_ok { 0xffu8 } else { 0x00u8 };
    let mut out = [0u8; SS_LEN];
    for i in 0..SS_LEN {
        out[i] = (k_prime[i] & mask) | (k_bar[i] & !mask);
    }
    zeroize_bytes(&mut k_bar);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_proto::auth::encode_hex_lower;

    #[test]
    fn fips202_sha3_and_shake_match_nist_vectors() {
        assert_eq!(
            encode_hex_lower(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            encode_hex_lower(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            encode_hex_lower(&sha3_512(b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        let mut s128 = [0u8; 32];
        shake128(b"", &mut s128);
        assert_eq!(
            encode_hex_lower(&s128),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        let mut s256 = [0u8; 32];
        shake256(b"", &mut s256);
        assert_eq!(
            encode_hex_lower(&s256),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }

    #[test]
    fn mlkem768_roundtrip_and_implicit_rejection() {
        let d = [0x11u8; 32];
        let z = [0x22u8; 32];
        let m = [0x33u8; 32];
        let (ek, dk) = keygen_from_seed(&d, &z);
        let (ct, ss_enc) = encaps_with_seed(&ek, &m);
        let ss_dec = decaps(&dk, &ct);
        assert_eq!(ss_enc, ss_dec);

        // Tamper 1 bit in ciphertext -> decaps MUST implicitly reject with J(z || ct')
        let mut bad_ct = ct;
        bad_ct[0] ^= 0x01;
        let ss_bad = decaps(&dk, &bad_ct);
        assert_ne!(ss_enc, ss_bad);
        let mut expected_rej = [0u8; 32];
        shake256_pair(&z, &bad_ct, &mut expected_rej);
        assert_eq!(ss_bad, expected_rej);
    }
}

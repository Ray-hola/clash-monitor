//! Constant-time PSK HMAC-SHA256 authentication with anti-replay nonce cache
//! and zeroizing secret storage for `CM-Tunnel v1`.

use crate::ProtoError;
use hmac::{Hmac, Mac};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::Sha256;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

/// HTTP header carrying anti-replay PSK authentication token (when PSK auth is enabled).
pub const AUTH_HEADER_NAME: &str = "x-cm-auth";

/// Maximum permitted clock skew between client and server for PSK auth (`±30s`).
pub const MAX_AUTH_SKEW_SECS: u64 = 30;

/// Maximum tracked nonces in the bounded anti-replay cache across all keys.
const MAX_REPLAY_ENTRIES: usize = 16_384;

/// Maximum tracked nonces per `key_id` so one compromised key cannot evict or
/// exhaust replay protection for other keys.
const MAX_REPLAY_ENTRIES_PER_KEY: usize = 4_096;

/// Constant-time equality comparison over byte slices backed by `ring`.
#[inline]
#[allow(deprecated)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    ring::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// Secret byte container that redacts `Debug`/`Display`, compares in constant time,
/// and volatile-zeroizes on `Drop`.
#[derive(Clone)]
pub struct SecretBytes(Vec<u8>);

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl Eq for SecretBytes {}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        for b in &mut self.0 {
            // SAFETY: `b` is a valid mutable reference inside our owned Vec.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);
        self.0.clear();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>, ProtoError> {
    if s.len() % 2 != 0 {
        return Err(ProtoError::InvalidInput("odd-length hex string".into()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, ProtoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ProtoError::InvalidInput("invalid hex digit".into())),
    }
}

pub fn random_hex(num_bytes: usize) -> Result<String, ProtoError> {
    let rng = SystemRandom::new();
    let mut raw = vec![0u8; num_bytes];
    rng.fill(&mut raw)
        .map_err(|_| ProtoError::AuthFailed("CSPRNG failure".into()))?;
    let hex = encode_hex_lower(&raw);
    let _scrub = SecretBytes::new(raw);
    Ok(hex)
}

/// Fill `out` with CSPRNG bytes backed by `ring::rand::SystemRandom`.
pub fn fill_random_bytes(out: &mut [u8]) -> Result<(), ProtoError> {
    SystemRandom::new()
        .fill(out)
        .map_err(|_| ProtoError::AuthFailed("CSPRNG failure".into()))
}

/// Compute the RFC 6455 `Sec-WebSocket-Accept` digest for a client key using
/// `ring`'s SHA-1 + Base64 so downstream crates need no extra SHA-1 dependency.
pub fn rfc6455_ws_accept_key(client_key: &str) -> String {
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use base64::Engine;
    const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(client_key.as_bytes());
    ctx.update(WS_GUID);
    let digest = ctx.finish();
    BASE64_STD.encode(digest.as_ref())
}

pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn compute_psk_mac(
    psk: &[u8],
    key_id: &str,
    ts: u64,
    nonce: &str,
    method: &str,
    path: &str,
) -> Result<[u8; 32], ProtoError> {
    let mut mac = HmacSha256::new_from_slice(psk)
        .map_err(|_| ProtoError::AuthFailed("invalid PSK length".into()))?;
    mac.update(b"cm-tunnel-v1\n");
    mac.update(key_id.as_bytes());
    mac.update(b"\n");
    mac.update(ts.to_string().as_bytes());
    mac.update(b"\n");
    mac.update(nonce.as_bytes());
    mac.update(b"\n");
    mac.update(method.as_bytes());
    mac.update(b"\n");
    mac.update(path.as_bytes());
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    Ok(out)
}

fn is_valid_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= 32
        && key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn has_crlf(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n')
}

fn is_canonical_u64_str(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && !(s.len() > 1 && s.starts_with('0'))
}

/// Sign a request (`method`, `path`) into `x-cm-auth: v1.<key_id>.<ts>.<nonce>.<mac_hex>`.
pub fn sign_psk_header(
    key_id: &str,
    psk: &[u8],
    method: &str,
    path: &str,
    now_unix: u64,
) -> Result<String, ProtoError> {
    if !is_valid_key_id(key_id) || psk.len() < 16 {
        return Err(ProtoError::AuthFailed(
            "invalid key_id or PSK (< 16 bytes)".into(),
        ));
    }
    if has_crlf(method) || has_crlf(path) {
        return Err(ProtoError::AuthFailed(
            "invalid method or path containing CR/LF".into(),
        ));
    }
    let nonce = random_hex(12)?; // 24 hex chars (96-bit nonce)
    let mac = compute_psk_mac(psk, key_id, now_unix, &nonce, method, path)?;
    Ok(format!(
        "v1.{key_id}.{now_unix}.{nonce}.{}",
        encode_hex_lower(&mac)
    ))
}

#[derive(Debug, Default)]
struct ReplayState {
    by_key: HashMap<String, HashMap<String, u64>>,
    total: usize,
}

/// Bounded anti-replay nonce cache for PSK request verification.
/// Stores each nonce's exact expiration timestamp (`expires_at`) scoped by `key_id`
/// with per-key and global capacity limits, evicting only entries with `expires_at < now_unix`.
#[derive(Debug, Default)]
pub struct ReplayCache {
    state: Mutex<ReplayState>,
}

impl ReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `(key_id, nonce)` valid until `expires_at` (inclusive), rejecting duplicates
    /// whose existing `prev_expires >= now_unix` and evicting ONLY entries with `expires_at < now_unix`.
    pub fn check_and_insert_scoped(
        &self,
        key_id: &str,
        nonce: &str,
        now_unix: u64,
        expires_at: u64,
    ) -> Result<(), ProtoError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let ReplayState { by_key, total } = &mut *state;
        if let Some(key_map) = by_key.get_mut(key_id) {
            if let Some(prev_expires) = key_map.get_mut(nonce) {
                if *prev_expires >= now_unix {
                    return Err(ProtoError::ReplayDetected);
                }
                // Prior entry is strictly expired (`prev_expires < now_unix`); overwrite in place.
                *prev_expires = expires_at;
                return Ok(());
            }
            if key_map.len() >= MAX_REPLAY_ENTRIES_PER_KEY {
                let before = key_map.len();
                key_map.retain(|_, &mut exp| exp >= now_unix);
                let removed = before.saturating_sub(key_map.len());
                *total = total.saturating_sub(removed);
                if key_map.len() >= MAX_REPLAY_ENTRIES_PER_KEY {
                    return Err(ProtoError::AuthFailed(
                        "replay cache per-key capacity saturated".into(),
                    ));
                }
            }
        }
        if *total >= MAX_REPLAY_ENTRIES {
            for key_map in by_key.values_mut() {
                key_map.retain(|_, &mut exp| exp >= now_unix);
            }
            by_key.retain(|_, key_map| !key_map.is_empty());
            *total = by_key.values().map(HashMap::len).sum();
            if *total >= MAX_REPLAY_ENTRIES {
                return Err(ProtoError::AuthFailed("replay cache saturated".into()));
            }
        }
        by_key
            .entry(key_id.to_string())
            .or_default()
            .insert(nonce.to_string(), expires_at);
        *total += 1;
        Ok(())
    }

    /// Record `nonce` at `now_unix` using the full maximum skew span (`2 * MAX_AUTH_SKEW_SECS + 5`).
    pub fn check_and_insert(&self, nonce: &str, now_unix: u64) -> Result<(), ProtoError> {
        let expires_at = now_unix.saturating_add(2 * MAX_AUTH_SKEW_SECS + 5);
        self.check_and_insert_scoped("", nonce, now_unix, expires_at)
    }
}

/// Verify an incoming `x-cm-auth` header against `expected_key_id` + `psk` + `replay_cache`.
pub fn verify_psk_header(
    header_val: &str,
    expected_key_id: &str,
    psk: &[u8],
    method: &str,
    path: &str,
    now_unix: u64,
    replay_cache: &ReplayCache,
) -> Result<(), ProtoError> {
    if !is_valid_key_id(expected_key_id) || psk.len() < 16 {
        return Err(ProtoError::AuthFailed(
            "invalid expected_key_id or PSK (< 16 bytes)".into(),
        ));
    }
    if has_crlf(method) || has_crlf(path) {
        return Err(ProtoError::AuthFailed(
            "invalid method or path containing CR/LF".into(),
        ));
    }
    let parts: Vec<&str> = header_val.trim().split('.').collect();
    if parts.len() != 5 || parts[0] != "v1" {
        return Err(ProtoError::AuthFailed("malformed auth token".into()));
    }
    let (key_id, ts_str, nonce, mac_hex) = (parts[1], parts[2], parts[3], parts[4]);
    if !ct_eq(key_id.as_bytes(), expected_key_id.as_bytes()) {
        return Err(ProtoError::AuthFailed("unknown key_id".into()));
    }
    if nonce.len() < 16 || nonce.len() > 64 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ProtoError::AuthFailed("invalid nonce".into()));
    }
    if !is_canonical_u64_str(ts_str) {
        return Err(ProtoError::AuthFailed("non-canonical timestamp".into()));
    }
    let ts: u64 = ts_str
        .parse()
        .map_err(|_| ProtoError::AuthFailed("invalid timestamp".into()))?;
    let skew = now_unix.abs_diff(ts);
    if skew > MAX_AUTH_SKEW_SECS {
        return Err(ProtoError::AuthFailed("timestamp outside ±30s window".into()));
    }
    let provided_mac =
        decode_hex(mac_hex).map_err(|_| ProtoError::AuthFailed("invalid MAC hex".into()))?;
    if provided_mac.len() != 32 {
        return Err(ProtoError::AuthFailed("invalid MAC length".into()));
    }
    let expected_mac = compute_psk_mac(psk, key_id, ts, nonce, method, path)?;
    if !ct_eq(&provided_mac, &expected_mac) {
        return Err(ProtoError::AuthFailed("HMAC verification failed".into()));
    }
    replay_cache.check_and_insert_scoped(
        key_id,
        nonce,
        now_unix,
        ts.saturating_add(MAX_AUTH_SKEW_SECS),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psk_sign_verify_anti_replay_and_skew_bounds() {
        let psk = [0x42u8; 32];
        let cache = ReplayCache::new();
        let now = 1_770_000_000u64;

        let hdr = sign_psk_header("k1", &psk, "POST", "/s/ctrl", now).unwrap();
        // Valid first verification passes.
        verify_psk_header(&hdr, "k1", &psk, "POST", "/s/ctrl", now + 5, &cache).unwrap();
        // Exact replay fails immediately!
        assert_eq!(
            verify_psk_header(&hdr, "k1", &psk, "POST", "/s/ctrl", now + 5, &cache),
            Err(ProtoError::ReplayDetected)
        );
        // Different path fails MAC.
        let hdr2 = sign_psk_header("k1", &psk, "POST", "/s/ctrl", now).unwrap();
        assert!(verify_psk_header(&hdr2, "k1", &psk, "POST", "/s/tun", now, &cache).is_err());
        // Outside ±30s window fails.
        assert!(verify_psk_header(&hdr2, "k1", &psk, "POST", "/s/ctrl", now + 31, &cache).is_err());
    }

    #[test]
    fn psk_replay_rejected_across_full_60s_skew_window() {
        let psk = [0x55u8; 32];
        let cache = ReplayCache::new();
        let t0 = 1_770_000_000u64;
        // Token signed 30s in the future relative to first receipt at t0.
        // Its valid window spans [t0, t0 + 60] (61 seconds inclusive).
        let hdr = sign_psk_header("k_future", &psk, "POST", "/s/tun", t0 + 30).unwrap();

        // First use at t0 succeeds.
        verify_psk_header(&hdr, "k_future", &psk, "POST", "/s/tun", t0, &cache).unwrap();

        // Replays at +35s, +36s, +50s, and +60s (all still within ±30s of ts=t0+30) MUST fail with ReplayDetected!
        for delta in [1u64, 30, 35, 36, 45, 59, 60] {
            assert_eq!(
                verify_psk_header(&hdr, "k_future", &psk, "POST", "/s/tun", t0 + delta, &cache),
                Err(ProtoError::ReplayDetected),
                "expected ReplayDetected at t0+{delta}"
            );
        }
        // At t0+61 it is outside ±30s of ts=t0+30 -> AuthFailed (expired).
        assert!(matches!(
            verify_psk_header(&hdr, "k_future", &psk, "POST", "/s/tun", t0 + 61, &cache),
            Err(ProtoError::AuthFailed(_))
        ));

        // Legacy check_and_insert also guards across the full 65s span.
        let nonce = "0123456789abcdef01234567";
        cache.check_and_insert(nonce, t0).unwrap();
        assert_eq!(
            cache.check_and_insert(nonce, t0 + 60),
            Err(ProtoError::ReplayDetected)
        );
        assert_eq!(
            cache.check_and_insert(nonce, t0 + 65),
            Err(ProtoError::ReplayDetected)
        );
        // After t0 + 65 (at t0 + 66), expired entry can be reused.
        cache.check_and_insert(nonce, t0 + 66).unwrap();
    }

    #[test]
    fn psk_rejects_weak_key_bad_key_id_crlf_noncanonical_ts_and_bad_hex() {
        let good_psk = [0x11u8; 32];
        let short_psk = [0x11u8; 15];
        let cache = ReplayCache::new();
        let now = 1_770_000_000u64;

        // Weak PSK (< 16 bytes) rejected in both sign and verify.
        assert!(matches!(
            sign_psk_header("k1", &short_psk, "POST", "/s/ctrl", now),
            Err(ProtoError::AuthFailed(_))
        ));
        let valid_hdr = sign_psk_header("k1", &good_psk, "POST", "/s/ctrl", now).unwrap();
        assert!(matches!(
            verify_psk_header(&valid_hdr, "k1", &short_psk, "POST", "/s/ctrl", now, &cache),
            Err(ProtoError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_psk_header(&valid_hdr, "k1", &[], "POST", "/s/ctrl", now, &cache),
            Err(ProtoError::AuthFailed(_))
        ));

        // Strict key_id validation in both sign and verify.
        for bad_id in ["", "bad.id", "bad/id", "bad id", "bad\nid", &"a".repeat(33)] {
            assert!(matches!(
                sign_psk_header(bad_id, &good_psk, "POST", "/s/ctrl", now),
                Err(ProtoError::AuthFailed(_))
            ));
            assert!(matches!(
                verify_psk_header(&valid_hdr, bad_id, &good_psk, "POST", "/s/ctrl", now, &cache),
                Err(ProtoError::AuthFailed(_))
            ));
        }

        // CR/LF in method or path rejected in both sign and verify.
        for (m, p) in [
            ("POST\n", "/s/ctrl"),
            ("POST\r", "/s/ctrl"),
            ("POST", "/s/ctrl\nfoo"),
            ("POST", "/s/ctrl\r\nbar"),
        ] {
            assert!(matches!(
                sign_psk_header("k1", &good_psk, m, p, now),
                Err(ProtoError::AuthFailed(_))
            ));
            assert!(matches!(
                verify_psk_header(&valid_hdr, "k1", &good_psk, m, p, now, &cache),
                Err(ProtoError::AuthFailed(_))
            ));
        }

        // Non-canonical timestamp strings (+ts, leading zero) rejected even with valid MAC.
        let parts: Vec<&str> = valid_hdr.split('.').collect();
        let plus_ts = format!("v1.{}.+{}.{}.{}", parts[1], parts[2], parts[3], parts[4]);
        let leading_zero = format!("v1.{}.0{}.{}.{}", parts[1], parts[2], parts[3], parts[4]);
        assert!(matches!(
            verify_psk_header(&plus_ts, "k1", &good_psk, "POST", "/s/ctrl", now, &cache),
            Err(ProtoError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_psk_header(&leading_zero, "k1", &good_psk, "POST", "/s/ctrl", now, &cache),
            Err(ProtoError::AuthFailed(_))
        ));

        // Invalid hex in mac_hex returns AuthFailed (NOT InvalidInput).
        let bad_hex = format!("v1.{}.{}.{}.{}", parts[1], parts[2], parts[3], "zz".repeat(32));
        let odd_hex = format!("v1.{}.{}.{}.abc", parts[1], parts[2], parts[3]);
        assert!(matches!(
            verify_psk_header(&bad_hex, "k1", &good_psk, "POST", "/s/ctrl", now, &cache),
            Err(ProtoError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_psk_header(&odd_hex, "k1", &good_psk, "POST", "/s/ctrl", now, &cache),
            Err(ProtoError::AuthFailed(_))
        ));
    }

    #[test]
    fn replay_cache_per_key_cap_isolates_keys_and_evicts_only_expired() {
        let cache = ReplayCache::new();
        let now = 1_770_000_000u64;

        // Fill key_a to its per-key cap (4096) with unexpired entries.
        for i in 0..MAX_REPLAY_ENTRIES_PER_KEY {
            let nonce = format!("{i:024x}");
            cache
                .check_and_insert_scoped("key_a", &nonce, now, now + 30)
                .unwrap();
        }
        // Further inserts for key_a fail closed while entries are still unexpired.
        assert!(matches!(
            cache.check_and_insert_scoped("key_a", "ffffffffffffffffffffffff", now + 30, now + 60),
            Err(ProtoError::AuthFailed(_))
        ));
        // Another key_b is completely unaffected by key_a saturation!
        cache
            .check_and_insert_scoped("key_b", "000000000000000000000001", now + 30, now + 60)
            .unwrap();
        // Existing unexpired nonce in key_a still returns ReplayDetected even when saturated!
        assert_eq!(
            cache.check_and_insert_scoped("key_a", "000000000000000000000000", now + 30, now + 60),
            Err(ProtoError::ReplayDetected)
        );
        // Once expires_at < now_unix (at now + 31), key_a's expired entries are evicted cleanly.
        cache
            .check_and_insert_scoped("key_a", "ffffffffffffffffffffffff", now + 31, now + 61)
            .unwrap();
    }

    #[test]
    fn secret_bytes_ct_eq_and_debug_redaction() {
        let a = SecretBytes::new(vec![1, 2, 3, 4]);
        let b = SecretBytes::new(vec![1, 2, 3, 4]);
        let c = SecretBytes::new(vec![1, 2, 3, 5]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(format!("{a:?}"), "[REDACTED]");
    }
}

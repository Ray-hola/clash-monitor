//! Pure-Rust Ed25519 X.509 v3 certificate generation (`ring`), SPKI SHA-256
//! extraction/pinning, and anti-probing optional-mTLS `rustls` verifiers.
//!
//! Zero external OpenSSL / rcgen dependencies required.

use crate::auth::{ct_eq, decode_hex, encode_hex_lower, SecretBytes};
use crate::ProtoError;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::Arc;

/// Output of [`generate_ed25519_cert`].
pub struct GeneratedCert {
    pub cert_der: Vec<u8>,
    pub cert_pem: String,
    pub key_pkcs8_der: SecretBytes,
    pub key_pem: SecretBytes,
    pub spki_sha256_hex: String,
    pub cert_sha256_hex: String,
}

// ---------------------------------------------------------------------------
// Minimal ASN.1 DER Encoder & Reader (for X.509 v3 Ed25519 & SPKI Extraction)
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    } else {
        vec![
            0x83,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let l = der_len(body.len());
    let mut out = Vec::with_capacity(1 + l.len() + body.len());
    out.push(tag);
    out.extend_from_slice(&l);
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_integer_positive(bytes: &[u8]) -> Vec<u8> {
    let mut stripped = bytes;
    while stripped.len() > 1 && stripped[0] == 0 {
        stripped = &stripped[1..];
    }
    let mut body = Vec::with_capacity(stripped.len() + 1);
    if stripped.is_empty() || (stripped[0] & 0x80) != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(stripped);
    der_tlv(0x02, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // unused bits = 0
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_oid(encoded_body: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded_body)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_utc_time(utc_yymmddhhmmss_z: &str) -> Vec<u8> {
    der_tlv(0x17, utc_yymmddhhmmss_z.as_bytes())
}

#[cfg(test)]
fn der_generalized_time(utc_yyyymmddhhmmss_z: &str) -> Vec<u8> {
    der_tlv(0x18, utc_yyyymmddhhmmss_z.as_bytes())
}

fn pem_wrap(label: &str, der: &[u8]) -> String {
    let b64 = BASE64_STD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Encode sensitive DER material (private keys) into PEM while volatile-zeroizing
/// the intermediate base64 buffer via [`SecretBytes`].
fn pem_wrap_secret(label: &str, der: &[u8]) -> SecretBytes {
    let b64 = SecretBytes::new(BASE64_STD.encode(der).into_bytes());
    let header = format!("-----BEGIN {label}-----\n");
    let footer = format!("-----END {label}-----\n");
    let b64_bytes = b64.expose();
    let lines = b64_bytes.len().div_ceil(64);
    let mut out = Vec::with_capacity(header.len() + b64_bytes.len() + lines + footer.len());
    out.extend_from_slice(header.as_bytes());
    for chunk in b64_bytes.chunks(64) {
        out.extend_from_slice(chunk);
        out.push(b'\n');
    }
    out.extend_from_slice(footer.as_bytes());
    SecretBytes::new(out)
}

/// Generate a self-signed X.509 v3 Ed25519 certificate (`rustls` + `webpki` compatible)
/// with SubjectAltName DNS/IP entries and exact SPKI SHA-256 fingerprint.
pub fn generate_ed25519_cert(
    common_name: &str,
    dns_sans: &[&str],
    ip_sans: &[IpAddr],
    is_server: bool,
) -> Result<GeneratedCert, ProtoError> {
    generate_ed25519_cert_with_validity(
        common_name,
        dns_sans,
        ip_sans,
        is_server,
        der_utc_time("250101000000Z"),
        der_utc_time("350101000000Z"),
    )
}

/// Generate a self-signed X.509 v3 ECDSA P-256 (`prime256v1` / `ecdsa-with-SHA256`)
/// certificate compatible with Chrome, Safari, Firefox, OpenSSL, and macOS LibreSSL
/// `curl`, as well as `rustls` + `webpki`.
pub fn generate_ecdsa_p256_cert(
    common_name: &str,
    dns_sans: &[&str],
    ip_sans: &[IpAddr],
    is_server: bool,
) -> Result<GeneratedCert, ProtoError> {
    generate_ecdsa_p256_cert_with_validity(
        common_name,
        dns_sans,
        ip_sans,
        is_server,
        der_utc_time("250101000000Z"),
        der_utc_time("350101000000Z"),
    )
}

fn build_tbs_cert(
    rng: &SystemRandom,
    common_name: &str,
    dns_sans: &[&str],
    ip_sans: &[IpAddr],
    is_server: bool,
    not_before_tlv: Vec<u8>,
    not_after_tlv: Vec<u8>,
    sig_alg: &Vec<u8>,
    spki: &Vec<u8>,
) -> Result<Vec<u8>, ProtoError> {
    let mut serial = [0u8; 16];
    rng.fill(&mut serial)
        .map_err(|_| ProtoError::CertError("serial CSPRNG failed".into()))?;
    serial[0] = (serial[0] & 0x7f) | 0x01; // strictly positive non-zero 127-bit serial

    // Subject / Issuer: CN=<common_name> (OID 2.5.4.3 -> 0x55, 0x04, 0x03)
    let cn_atv = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_utf8_string(common_name)]);
    let name = der_seq(&[der_set(&[cn_atv])]);

    // RFC 5280 §4.1.2.5: years <= 2049 MUST use UTCTime (0x17).
    let validity = der_seq(&[not_before_tlv, not_after_tlv]);

    // Extensions: BasicConstraints, KeyUsage, ExtendedKeyUsage, SubjectAltName
    let mut exts: Vec<Vec<u8>> = Vec::new();

    // BasicConstraints (OID 2.5.29.19 -> 55 1d 13), critical=true, CA=false
    exts.push(der_seq(&[
        der_oid(&[0x55, 0x1d, 0x13]),
        der_tlv(0x01, &[0xff]), // critical = TRUE
        der_octet_string(&der_seq(&[])),
    ]));

    // KeyUsage (OID 2.5.29.15 -> 55 1d 0f), critical=true, digitalSignature (bit 0 = 0x80, 7 unused bits)
    exts.push(der_seq(&[
        der_oid(&[0x55, 0x1d, 0x0f]),
        der_tlv(0x01, &[0xff]),
        der_octet_string(&der_tlv(0x03, &[0x07, 0x80])),
    ]));

    // ExtendedKeyUsage (OID 2.5.29.37 -> 55 1d 25)
    // serverAuth = 1.3.6.1.5.5.7.3.1 (2b 06 01 05 05 07 03 01)
    // clientAuth = 1.3.6.1.5.5.7.3.2 (2b 06 01 05 05 07 03 02)
    let eku_oid = if is_server {
        der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])
    } else {
        der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02])
    };
    exts.push(der_seq(&[
        der_oid(&[0x55, 0x1d, 0x25]),
        der_octet_string(&der_seq(&[eku_oid])),
    ]));

    // SubjectAltName (OID 2.5.29.17 -> 55 1d 11)
    let mut san_items = Vec::new();
    for &dns in dns_sans {
        san_items.push(der_tlv(0x82, dns.as_bytes())); // [2] IMPLICIT IA5String (dNSName)
    }
    for &ip in ip_sans {
        match ip {
            IpAddr::V4(v4) => san_items.push(der_tlv(0x87, &v4.octets())), // [7] iPAddress
            IpAddr::V6(v6) => san_items.push(der_tlv(0x87, &v6.octets())),
        }
    }
    if !san_items.is_empty() {
        exts.push(der_seq(&[
            der_oid(&[0x55, 0x1d, 0x11]),
            der_octet_string(&der_seq(&san_items)),
        ]));
    }

    // [3] EXPLICIT SEQUENCE OF Extension
    let ext_field = der_tlv(0xa3, &der_seq(&exts));

    // TBSCertificate: version [0] EXPLICIT INTEGER 2 (v3)
    let version = der_tlv(0xa0, &der_integer_positive(&[0x02]));
    Ok(der_seq(&[
        version,
        der_integer_positive(&serial),
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki.clone(),
        ext_field,
    ]))
}

fn finalize_generated_cert(
    tbs: Vec<u8>,
    sig_alg: Vec<u8>,
    sig_bytes: &[u8],
    spki: &[u8],
    pkcs8_bytes: &[u8],
) -> GeneratedCert {
    let cert_der = der_seq(&[tbs, sig_alg, der_bit_string(sig_bytes)]);
    let spki_sha256_hex = encode_hex_lower(&Sha256::digest(spki));
    let cert_sha256_hex = encode_hex_lower(&Sha256::digest(&cert_der));
    let cert_pem = pem_wrap("CERTIFICATE", &cert_der);
    let key_pkcs8_der = SecretBytes::new(pkcs8_bytes.to_vec());
    let key_pem = pem_wrap_secret("PRIVATE KEY", key_pkcs8_der.expose());
    GeneratedCert {
        cert_der,
        cert_pem,
        key_pkcs8_der,
        key_pem,
        spki_sha256_hex,
        cert_sha256_hex,
    }
}

fn generate_ed25519_cert_with_validity(
    common_name: &str,
    dns_sans: &[&str],
    ip_sans: &[IpAddr],
    is_server: bool,
    not_before_tlv: Vec<u8>,
    not_after_tlv: Vec<u8>,
) -> Result<GeneratedCert, ProtoError> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| ProtoError::CertError("Ed25519 keygen failed".into()))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| ProtoError::CertError("Ed25519 key parse failed".into()))?;

    // OID 1.3.101.112 (id-Ed25519) -> 0x2b, 0x65, 0x70
    let ed25519_alg = der_seq(&[der_oid(&[0x2b, 0x65, 0x70])]);
    let spki = der_seq(&[ed25519_alg.clone(), der_bit_string(kp.public_key().as_ref())]);

    let tbs = build_tbs_cert(
        &rng,
        common_name,
        dns_sans,
        ip_sans,
        is_server,
        not_before_tlv,
        not_after_tlv,
        &ed25519_alg,
        &spki,
    )?;

    let sig = kp.sign(&tbs);
    Ok(finalize_generated_cert(
        tbs,
        ed25519_alg,
        sig.as_ref(),
        &spki,
        pkcs8.as_ref(),
    ))
}

fn generate_ecdsa_p256_cert_with_validity(
    common_name: &str,
    dns_sans: &[&str],
    ip_sans: &[IpAddr],
    is_server: bool,
    not_before_tlv: Vec<u8>,
    not_after_tlv: Vec<u8>,
) -> Result<GeneratedCert, ProtoError> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| ProtoError::CertError("ECDSA P-256 keygen failed".into()))?;
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .map_err(|_| ProtoError::CertError("ECDSA P-256 key parse failed".into()))?;

    // Signature AlgorithmIdentifier: ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    let sig_alg = der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    // SPKI AlgorithmIdentifier: id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    let spki_alg = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    let spki = der_seq(&[spki_alg, der_bit_string(kp.public_key().as_ref())]);

    let tbs = build_tbs_cert(
        &rng,
        common_name,
        dns_sans,
        ip_sans,
        is_server,
        not_before_tlv,
        not_after_tlv,
        &sig_alg,
        &spki,
    )?;

    let sig = kp
        .sign(&rng, &tbs)
        .map_err(|_| ProtoError::CertError("ECDSA P-256 sign failed".into()))?;
    Ok(finalize_generated_cert(
        tbs,
        sig_alg,
        sig.as_ref(),
        &spki,
        pkcs8.as_ref(),
    ))
}

// ---------------------------------------------------------------------------
// Strict DER TLV Walker to Extract SubjectPublicKeyInfo & Validity from X.509
// ---------------------------------------------------------------------------

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8], &[u8]), ProtoError> {
    if input.len() < 2 {
        return Err(ProtoError::CertError("truncated DER element".into()));
    }
    let tag = input[0];
    if (tag & 0x1f) == 0x1f {
        return Err(ProtoError::CertError(
            "high-tag-number DER tags are unsupported".into(),
        ));
    }
    let first_len = input[1];
    let (hdr_len, content_len) = if (first_len & 0x80) == 0 {
        (2usize, first_len as usize)
    } else {
        let num_bytes = (first_len & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 3 || input.len() < 2 + num_bytes {
            return Err(ProtoError::CertError("invalid DER length encoding".into()));
        }
        if input[2] == 0x00 {
            return Err(ProtoError::CertError(
                "non-minimal DER length (leading zero)".into(),
            ));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return Err(ProtoError::CertError(
                "non-minimal DER length (< 128 in long form)".into(),
            ));
        }
        (2 + num_bytes, len)
    };
    let end = hdr_len
        .checked_add(content_len)
        .ok_or_else(|| ProtoError::CertError("DER length overflow".into()))?;
    if end > input.len() {
        return Err(ProtoError::CertError("DER content exceeds buffer".into()));
    }
    Ok((tag, &input[..end], &input[hdr_len..end], &input[end..]))
}

struct ParsedLeafCert<'a> {
    spki_der: &'a [u8],
    not_before_unix: i64,
    not_after_unix: i64,
}

fn parse_ascii_digits(bytes: &[u8]) -> Result<u32, ProtoError> {
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(ProtoError::CertError("non-digit in X.509 time".into()));
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Ok(val)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Convert a proleptic Gregorian UTC date to days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_x509_time(tag: u8, body: &[u8]) -> Result<i64, ProtoError> {
    let (year, rest): (i64, &[u8]) = match tag {
        // RFC 5280 §4.1.2.5.1 UTCTime: YYMMDDHHMMSSZ (13 bytes)
        0x17 => {
            if body.len() != 13 || body[12] != b'Z' {
                return Err(ProtoError::CertError("invalid UTCTime format".into()));
            }
            let yy = i64::from(parse_ascii_digits(&body[0..2])?);
            let full_year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (full_year, &body[2..12])
        }
        // RFC 5280 §4.1.2.5.2 GeneralizedTime: YYYYMMDDHHMMSSZ (15 bytes)
        0x18 => {
            if body.len() != 15 || body[14] != b'Z' {
                return Err(ProtoError::CertError(
                    "invalid GeneralizedTime format".into(),
                ));
            }
            let yyyy = i64::from(parse_ascii_digits(&body[0..4])?);
            (yyyy, &body[4..14])
        }
        _ => {
            return Err(ProtoError::CertError(
                "X.509 Validity time must be UTCTime or GeneralizedTime".into(),
            ));
        }
    };
    let month = parse_ascii_digits(&rest[0..2])?;
    let day = parse_ascii_digits(&rest[2..4])?;
    let hour = parse_ascii_digits(&rest[4..6])?;
    let minute = parse_ascii_digits(&rest[6..8])?;
    let second = parse_ascii_digits(&rest[8..10])?;

    let max_day = days_in_month(year, month);
    if !(1..=12).contains(&month)
        || day == 0
        || day > max_day
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(ProtoError::CertError(
            "out-of-range X.509 calendar field".into(),
        ));
    }
    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

fn parse_x509_leaf(cert_der: &[u8]) -> Result<ParsedLeafCert<'_>, ProtoError> {
    let (tag, _, cert_seq, rem) = read_der_tlv(cert_der)?;
    if tag != 0x30 || !rem.is_empty() {
        return Err(ProtoError::CertError(
            "outer X.509 must be a single SEQUENCE with no trailing bytes".into(),
        ));
    }
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (tbs_tag, _, mut cursor, cert_rest) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return Err(ProtoError::CertError(
            "TBSCertificate must be a SEQUENCE".into(),
        ));
    }
    let (sig_alg_tag, _, _, cert_rest) = read_der_tlv(cert_rest)?;
    if sig_alg_tag != 0x30 {
        return Err(ProtoError::CertError(
            "Certificate signatureAlgorithm must be a SEQUENCE".into(),
        ));
    }
    let (sig_val_tag, _, _, cert_rem) = read_der_tlv(cert_rest)?;
    if sig_val_tag != 0x03 || !cert_rem.is_empty() {
        return Err(ProtoError::CertError(
            "Certificate signatureValue must be a final BIT STRING with no trailing bytes".into(),
        ));
    }

    // Optional explicit [0] version tag (0xa0) containing a single INTEGER (0x02)
    if cursor.first() == Some(&0xa0) {
        let (_, _, v_inner, rest) = read_der_tlv(cursor)?;
        let (v_tag, _, _, v_rem) = read_der_tlv(v_inner)?;
        if v_tag != 0x02 || !v_rem.is_empty() {
            return Err(ProtoError::CertError(
                "TBSCertificate version must be a single INTEGER".into(),
            ));
        }
        cursor = rest;
    }

    // 1. serialNumber (INTEGER 0x02)
    let (serial_tag, _, _, rest) = read_der_tlv(cursor)?;
    if serial_tag != 0x02 {
        return Err(ProtoError::CertError(
            "TBSCertificate serialNumber must be an INTEGER".into(),
        ));
    }
    cursor = rest;

    // 2. signature (AlgorithmIdentifier SEQUENCE 0x30)
    let (tbs_sig_tag, _, _, rest) = read_der_tlv(cursor)?;
    if tbs_sig_tag != 0x30 {
        return Err(ProtoError::CertError(
            "TBSCertificate signature must be a SEQUENCE".into(),
        ));
    }
    cursor = rest;

    // 3. issuer (Name SEQUENCE 0x30)
    let (issuer_tag, _, _, rest) = read_der_tlv(cursor)?;
    if issuer_tag != 0x30 {
        return Err(ProtoError::CertError(
            "TBSCertificate issuer must be a SEQUENCE".into(),
        ));
    }
    cursor = rest;

    // 4. validity (Validity SEQUENCE 0x30 { notBefore, notAfter })
    let (val_tag, _, val_body, rest) = read_der_tlv(cursor)?;
    if val_tag != 0x30 {
        return Err(ProtoError::CertError(
            "TBSCertificate validity must be a SEQUENCE".into(),
        ));
    }
    let (nb_tag, _, nb_body, val_rest) = read_der_tlv(val_body)?;
    let (na_tag, _, na_body, val_rem) = read_der_tlv(val_rest)?;
    if !val_rem.is_empty() {
        return Err(ProtoError::CertError(
            "trailing bytes inside TBSCertificate validity".into(),
        ));
    }
    let not_before_unix = parse_x509_time(nb_tag, nb_body)?;
    let not_after_unix = parse_x509_time(na_tag, na_body)?;
    if not_before_unix > not_after_unix {
        return Err(ProtoError::CertError(
            "TBSCertificate validity has notBefore > notAfter".into(),
        ));
    }
    cursor = rest;

    // 5. subject (Name SEQUENCE 0x30)
    let (subj_tag, _, _, rest) = read_der_tlv(cursor)?;
    if subj_tag != 0x30 {
        return Err(ProtoError::CertError(
            "TBSCertificate subject must be a SEQUENCE".into(),
        ));
    }
    cursor = rest;

    // 6. subjectPublicKeyInfo (SEQUENCE 0x30 { algorithm SEQUENCE, subjectPublicKey BIT STRING })
    let (spki_tag, spki_full, spki_body, rest) = read_der_tlv(cursor)?;
    if spki_tag != 0x30 {
        return Err(ProtoError::CertError(
            "SubjectPublicKeyInfo must be a SEQUENCE".into(),
        ));
    }
    let (spki_alg_tag, _, _, spki_rest) = read_der_tlv(spki_body)?;
    let (spki_key_tag, _, _, spki_rem) = read_der_tlv(spki_rest)?;
    if spki_alg_tag != 0x30 || spki_key_tag != 0x03 || !spki_rem.is_empty() {
        return Err(ProtoError::CertError(
            "malformed SubjectPublicKeyInfo structure".into(),
        ));
    }
    cursor = rest;

    // Optional trailing fields in strict RFC 5280 ascending tag order: [1], [2], [3]
    if cursor.first() == Some(&0x81) {
        let (_, _, _, rest) = read_der_tlv(cursor)?;
        cursor = rest;
    }
    if cursor.first() == Some(&0x82) {
        let (_, _, _, rest) = read_der_tlv(cursor)?;
        cursor = rest;
    }
    if cursor.first() == Some(&0xa3) {
        let (_, _, ext_inner, rest) = read_der_tlv(cursor)?;
        let (ext_seq_tag, _, _, ext_rem) = read_der_tlv(ext_inner)?;
        if ext_seq_tag != 0x30 || !ext_rem.is_empty() {
            return Err(ProtoError::CertError(
                "TBSCertificate extensions must wrap a single SEQUENCE".into(),
            ));
        }
        cursor = rest;
    }
    if !cursor.is_empty() {
        return Err(ProtoError::CertError(
            "unexpected trailing bytes in TBSCertificate".into(),
        ));
    }

    Ok(ParsedLeafCert {
        spki_der: spki_full,
        not_before_unix,
        not_after_unix,
    })
}

fn enforce_leaf_validity(leaf: &ParsedLeafCert<'_>, now: UnixTime) -> Result<(), TlsError> {
    let now_secs = i64::try_from(now.as_secs())
        .map_err(|_| TlsError::General("system clock out of range".into()))?;
    if now_secs < leaf.not_before_unix {
        return Err(TlsError::InvalidCertificate(CertificateError::NotValidYet));
    }
    if now_secs > leaf.not_after_unix {
        return Err(TlsError::InvalidCertificate(CertificateError::Expired));
    }
    Ok(())
}

/// Extract the exact raw DER bytes of `SubjectPublicKeyInfo` from any X.509 certificate.
pub fn extract_spki_der(cert_der: &[u8]) -> Result<&[u8], ProtoError> {
    Ok(parse_x509_leaf(cert_der)?.spki_der)
}

/// Compute lowercase 64-hex SHA-256 of an X.509 certificate's `SubjectPublicKeyInfo`.
pub fn cert_spki_sha256_hex(cert_der: &[u8]) -> Result<String, ProtoError> {
    let spki = extract_spki_der(cert_der)?;
    Ok(encode_hex_lower(&Sha256::digest(spki)))
}

/// Parse PEM certificate chain bytes into `Vec<CertificateDer<'static>>`.
pub fn parse_certs_pem(pem_bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, ProtoError> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = item.map_err(|e| ProtoError::CertError(format!("invalid cert PEM: {e}")))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(ProtoError::CertError("no PEM certificates found".into()));
    }
    Ok(certs)
}

/// Parse a PEM PKCS#8 / SEC1 / PKCS#1 private key into `PrivateKeyDer<'static>`.
pub fn parse_private_key_pem(pem_bytes: &[u8]) -> Result<PrivateKeyDer<'static>, ProtoError> {
    PrivateKeyDer::from_pem_slice(pem_bytes)
        .map_err(|e| ProtoError::CertError(format!("invalid private key PEM: {e}")))
}

// ---------------------------------------------------------------------------
// Custom `rustls` Verifiers: SPKI-Pinned Server & Optional-mTLS Client
// ---------------------------------------------------------------------------

/// `rustls` server certificate verifier that enforces exact SHA-256 SPKI pinning
/// (plus full TLS 1.3 handshake signature verification, and optional WebPKI chain verification).
#[derive(Debug)]
pub struct PinnedSpkiServerVerifier {
    expected_spki_sha256: [u8; 32],
    webpki: Option<Arc<dyn ServerCertVerifier>>,
    provider: Arc<CryptoProvider>,
}

impl PinnedSpkiServerVerifier {
    pub fn new(
        expected_spki_sha256_hex: &str,
        require_webpki: bool,
    ) -> Result<Self, ProtoError> {
        let raw = decode_hex(expected_spki_sha256_hex)?;
        if raw.len() != 32 {
            return Err(ProtoError::CertError(
                "pinned SPKI SHA-256 must be 64 hex chars".into(),
            ));
        }
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&raw);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let webpki = if require_webpki {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let v = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::clone(&provider),
            )
            .build()
            .map_err(|e| ProtoError::CertError(format!("build WebPki verifier: {e}")))?;
            Some(v as Arc<dyn ServerCertVerifier>)
        } else {
            None
        };
        Ok(Self {
            expected_spki_sha256: expected,
            webpki,
            provider,
        })
    }
}

impl ServerCertVerifier for PinnedSpkiServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if let Some(ref webpki) = self.webpki {
            webpki.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        }
        let leaf =
            parse_x509_leaf(end_entity.as_ref()).map_err(|e| TlsError::General(e.to_string()))?;
        // Always enforce notBefore <= now <= notAfter on the leaf cert, even when require_webpki == false.
        enforce_leaf_validity(&leaf, now)?;
        let digest = Sha256::digest(leaf.spki_der);
        if !ct_eq(digest.as_slice(), &self.expected_spki_sha256) {
            return Err(TlsError::General(
                "server certificate SPKI SHA-256 pin mismatch".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Optional-mTLS client certificate verifier for `cm-server`:
/// - `offer_client_auth()` returns `true` only when `allowed_spki_pins` is non-empty.
/// - `client_auth_mandatory() == false` so unauthenticated scanners complete TLS
///   and receive the static decoy site (zero TLS-alert fingerprinting!).
/// - `verify_client_cert` validates X.509 DER structure and validity window so TLS 1.3
///   `CertificateVerify` runs, WITHOUT rejecting unpinned certificates at the TLS layer
///   (defeating active-prober dummy-cert TLS-alert oracles). Callers MUST check
///   [`Self::is_pinned_cert`] after the handshake to authorize tunnel endpoints.
#[derive(Debug)]
pub struct OptionalPinnedClientVerifier {
    allowed_spki_pins: Vec<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl OptionalPinnedClientVerifier {
    pub fn new(allowed_spki_hex: &[String]) -> Result<Self, ProtoError> {
        let mut pins = Vec::with_capacity(allowed_spki_hex.len());
        for hex in allowed_spki_hex {
            let raw = decode_hex(hex)?;
            if raw.len() != 32 {
                return Err(ProtoError::CertError(
                    "client SPKI SHA-256 pin must be 64 hex chars".into(),
                ));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw);
            pins.push(arr);
        }
        Ok(Self {
            allowed_spki_pins: pins,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        })
    }

    /// Constant-time check against every configured SPKI pin (no early short-circuit).
    pub fn is_pinned_cert(&self, cert: &CertificateDer<'_>) -> bool {
        let Ok(spki) = extract_spki_der(cert.as_ref()) else {
            return false;
        };
        let digest = Sha256::digest(spki);
        let mut matched = 0u8;
        for pin in &self.allowed_spki_pins {
            matched |= u8::from(ct_eq(digest.as_slice(), pin));
        }
        matched != 0
    }
}

impl ClientCertVerifier for OptionalPinnedClientVerifier {
    fn offer_client_auth(&self) -> bool {
        !self.allowed_spki_pins.is_empty()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // Return empty hints so we never leak our CA/client identity to scanners!
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        // Validate X.509 DER structure and certificate validity so TLS 1.3 CertificateVerify
        // runs, while deliberately NOT failing the TLS handshake on unpinned certificates so
        // active probers sending a dummy client cert get the decoy website instead of a TLS alert.
        let leaf =
            parse_x509_leaf(end_entity.as_ref()).map_err(|e| TlsError::General(e.to_string()))?;
        enforce_leaf_validity(&leaf, now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    #[test]
    fn ed25519_cert_generation_uses_utctime_and_spki_pin_roundtrip() {
        let gen = generate_ed25519_cert(
            "tunnel.example.com",
            &["tunnel.example.com", "localhost"],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            true,
        )
        .expect("generate cert");

        // Confirm validity dates are RFC 5280 UTCTime (tag 0x17), NOT GeneralizedTime.
        let (_, _, cert_seq, _) = read_der_tlv(&gen.cert_der).unwrap();
        let (_, _, tbs_body, _) = read_der_tlv(cert_seq).unwrap();
        let (_, _, _, rest) = read_der_tlv(tbs_body).unwrap(); // version [0]
        let (_, _, _, rest) = read_der_tlv(rest).unwrap(); // serial
        let (_, _, _, rest) = read_der_tlv(rest).unwrap(); // signature
        let (_, _, _, rest) = read_der_tlv(rest).unwrap(); // issuer
        let (val_tag, _, val_body, _) = read_der_tlv(rest).unwrap(); // validity
        assert_eq!(val_tag, 0x30);
        let (nb_tag, _, nb_body, val_rest) = read_der_tlv(val_body).unwrap();
        let (na_tag, _, na_body, val_rem) = read_der_tlv(val_rest).unwrap();
        assert!(val_rem.is_empty());
        assert_eq!(nb_tag, 0x17, "notBefore must be UTCTime (0x17)");
        assert_eq!(na_tag, 0x17, "notAfter must be UTCTime (0x17)");
        assert_eq!(nb_body, b"250101000000Z");
        assert_eq!(na_body, b"350101000000Z");

        let parsed_certs = parse_certs_pem(gen.cert_pem.as_bytes()).expect("parse cert pem");
        assert_eq!(parsed_certs.len(), 1);
        assert_eq!(parsed_certs[0].as_ref(), gen.cert_der.as_slice());
        // Verify generated UTCTime X.509 v3 cert parses cleanly under strict rustls-webpki too!
        assert!(
            webpki::EndEntityCert::try_from(&parsed_certs[0]).is_ok(),
            "generated UTCTime Ed25519 cert must be accepted by rustls-webpki"
        );

        let _key = parse_private_key_pem(gen.key_pem.expose()).expect("parse key pem");
        let extracted = cert_spki_sha256_hex(parsed_certs[0].as_ref()).expect("extract spki");
        assert_eq!(extracted, gen.spki_sha256_hex);
        assert_eq!(extracted.len(), 64);

        // Pin verifier accepts matching cert at valid timestamp (2026-06-01) and rejects wrong pin.
        let valid_now = UnixTime::since_unix_epoch(Duration::from_secs(1_780_272_000));
        let ok_verifier = PinnedSpkiServerVerifier::new(&gen.spki_sha256_hex, false).unwrap();
        let sn = ServerName::try_from("tunnel.example.com").unwrap();
        assert!(ok_verifier
            .verify_server_cert(&parsed_certs[0], &[], &sn, &[], valid_now)
            .is_ok());

        let bad_verifier = PinnedSpkiServerVerifier::new(&"0".repeat(64), false).unwrap();
        assert!(bad_verifier
            .verify_server_cert(&parsed_certs[0], &[], &sn, &[], valid_now)
            .is_err());
    }

    #[test]
    fn pinned_server_verifier_enforces_not_before_and_not_after_without_webpki() {
        // Cert valid from 2025-01-01 to 2026-01-01 UTC (UTCTime).
        let cert = generate_ed25519_cert_with_validity(
            "exp.example.com",
            &["exp.example.com"],
            &[],
            true,
            der_utc_time("250101000000Z"),
            der_utc_time("260101000000Z"),
        )
        .unwrap();
        let der = CertificateDer::from(cert.cert_der.clone());
        let verifier = PinnedSpkiServerVerifier::new(&cert.spki_sha256_hex, false).unwrap();
        let sn = ServerName::try_from("exp.example.com").unwrap();

        // 2025-01-01T00:00:00Z == 1_735_689_600
        // 2026-01-01T00:00:00Z == 1_767_225_600
        let before = UnixTime::since_unix_epoch(Duration::from_secs(1_735_689_599));
        let at_start = UnixTime::since_unix_epoch(Duration::from_secs(1_735_689_600));
        let at_end = UnixTime::since_unix_epoch(Duration::from_secs(1_767_225_600));
        let expired = UnixTime::since_unix_epoch(Duration::from_secs(1_767_225_601));

        assert!(matches!(
            verifier.verify_server_cert(&der, &[], &sn, &[], before),
            Err(TlsError::InvalidCertificate(CertificateError::NotValidYet))
        ));
        assert!(verifier
            .verify_server_cert(&der, &[], &sn, &[], at_start)
            .is_ok());
        assert!(verifier
            .verify_server_cert(&der, &[], &sn, &[], at_end)
            .is_ok());
        assert!(matches!(
            verifier.verify_server_cert(&der, &[], &sn, &[], expired),
            Err(TlsError::InvalidCertificate(CertificateError::Expired))
        ));

        // GeneralizedTime (year >= 2050) also parses and enforces bounds accurately.
        let future_cert = generate_ed25519_cert_with_validity(
            "gen.example.com",
            &["gen.example.com"],
            &[],
            true,
            der_generalized_time("20250101000000Z"),
            der_generalized_time("20550228235959Z"),
        )
        .unwrap();
        let future_der = CertificateDer::from(future_cert.cert_der);
        let future_verifier =
            PinnedSpkiServerVerifier::new(&future_cert.spki_sha256_hex, false).unwrap();
        assert!(future_verifier
            .verify_server_cert(&future_der, &[], &sn, &[], at_start)
            .is_ok());
        assert!(matches!(
            future_verifier.verify_server_cert(&future_der, &[], &sn, &[], before),
            Err(TlsError::InvalidCertificate(CertificateError::NotValidYet))
        ));
    }

    #[test]
    fn strict_der_parser_rejects_high_tag_non_minimal_lengths_and_trailing_bytes() {
        // High-tag-number form (tag & 0x1f == 0x1f) rejected.
        assert!(read_der_tlv(&[0x1f, 0x01, 0x00]).is_err());
        assert!(read_der_tlv(&[0x3f, 0x01, 0x00]).is_err());

        // Non-minimal DER lengths rejected: long form for len < 128, leading zero byte, indefinite length.
        assert!(read_der_tlv(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).is_err());
        let mut leading_zero = vec![0x04, 0x82, 0x00, 0x80];
        leading_zero.resize(4 + 0x80, 0xaa);
        assert!(read_der_tlv(&leading_zero).is_err());
        assert!(read_der_tlv(&[0x30, 0x80, 0x00, 0x00]).is_err());

        // Trailing bytes after a valid certificate rejected.
        let gen = generate_ed25519_cert("strict.example.com", &[], &[], true).unwrap();
        let mut trailing = gen.cert_der.clone();
        trailing.push(0x00);
        assert!(extract_spki_der(&trailing).is_err());

        // Wrong TBS field tag (e.g. OCTET STRING instead of INTEGER for serial) rejected.
        let bad_tbs = der_seq(&[
            der_octet_string(&[0x01]), // wrong tag for serialNumber (must be 0x02)
            der_seq(&[]),
            der_seq(&[]),
            der_seq(&[der_utc_time("250101000000Z"), der_utc_time("350101000000Z")]),
            der_seq(&[]),
            der_seq(&[der_seq(&[]), der_bit_string(&[0u8; 32])]),
        ]);
        let bad_cert = der_seq(&[bad_tbs, der_seq(&[]), der_bit_string(&[0u8; 64])]);
        assert!(extract_spki_der(&bad_cert).is_err());

        // Unexpected trailing bytes inside TBSCertificate rejected.
        let trailing_tbs = der_seq(&[
            der_integer_positive(&[0x01]),
            der_seq(&[]),
            der_seq(&[]),
            der_seq(&[der_utc_time("250101000000Z"), der_utc_time("350101000000Z")]),
            der_seq(&[]),
            der_seq(&[der_seq(&[]), der_bit_string(&[0u8; 32])]),
            der_octet_string(&[0xde, 0xad]), // unexpected trailing element inside TBS
        ]);
        let trailing_tbs_cert = der_seq(&[trailing_tbs, der_seq(&[]), der_bit_string(&[0u8; 64])]);
        assert!(extract_spki_der(&trailing_tbs_cert).is_err());
    }

    #[test]
    fn optional_pinned_client_verifier_avoids_tls_alert_oracle_and_checks_pins() {
        let pinned_a = generate_ed25519_cert("client-a", &[], &[], false).unwrap();
        let pinned_b = generate_ed25519_cert("client-b", &[], &[], false).unwrap();
        let unpinned = generate_ed25519_cert("prober-dummy", &[], &[], false).unwrap();
        let expired = generate_ed25519_cert_with_validity(
            "expired-client",
            &[],
            &[],
            false,
            der_utc_time("200101000000Z"),
            der_utc_time("210101000000Z"),
        )
        .unwrap();

        let empty_verifier = OptionalPinnedClientVerifier::new(&[]).unwrap();
        assert!(!empty_verifier.offer_client_auth());
        assert!(!empty_verifier.client_auth_mandatory());
        assert!(!empty_verifier.is_pinned_cert(&CertificateDer::from(pinned_a.cert_der.clone())));

        let verifier = OptionalPinnedClientVerifier::new(&[
            pinned_a.spki_sha256_hex.clone(),
            pinned_b.spki_sha256_hex.clone(),
        ])
        .unwrap();
        assert!(verifier.offer_client_auth());
        assert!(!verifier.client_auth_mandatory());

        let valid_now = UnixTime::since_unix_epoch(Duration::from_secs(1_780_272_000));
        let unpinned_der = CertificateDer::from(unpinned.cert_der);
        let pinned_a_der = CertificateDer::from(pinned_a.cert_der);
        let pinned_b_der = CertificateDer::from(pinned_b.cert_der);
        let expired_der = CertificateDer::from(expired.cert_der);

        // Active prober sending an unpinned dummy cert MUST NOT trigger a fatal TLS alert!
        assert!(verifier
            .verify_client_cert(&unpinned_der, &[], valid_now)
            .is_ok());
        // Application-level authorization via is_pinned_cert rejects the unpinned cert and accepts both pins.
        assert!(!verifier.is_pinned_cert(&unpinned_der));
        assert!(verifier.is_pinned_cert(&pinned_a_der));
        assert!(verifier.is_pinned_cert(&pinned_b_der));

        // Expired client cert is still rejected.
        assert!(matches!(
            verifier.verify_client_cert(&expired_der, &[], valid_now),
            Err(TlsError::InvalidCertificate(CertificateError::Expired))
        ));
    }

    #[test]
    fn ecdsa_p256_cert_parses_pins_and_completes_tls13_handshake() {
        let cert = generate_ecdsa_p256_cert(
            "cm-vmac.local",
            &["cm-vmac.local"],
            &["127.0.0.1".parse().unwrap()],
            true,
        )
        .unwrap();

        let certs = parse_certs_pem(cert.cert_pem.as_bytes()).unwrap();
        let key = parse_private_key_pem(cert.key_pem.expose()).unwrap();
        assert_eq!(certs.len(), 1);
        let extracted_spki = extract_spki_der(&certs[0]).unwrap();
        assert_eq!(
            encode_hex_lower(&Sha256::digest(extracted_spki)),
            cert.spki_sha256_hex
        );

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let verifier = Arc::new(
            PinnedSpkiServerVerifier::new(&cert.spki_sha256_hex, false).unwrap(),
        );
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth(),
        );

        let server_name = ServerName::try_from("cm-vmac.local").unwrap().to_owned();
        let mut client = rustls::ClientConnection::new(client_cfg, server_name).unwrap();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();

        let mut buf = Vec::new();
        for _ in 0..16 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            buf.clear();
            client.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                server.read_tls(&mut buf.as_slice()).unwrap();
                server.process_new_packets().unwrap();
            }
            buf.clear();
            server.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                client.read_tls(&mut buf.as_slice()).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
        assert_eq!(client.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    }
}

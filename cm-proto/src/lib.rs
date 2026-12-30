//! Shared protocol, cryptography/pinning, anti-SSRF validation, and URI/profile
//! definitions for Claude Monitor's self-developed `CM-Tunnel v1` (`cm-proto`).
//!
//! Zero GPL dependencies: built exclusively on MIT / Apache-2.0 / ISC crates
//! (`rustls`, `ring`, `sha2`, `hmac`, `tokio`, `serde`).

pub mod auth;
pub mod cert;
pub mod chain;
pub mod policy;
pub mod ssrf;
pub mod uri;
pub mod wire;

use std::fmt;

/// Protocol version number for `CM-Tunnel v1`.
pub const CM_PROTOCOL_VERSION: u32 = 1;

/// Unified error type across wire decoding, auth, certificate pinning, and SSRF checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    InvalidInput(String),
    FrameTooLarge { len: usize, max: usize },
    UnexpectedEof(String),
    InvalidTarget(String),
    SsrfBlocked(String),
    AuthFailed(String),
    ReplayDetected,
    CertError(String),
    Io(String),
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid protocol input: {m}"),
            Self::FrameTooLarge { len, max } => write!(f, "frame length {len} exceeds max {max}"),
            Self::UnexpectedEof(m) => write!(f, "unexpected EOF: {m}"),
            Self::InvalidTarget(m) => write!(f, "invalid target: {m}"),
            Self::SsrfBlocked(m) => write!(f, "SSRF policy blocked target: {m}"),
            Self::AuthFailed(m) => write!(f, "authentication failed: {m}"),
            Self::ReplayDetected => f.write_str("replayed authentication nonce rejected"),
            Self::CertError(m) => write!(f, "certificate/pinning error: {m}"),
            Self::Io(m) => write!(f, "protocol I/O error: {m}"),
        }
    }
}

impl std::error::Error for ProtoError {}

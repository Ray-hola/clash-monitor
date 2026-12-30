//! Layer-2 upstream mode, redacted credentials, minimal fail-closed HTTP `CONNECT`
//! parser, and RFC 1928 / RFC 1929 authenticated SOCKS5 upstream dialer & bridge
//! for Claude Monitor 0.7 (`cfc-gateway`).
//!
//! Architectural contracts (`docs/M-1-ARCHITECTURE-DECISIONS.md` §2.2, §9.4):
//! - External Clash Verge Rev TUN mode (`UpstreamMode::ExternalPlain { port }`,
//!   default `7893`): transparent L4 TCP forwarding with zero protocol parsing.
//! - Built-in Managed Mihomo App-Scope mode (`UpstreamMode::ManagedAuth { port, creds }`,
//!   default `17893`):
//!   * Minimal fail-closed HTTP `CONNECT` parser backed by `httparse 1.10.1`:
//!     - Header block strictly bounded to `<= 16 KiB` and `<= 64` headers.
//!     - Strict CRLF line endings (rejects leading empty lines, bare CR, bare LF).
//!     - Bounded `5s` handshake timeout tracked against sleep-advancing
//!       `CLOCK_MONOTONIC` ([`crate::clock::Clock`]) — NEVER `std::time::Instant`.
//!     - Strips all client `Proxy-Authorization` headers (never relayed).
//!     - Rejects non-zero or duplicate `Content-Length` and any `Transfer-Encoding`.
//!     - Rejects loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`),
//!       unspecified (`0.0.0.0/8`, `::`), link-local (`169.254.0.0/16`, `fe80::/10`),
//!       broadcast/multicast, non-canonical numeric IP bypasses, and `localhost` targets.
//!     - Strict `CONNECT`-only default: returns exact
//!       `HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`
//!       on plaintext HTTP methods (`GET`, `POST`, `HEAD`, etc.).
//!   * Binary RFC 1928 / RFC 1929 SOCKS5 upstream dialer
//!     ([`socks5_connect_authenticated`]):
//!     - Offers ONLY authentication method `0x02` (username/password).
//!     - Fails closed if upstream replies `0x00` (unauthenticated), `0xFF`, or
//!       any method other than `0x02`.
//!     - Sends RFC 1929 subnegotiation (`0x01`), verifies status `0x00`.
//!     - Sends `CMD=0x01 CONNECT` with `ATYP=0x03` (domain name — ZERO local DNS!)
//!       or `ATYP=0x01`/`0x04` for IP literals, verifies reply `0x00`, and drains
//!       the upstream bound address.
//!   * Client-side SOCKS5 `0x00` (no auth) -> upstream `0x02` (RFC 1929) bridging,
//!     accepting `CMD=0x01 CONNECT` only and rejecting `BIND (0x02)` and
//!     `UDP ASSOCIATE (0x03)`.
//!   * Unknown first bytes are rejected fail-closed with zero bytes sent.
//!   * NEVER relays `407 Proxy Authentication Required` or `Proxy-Authenticate`
//!     to any client under any failure mode.

use crate::clock::{Clock, SystemMonotonicClock};
use crate::ipc::{ct_eq_slices, IpcError, SessionSecret, MAX_SECRET_LEN};
use crate::types::{
    MonotonicNs, EXTERNAL_UPSTREAM_PORT, MANAGED_UPSTREAM_PORT, NS_PER_SEC,
};
use std::fmt;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// ---------------------------------------------------------------------------
// Wire Bounds, Protocol Constants & Fixed HTTP Responses
// ---------------------------------------------------------------------------

/// Maximum permitted HTTP `CONNECT` header block size (`16 KiB`).
pub const MAX_CONNECT_HEADER_BYTES: usize = 16 * 1024;

/// Maximum permitted number of HTTP headers in a `CONNECT` request.
pub const MAX_CONNECT_HEADERS: usize = 64;

/// Default Layer-2 handshake timeout in nanoseconds (`5s`, sleep-advancing).
pub const HANDSHAKE_TIMEOUT_NS: MonotonicNs = 5 * NS_PER_SEC;

/// Default Layer-2 handshake timeout as a [`Duration`] (`5s`).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// RFC 1928 SOCKS version 5 identifier.
pub const SOCKS5_VERSION: u8 = 0x05;

/// RFC 1928 SOCKS5 authentication method: No Authentication Required.
pub const SOCKS5_AUTH_NONE: u8 = 0x00;

/// RFC 1928 / RFC 1929 SOCKS5 authentication method: Username/Password.
pub const SOCKS5_AUTH_USERPASS: u8 = 0x02;

/// RFC 1928 SOCKS5 authentication method: No Acceptable Methods.
pub const SOCKS5_AUTH_NO_ACCEPTABLE: u8 = 0xFF;

/// RFC 1929 username/password subnegotiation version.
pub const SOCKS5_USERPASS_VERSION: u8 = 0x01;

/// RFC 1929 authentication success status.
pub const SOCKS5_AUTH_STATUS_OK: u8 = 0x00;

/// RFC 1928 SOCKS5 command: `CONNECT`.
pub const SOCKS5_CMD_CONNECT: u8 = 0x01;

/// RFC 1928 SOCKS5 command: `BIND` (rejected).
pub const SOCKS5_CMD_BIND: u8 = 0x02;

/// RFC 1928 SOCKS5 command: `UDP ASSOCIATE` (rejected).
pub const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;

/// RFC 1928 address types.
pub const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

/// RFC 1928 reply codes.
pub const SOCKS5_REP_SUCCEEDED: u8 = 0x00;
pub const SOCKS5_REP_GENERAL_FAILURE: u8 = 0x01;
pub const SOCKS5_REP_NOT_ALLOWED: u8 = 0x02;
pub const SOCKS5_REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const SOCKS5_REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

/// Exact response returned on plaintext HTTP methods (`CONNECT`-only default).
pub const HTTP_405_RESPONSE: &[u8] =
    b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

/// Successful HTTP `CONNECT` tunnel establishment response.
pub const HTTP_200_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

const HTTP_400_RESPONSE: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

const HTTP_403_RESPONSE: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

const HTTP_408_RESPONSE: &[u8] =
    b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

const HTTP_431_RESPONSE: &[u8] =
    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

const HTTP_502_RESPONSE: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

const HTTP_504_RESPONSE: &[u8] =
    b"HTTP/1.1 504 Gateway Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

const REDACTED_TEXT: &str = "[REDACTED]";

// ---------------------------------------------------------------------------
// Volatile Zeroization Helpers
// ---------------------------------------------------------------------------

/// Overwrite every byte of `bytes` with `0x00` using volatile writes followed
/// by a compiler fence so the optimizer cannot elide dead stores on `Drop`.
#[inline(never)]
pub(crate) fn volatile_zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed `&mut u8`.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite the entire allocated capacity (`0..capacity`) of `vec` with `0x00`
/// using volatile writes followed by a compiler fence, then clear `vec`.
#[inline(never)]
pub(crate) fn volatile_zeroize_vec(vec: &mut Vec<u8>) {
    let cap = vec.capacity();
    if cap > 0 {
        let ptr = vec.as_mut_ptr();
        for i in 0..cap {
            // SAFETY: `0..cap` lies strictly within `vec`'s owned heap allocation
            // of `u8` (alignment 1, no drop glue). Volatile zeroes are immediately
            // followed by `clear()`, leaving length 0 and valid spare capacity.
            unsafe {
                std::ptr::write_volatile(ptr.add(i), 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
    vec.clear();
}

/// Overwrite all allocated bytes (`0..capacity`) of `s` with NUL (`0x00`) using
/// volatile writes, then clear the string.
#[inline(never)]
pub(crate) fn volatile_zeroize_string(s: &mut String) {
    // SAFETY: `volatile_zeroize_vec` zeroes `0..capacity` and sets length to 0,
    // which is always valid UTF-8.
    let vec = unsafe { s.as_mut_vec() };
    volatile_zeroize_vec(vec);
}

/// Owned byte buffer that performs full-capacity volatile zeroization on `Drop`.
pub(crate) struct ZeroizingBuf(Vec<u8>);

impl ZeroizingBuf {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    pub(crate) fn from_vec_min_capacity(mut v: Vec<u8>, min_cap: usize) -> Self {
        if v.capacity() >= min_cap {
            Self(v)
        } else {
            let mut dst = Vec::with_capacity(min_cap.max(v.len()));
            dst.extend_from_slice(&v);
            volatile_zeroize_vec(&mut v);
            Self(dst)
        }
    }

    pub(crate) fn push(&mut self, b: u8) {
        self.0.push(b);
    }

    pub(crate) fn extend_from_slice(&mut self, slice: &[u8]) {
        self.0.extend_from_slice(slice);
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }

    pub(crate) fn as_mut_vec_for_drain(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        volatile_zeroize_vec(&mut self.0);
    }
}

/// Fixed-size stack/future array that performs volatile zeroization on `Drop`.
pub(crate) struct ZeroizingArray<const N: usize>(pub(crate) [u8; N]);

impl<const N: usize> ZeroizingArray<N> {
    pub(crate) const fn zeroed() -> Self {
        Self([0u8; N])
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl<const N: usize> Drop for ZeroizingArray<N> {
    fn drop(&mut self) {
        volatile_zeroize_bytes(&mut self.0);
    }
}

/// Owned `String` guard that performs full-capacity volatile zeroization on `Drop`.
pub(crate) struct ZeroizingString(String);

impl ZeroizingString {
    pub(crate) fn new(s: String) -> Self {
        Self(s)
    }

    pub(crate) fn into_inner(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.0);
    }
}

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

/// Structured Layer-2 error type.
///
/// Security invariant: NEVER embeds username, password, `Proxy-Authorization`
/// values, or `407`/`Proxy-Authenticate` directives in any variant or formatted
/// output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layer2Error {
    /// Invalid credential username or password.
    InvalidCredentials(&'static str),
    /// Invalid upstream loopback port (e.g. `0`).
    InvalidUpstreamPort,
    /// Client disconnected before sending a complete handshake.
    UnexpectedEof,
    /// Client sent an unrecognized leading byte (rejected with 0 bytes written).
    UnknownProtocolByte(u8),
    /// HTTP header block exceeded [`MAX_CONNECT_HEADER_BYTES`] (16 KiB).
    HeaderTooLarge { limit: usize },
    /// HTTP request contained more than [`MAX_CONNECT_HEADERS`] (64) headers.
    TooManyHeaders { limit: usize },
    /// Malformed HTTP request line, CRLF violation, or forbidden framing header.
    InvalidHttp(&'static str),
    /// Client sent a plaintext HTTP method instead of `CONNECT` (returns 405).
    MethodNotAllowed(String),
    /// Malformed `CONNECT` authority or SOCKS5 target address/port.
    InvalidTarget(&'static str),
    /// Destination is loopback, unspecified, link-local, multicast/broadcast, or `localhost`.
    ForbiddenTarget(&'static str),
    /// Client-side handshake exceeded the 5s monotonic timeout.
    ClientHandshakeTimeout,
    /// Upstream dial or SOCKS5 handshake exceeded the 5s monotonic timeout.
    UpstreamHandshakeTimeout,
    /// Client SOCKS5 greeting did not offer method `0x00` (no-auth).
    ClientSocks5NoAcceptableAuth,
    /// Client SOCKS5 request used a disallowed command (e.g. `BIND 0x02` or `UDP ASSOCIATE 0x03`).
    UnsupportedSocks5Command(u8),
    /// Client or upstream SOCKS5 frame used an unsupported address type.
    UnsupportedSocks5Atyp(u8),
    /// Client SOCKS5 framing violation.
    ClientSocks5Protocol(&'static str),
    /// Upstream SOCKS5 replied `0x00` (unauthenticated) when `0x02` was required — fail closed!
    UpstreamUnauthenticated,
    /// Upstream SOCKS5 replied `0xFF` (no acceptable authentication methods).
    UpstreamNoAcceptableAuth,
    /// Upstream SOCKS5 selected an unexpected authentication method byte.
    UpstreamUnexpectedAuthMethod(u8),
    /// Upstream RFC 1929 username/password authentication failed (status != `0x00`).
    UpstreamAuthFailed(u8),
    /// Upstream SOCKS5 `CONNECT` command failed with non-zero reply code.
    UpstreamConnectRejected(u8),
    /// Upstream SOCKS5 framing or version violation.
    UpstreamSocks5Protocol(&'static str),
    /// Transport I/O error (sanitized string message).
    Io(String),
}

impl Layer2Error {
    /// Map a Layer-2 error to the static HTTP response to send back to an HTTP
    /// client, or `None` when the connection must be closed with zero bytes sent.
    ///
    /// Invariant: NEVER returns `407 Proxy Authentication Required` or any
    /// `Proxy-Authenticate` header.
    pub const fn http_client_response(&self) -> Option<&'static [u8]> {
        match self {
            Self::MethodNotAllowed(_) => Some(HTTP_405_RESPONSE),
            Self::HeaderTooLarge { .. } | Self::TooManyHeaders { .. } => Some(HTTP_431_RESPONSE),
            Self::InvalidHttp(_) | Self::InvalidTarget(_) => Some(HTTP_400_RESPONSE),
            Self::ForbiddenTarget(_) => Some(HTTP_403_RESPONSE),
            Self::ClientHandshakeTimeout => Some(HTTP_408_RESPONSE),
            Self::UpstreamHandshakeTimeout => Some(HTTP_504_RESPONSE),
            Self::UpstreamUnauthenticated
            | Self::UpstreamNoAcceptableAuth
            | Self::UpstreamUnexpectedAuthMethod(_)
            | Self::UpstreamAuthFailed(_)
            | Self::UpstreamConnectRejected(_)
            | Self::UpstreamSocks5Protocol(_)
            | Self::InvalidCredentials(_)
            | Self::InvalidUpstreamPort
            | Self::Io(_) => Some(HTTP_502_RESPONSE),
            Self::UnexpectedEof
            | Self::UnknownProtocolByte(_)
            | Self::ClientSocks5NoAcceptableAuth
            | Self::UnsupportedSocks5Command(_)
            | Self::UnsupportedSocks5Atyp(_)
            | Self::ClientSocks5Protocol(_) => None,
        }
    }

    /// Map a Layer-2 error to an RFC 1928 SOCKS5 reply code for a SOCKS5 client,
    /// never exposing upstream authentication details.
    pub const fn socks5_client_reply_code(&self) -> u8 {
        match self {
            Self::ForbiddenTarget(_) => SOCKS5_REP_NOT_ALLOWED,
            Self::UnsupportedSocks5Command(_) => SOCKS5_REP_COMMAND_NOT_SUPPORTED,
            Self::UnsupportedSocks5Atyp(_) => SOCKS5_REP_ATYP_NOT_SUPPORTED,
            _ => SOCKS5_REP_GENERAL_FAILURE,
        }
    }
}

impl fmt::Display for Layer2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCredentials(msg) => write!(f, "invalid proxy credentials: {msg}"),
            Self::InvalidUpstreamPort => f.write_str("upstream proxy port must be non-zero"),
            Self::UnexpectedEof => f.write_str("unexpected EOF during Layer-2 handshake"),
            Self::UnknownProtocolByte(b) => {
                write!(f, "unrecognized Layer-2 leading byte 0x{b:02x}")
            }
            Self::HeaderTooLarge { limit } => {
                write!(f, "HTTP CONNECT header exceeds {limit} byte limit")
            }
            Self::TooManyHeaders { limit } => {
                write!(f, "HTTP CONNECT header count exceeds {limit} limit")
            }
            Self::InvalidHttp(msg) => write!(f, "malformed HTTP CONNECT request: {msg}"),
            Self::MethodNotAllowed(method) => {
                write!(f, "HTTP method '{method}' not allowed (CONNECT only)")
            }
            Self::InvalidTarget(msg) => write!(f, "invalid proxy target: {msg}"),
            Self::ForbiddenTarget(msg) => write!(f, "forbidden proxy target: {msg}"),
            Self::ClientHandshakeTimeout => {
                f.write_str("client Layer-2 handshake timed out")
            }
            Self::UpstreamHandshakeTimeout => {
                f.write_str("upstream SOCKS5 handshake timed out")
            }
            Self::ClientSocks5NoAcceptableAuth => {
                f.write_str("client SOCKS5 greeting did not offer no-auth method 0x00")
            }
            Self::UnsupportedSocks5Command(cmd) => {
                write!(f, "unsupported SOCKS5 command 0x{cmd:02x} (CONNECT 0x01 only)")
            }
            Self::UnsupportedSocks5Atyp(atyp) => {
                write!(f, "unsupported SOCKS5 address type 0x{atyp:02x}")
            }
            Self::ClientSocks5Protocol(msg) => {
                write!(f, "malformed client SOCKS5 frame: {msg}")
            }
            Self::UpstreamUnauthenticated => {
                f.write_str("upstream SOCKS5 offered unauthenticated method 0x00; failing closed")
            }
            Self::UpstreamNoAcceptableAuth => {
                f.write_str("upstream SOCKS5 rejected username/password authentication (0xFF)")
            }
            Self::UpstreamUnexpectedAuthMethod(m) => {
                write!(f, "upstream SOCKS5 replied with unexpected auth method 0x{m:02x}")
            }
            Self::UpstreamAuthFailed(status) => {
                write!(f, "upstream RFC 1929 authentication failed (status 0x{status:02x})")
            }
            Self::UpstreamConnectRejected(rep) => {
                write!(f, "upstream SOCKS5 CONNECT rejected (reply 0x{rep:02x})")
            }
            Self::UpstreamSocks5Protocol(msg) => {
                write!(f, "malformed upstream SOCKS5 frame: {msg}")
            }
            Self::Io(msg) => write!(f, "Layer-2 I/O error: {msg}"),
        }
    }
}

impl std::error::Error for Layer2Error {}

impl From<IpcError> for Layer2Error {
    fn from(err: IpcError) -> Self {
        match err {
            IpcError::EmptySecret => Self::InvalidCredentials("password must not be empty"),
            IpcError::SecretTooLong { .. } => {
                Self::InvalidCredentials("password exceeds 255-byte RFC 1929 limit")
            }
            IpcError::InvalidSecretChar => {
                Self::InvalidCredentials("password contains forbidden control character or ':'")
            }
            IpcError::RandomGenerationFailed(_) => {
                Self::InvalidCredentials("CSPRNG credential generation failed")
            }
            _ => Self::InvalidCredentials("credential validation failed"),
        }
    }
}

// ---------------------------------------------------------------------------
// 1. ProxyCredentials & UpstreamMode
// ---------------------------------------------------------------------------

/// Per-session Layer-2 proxy credentials (`username` + [`SessionSecret`] password).
///
/// Security invariants:
/// - Both [`fmt::Debug`] and [`fmt::Display`] unconditionally emit redacted
///   placeholders without leaking username, password, or lengths.
/// - Does NOT implement `Serialize` or `Clone` (share via `Arc<ProxyCredentials>`).
/// - Equality runs in constant time via [`ct_eq_slices`] and [`SessionSecret::ct_eq`].
/// - [`Drop`] performs volatile zeroization of `username` and delegates to
///   [`SessionSecret::drop`] for `password`.
pub struct ProxyCredentials {
    username: String,
    password: SessionSecret,
}

impl ProxyCredentials {
    /// Construct validated Layer-2 proxy credentials.
    ///
    /// Enforces RFC 1929 bounds (`1..=255` UTF-8 bytes) and rejects control
    /// characters (`< 0x20`, `0x7f`) and `:` in `username`.
    pub fn new(
        username: impl Into<String>,
        password: SessionSecret,
    ) -> Result<Self, Layer2Error> {
        let mut username = username.into();
        if username.is_empty() {
            return Err(Layer2Error::InvalidCredentials("username must not be empty"));
        }
        if username.len() > MAX_SECRET_LEN {
            volatile_zeroize_string(&mut username);
            return Err(Layer2Error::InvalidCredentials(
                "username exceeds 255-byte RFC 1929 limit",
            ));
        }
        if username
            .as_bytes()
            .iter()
            .any(|&b| b < 0x20 || b == 0x7f || b == b':')
        {
            volatile_zeroize_string(&mut username);
            return Err(Layer2Error::InvalidCredentials(
                "username contains forbidden control character or ':'",
            ));
        }
        if password.is_empty() || password.len() > MAX_SECRET_LEN {
            volatile_zeroize_string(&mut username);
            return Err(Layer2Error::InvalidCredentials(
                "password length out of RFC 1929 range 1..=255",
            ));
        }
        Ok(Self { username, password })
    }

    /// Convenience constructor accepting raw string/bytes for both username and password.
    pub fn from_parts(
        username: impl Into<String>,
        password: impl Into<Vec<u8>>,
    ) -> Result<Self, Layer2Error> {
        let username_guard = ZeroizingString::new(username.into());
        let secret = SessionSecret::new(password)?;
        Self::new(username_guard.into_inner(), secret)
    }

    /// Generate a fresh per-session CSPRNG credential pair (128-bit hex username
    /// + 256-bit hex [`SessionSecret`] password).
    pub fn generate() -> Result<Self, Layer2Error> {
        let user_secret = SessionSecret::generate()?;
        let password = SessionSecret::generate()?;
        // First 32 hex chars = 128 bits of CSPRNG entropy for username.
        let user_str = ZeroizingString::new(
            std::str::from_utf8(&user_secret.expose_bytes()[..32])
                .map_err(|_| Layer2Error::InvalidCredentials("non-UTF8 generated username"))?
                .to_owned(),
        );
        Self::new(user_str.into_inner(), password)
    }

    /// Expose the raw username string for wire authentication ONLY.
    ///
    /// Callers MUST NOT log or persist the returned value.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Expose the [`SessionSecret`] password wrapper for wire authentication ONLY.
    pub fn password(&self) -> &SessionSecret {
        &self.password
    }

    /// Constant-time credential equality comparison.
    pub fn ct_eq(&self, other: &Self) -> bool {
        let user_eq = ct_eq_slices(self.username.as_bytes(), other.username.as_bytes());
        let pass_eq = self.password.ct_eq(&other.password);
        user_eq && pass_eq
    }
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyCredentials([REDACTED])")
    }
}

impl fmt::Display for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_TEXT)
    }
}

impl PartialEq for ProxyCredentials {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for ProxyCredentials {}

impl Drop for ProxyCredentials {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.username);
        // `self.password` (`SessionSecret`) zeroizes itself in its own `Drop`.
    }
}

/// Mutually exclusive Layer-2 upstream mode for Listener 1A (`127.0.0.1:<app_port>`).
///
/// - [`UpstreamMode::ExternalPlain`]: transparent L4 TCP forwarding to External
///   Clash Verge Rev (default port `7893`).
/// - [`UpstreamMode::ManagedUnconfigured`]: fail-closed Built-in mode
///   placeholder before credentials or `cm-core` profile are configured.
/// - [`UpstreamMode::ManagedAuth`]: fail-closed HTTP `CONNECT` / SOCKS5 `0x00`
///   bridging to authenticated RFC 1929 SOCKS5 Built-in Managed Mihomo
///   (default port `17893`).
/// - [`UpstreamMode::DirectOutbound`]: self-developed pure-Rust in-process
///   proxy core (`cm-core` via `CM-Tunnel v1` / `Trojan-TLS` / `SOCKS5-TLS`)
///   with zero child proxy binary and full kernel process/SNI interception.
#[derive(Clone)]
pub enum UpstreamMode {
    ExternalPlain {
        port: u16,
    },
    ManagedUnconfigured,
    ManagedAuth {
        port: u16,
        creds: Arc<ProxyCredentials>,
    },
    DirectOutbound(Arc<dyn crate::outbound::OutboundDriver>),
}

impl fmt::Debug for UpstreamMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExternalPlain { port } => f
                .debug_struct("ExternalPlain")
                .field("port", port)
                .finish(),
            Self::ManagedUnconfigured => f.write_str("ManagedUnconfigured"),
            Self::ManagedAuth { port, creds } => f
                .debug_struct("ManagedAuth")
                .field("port", port)
                .field("creds", creds)
                .finish(),
            Self::DirectOutbound(drv) => f
                .debug_struct("DirectOutbound")
                .field("kind", &drv.kind())
                .field("node", &drv.active_node_name())
                .finish(),
        }
    }
}

impl PartialEq for UpstreamMode {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::ExternalPlain { port: a }, Self::ExternalPlain { port: b }) => a == b,
            (Self::ManagedUnconfigured, Self::ManagedUnconfigured) => true,
            (
                Self::ManagedAuth { port: pa, creds: ca },
                Self::ManagedAuth { port: pb, creds: cb },
            ) => pa == pb && ca == cb,
            (Self::DirectOutbound(a), Self::DirectOutbound(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for UpstreamMode {}

impl UpstreamMode {
    /// Default external Clash Verge Rev mode (`127.0.0.1:7893`).
    pub const fn external_default() -> Self {
        Self::ExternalPlain {
            port: EXTERNAL_UPSTREAM_PORT,
        }
    }

    /// Default built-in Managed Mihomo mode (`127.0.0.1:17893`).
    pub fn managed_default(creds: Arc<ProxyCredentials>) -> Self {
        Self::ManagedAuth {
            port: MANAGED_UPSTREAM_PORT,
            creds,
        }
    }

    /// Self-developed pure-Rust `cm-core` direct outbound driver mode.
    pub fn direct_outbound(driver: Arc<dyn crate::outbound::OutboundDriver>) -> Self {
        Self::DirectOutbound(driver)
    }

    /// Loopback upstream TCP port (`0` when [`UpstreamMode::ManagedUnconfigured`] or [`UpstreamMode::DirectOutbound`]).
    pub const fn port(&self) -> u16 {
        match self {
            Self::ExternalPlain { port } | Self::ManagedAuth { port, .. } => *port,
            Self::ManagedUnconfigured | Self::DirectOutbound(_) => 0,
        }
    }

    /// Loopback [`SocketAddr`] (`127.0.0.1:<port>`).
    pub const fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), self.port())
    }

    /// Returns `true` when operating in Built-in mode (Mihomo or self-developed `cm-core`).
    pub const fn is_managed(&self) -> bool {
        matches!(
            self,
            Self::ManagedAuth { .. } | Self::ManagedUnconfigured | Self::DirectOutbound(_)
        )
    }

    /// Returns `true` iff this upstream mode is configured with a dialable endpoint or driver.
    pub const fn is_configured(&self) -> bool {
        match self {
            Self::ExternalPlain { port } | Self::ManagedAuth { port, .. } => *port != 0,
            Self::DirectOutbound(_) => true,
            Self::ManagedUnconfigured => false,
        }
    }

    /// Returns the shared [`ProxyCredentials`] in [`UpstreamMode::ManagedAuth`] mode.
    pub fn credentials(&self) -> Option<&Arc<ProxyCredentials>> {
        match self {
            Self::ExternalPlain { .. }
            | Self::ManagedUnconfigured
            | Self::DirectOutbound(_) => None,
            Self::ManagedAuth { creds, .. } => Some(creds),
        }
    }

    /// Returns the direct pure-Rust [`OutboundDriver`] when running in `cm-core` mode.
    pub fn direct_driver(&self) -> Option<&Arc<dyn crate::outbound::OutboundDriver>> {
        match self {
            Self::DirectOutbound(drv) => Some(drv),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Target Address Representation & Strict Validation (Zero Local DNS)
// ---------------------------------------------------------------------------

/// Destination host parsed from HTTP `CONNECT` or SOCKS5 without local DNS resolution.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetHost {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    /// Validated ASCII domain name (`1..=255` bytes, sent verbatim as SOCKS5 `ATYP=0x03`).
    Domain(String),
}

impl fmt::Display for TargetHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip) => write!(f, "{ip}"),
            Self::Ipv6(ip) => write!(f, "[{ip}]"),
            Self::Domain(dom) => f.write_str(dom),
        }
    }
}

/// Validated proxy destination (`host` + non-zero `port`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TargetAddr {
    pub host: TargetHost,
    pub port: u16,
}

impl TargetAddr {
    /// Construct and validate a [`TargetAddr`].
    pub fn new(host: TargetHost, port: u16) -> Result<Self, Layer2Error> {
        let addr = Self { host, port };
        validate_target_addr(&addr)?;
        Ok(addr)
    }

    /// Parse and validate an HTTP `CONNECT` authority-form target (`host:port`
    /// or `[ipv6]:port`). Never performs DNS resolution.
    pub fn parse_authority(authority: &str) -> Result<Self, Layer2Error> {
        parse_connect_authority(authority)
    }

    /// Parse a host string (domain or IP literal) plus port and validate against
    /// all forbidden target rules. Never performs DNS resolution.
    pub fn from_host_and_port(host: &str, port: u16) -> Result<Self, Layer2Error> {
        if port == 0 {
            return Err(Layer2Error::InvalidTarget("port must be non-zero"));
        }
        let target_host = parse_host_without_brackets(host)?;
        Self::new(target_host, port)
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> Option<&'static str> {
    if ip.is_loopback() {
        return Some("IPv4 loopback (127.0.0.0/8) is forbidden");
    }
    if ip.is_unspecified() || ip.octets()[0] == 0 {
        return Some("IPv4 unspecified network (0.0.0.0/8) is forbidden");
    }
    if ip.is_link_local() {
        return Some("IPv4 link-local (169.254.0.0/16) is forbidden");
    }
    if ip.is_broadcast() {
        return Some("IPv4 broadcast (255.255.255.255) is forbidden");
    }
    if ip.is_multicast() {
        return Some("IPv4 multicast (224.0.0.0/4) is forbidden");
    }
    None
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> Option<&'static str> {
    if ip.is_loopback() {
        return Some("IPv6 loopback (::1) is forbidden");
    }
    if ip.is_unspecified() {
        return Some("IPv6 unspecified (::) is forbidden");
    }
    let segs = ip.segments();
    // fe80::/10 link-local unicast
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Some("IPv6 link-local (fe80::/10) is forbidden");
    }
    // fec0::/10 deprecated site-local unicast
    if (segs[0] & 0xffc0) == 0xfec0 {
        return Some("IPv6 deprecated site-local (fec0::/10) is forbidden");
    }
    if ip.is_multicast() {
        return Some("IPv6 multicast (ff00::/8) is forbidden");
    }
    // ::ffff:0:0/96 IPv4-mapped IPv6
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    // ::0:0/96 deprecated IPv4-compatible IPv6 (e.g. ::127.0.0.1, ::169.254.169.254)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let v4 = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        if let Some(reason) = is_forbidden_ipv4(v4) {
            return Some(reason);
        }
    }
    // 64:ff9b::/96 RFC 6052 Well-Known NAT64 prefix
    if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        let v4 = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        if let Some(reason) = is_forbidden_ipv4(v4) {
            return Some(reason);
        }
    }
    // 64:ff9b:1::/48 RFC 8215 Local-Use NAT64 prefix
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return Some("IPv6 local-use NAT64 (64:ff9b:1::/48) is forbidden");
    }
    // ::ffff:0:0:0/96 RFC 2765 IPv4-translated SIIT prefix
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        let v4 = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        if let Some(reason) = is_forbidden_ipv4(v4) {
            return Some(reason);
        }
    }
    None
}

fn is_numeric_or_hex_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(rest) = label.strip_prefix("0x").or_else(|| label.strip_prefix("0X")) {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn is_forbidden_localhost_name(domain: &str) -> bool {
    let trimmed = domain.strip_suffix('.').unwrap_or(domain);
    let lower = trimmed.to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "localhost.localdomain"
        || lower.ends_with(".localhost.localdomain")
        || lower == "ip6-localhost"
        || lower == "ip6-loopback"
        || lower == "broadcasthost"
}

fn validate_domain_str(domain: &str) -> Result<(), Layer2Error> {
    if domain.is_empty() || domain.len() > 255 {
        return Err(Layer2Error::InvalidTarget(
            "domain length must be 1..=255 bytes",
        ));
    }
    if !domain.is_ascii() {
        return Err(Layer2Error::InvalidTarget("domain must be pure ASCII"));
    }
    // Allow at most one trailing root dot (FQDN); reject "." alone or "..".
    let trimmed = domain.strip_suffix('.').unwrap_or(domain);
    if trimmed.is_empty() || trimmed.ends_with('.') || trimmed.starts_with('.') {
        return Err(Layer2Error::InvalidTarget("empty domain label"));
    }

    let mut last_label = "";
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Layer2Error::InvalidTarget(
                "domain label length must be 1..=63 bytes",
            ));
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(Layer2Error::InvalidTarget(
                "domain label must not start or end with '-'",
            ));
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Layer2Error::InvalidTarget(
                "domain contains invalid hostname character",
            ));
        }
        last_label = label;
    }

    if is_forbidden_localhost_name(domain) {
        return Err(Layer2Error::ForbiddenTarget("localhost target is forbidden"));
    }

    // Defense against non-canonical numeric/octal/hex IPv4 forms such as
    // `127.1`, `0177.0.0.1`, `2130706433`, `0x7f000001`, `0x7f.0.0.1`
    // (RFC 3696 §2 forbids all-numeric TLDs).
    if is_numeric_or_hex_label(last_label) {
        return Err(Layer2Error::ForbiddenTarget(
            "ambiguous numeric/hex IP literal target is forbidden",
        ));
    }

    Ok(())
}

fn parse_host_without_brackets(host: &str) -> Result<TargetHost, Layer2Error> {
    if host.is_empty() || host.len() > 255 {
        return Err(Layer2Error::InvalidTarget("empty or oversized target host"));
    }
    if host.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(Layer2Error::InvalidTarget(
            "target host contains whitespace or control bytes",
        ));
    }
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return Ok(TargetHost::Ipv4(v4));
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return Ok(TargetHost::Ipv6(v6));
    }
    // Reject any host containing ':' (e.g. malformed IPv6 or zone ID) before domain checks.
    if host.contains(':') || host.contains('[') || host.contains(']') || host.contains('%') {
        return Err(Layer2Error::InvalidTarget("malformed IP literal or host"));
    }
    validate_domain_str(host)?;
    Ok(TargetHost::Domain(host.to_owned()))
}

fn parse_strict_port(port_str: &str) -> Result<u16, Layer2Error> {
    if port_str.is_empty() || port_str.len() > 5 {
        return Err(Layer2Error::InvalidTarget("invalid port length"));
    }
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Layer2Error::InvalidTarget("port must be ASCII digits"));
    }
    if port_str.len() > 1 && port_str.starts_with('0') {
        return Err(Layer2Error::InvalidTarget(
            "leading zero in port is forbidden",
        ));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| Layer2Error::InvalidTarget("port out of range 1..=65535"))?;
    if port == 0 {
        return Err(Layer2Error::InvalidTarget("port 0 is forbidden"));
    }
    Ok(port)
}

/// Validate a [`TargetAddr`] against all forbidden loopback, unspecified,
/// link-local, multicast/broadcast, localhost, and domain syntax rules.
pub fn validate_target_addr(target: &TargetAddr) -> Result<(), Layer2Error> {
    if target.port == 0 {
        return Err(Layer2Error::InvalidTarget("port 0 is forbidden"));
    }
    match &target.host {
        TargetHost::Ipv4(v4) => {
            if let Some(reason) = is_forbidden_ipv4(*v4) {
                return Err(Layer2Error::ForbiddenTarget(reason));
            }
            Ok(())
        }
        TargetHost::Ipv6(v6) => {
            if let Some(reason) = is_forbidden_ipv6(*v6) {
                return Err(Layer2Error::ForbiddenTarget(reason));
            }
            Ok(())
        }
        TargetHost::Domain(dom) => {
            // Defense in depth: re-check even if someone constructed TargetHost::Domain directly.
            if let Ok(v4) = dom.parse::<Ipv4Addr>() {
                if let Some(reason) = is_forbidden_ipv4(v4) {
                    return Err(Layer2Error::ForbiddenTarget(reason));
                }
                return Err(Layer2Error::InvalidTarget(
                    "IPv4 literal must use TargetHost::Ipv4",
                ));
            }
            if let Ok(v6) = dom.parse::<Ipv6Addr>() {
                if let Some(reason) = is_forbidden_ipv6(v6) {
                    return Err(Layer2Error::ForbiddenTarget(reason));
                }
                return Err(Layer2Error::InvalidTarget(
                    "IPv6 literal must use TargetHost::Ipv6",
                ));
            }
            validate_domain_str(dom)
        }
    }
}

/// Parse and validate an HTTP `CONNECT` request-target in strict authority-form
/// (`host:port` or `[ipv6]:port`).
pub fn parse_connect_authority(authority: &str) -> Result<TargetAddr, Layer2Error> {
    if authority.is_empty() || authority.len() > 265 {
        return Err(Layer2Error::InvalidTarget("invalid authority length"));
    }
    if authority
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return Err(Layer2Error::InvalidTarget(
            "CONNECT authority contains forbidden character",
        ));
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip_str, after)) = rest.split_once(']') else {
            return Err(Layer2Error::InvalidTarget("unclosed IPv6 bracket"));
        };
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(Layer2Error::InvalidTarget(
                "missing ':port' after IPv6 literal",
            ));
        };
        if ip_str.contains('%') {
            return Err(Layer2Error::InvalidTarget(
                "IPv6 zone identifier is forbidden",
            ));
        }
        let v6 = ip_str
            .parse::<Ipv6Addr>()
            .map_err(|_| Layer2Error::InvalidTarget("invalid IPv6 literal"))?;
        let port = parse_strict_port(port_str)?;
        return TargetAddr::new(TargetHost::Ipv6(v6), port);
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(Layer2Error::InvalidTarget("unexpected bracket in authority"));
    }

    let Some((host_str, port_str)) = authority.split_once(':') else {
        return Err(Layer2Error::InvalidTarget(
            "CONNECT authority must include ':port'",
        ));
    };
    if port_str.contains(':') {
        return Err(Layer2Error::InvalidTarget(
            "unbracketed IPv6 or extra ':' in CONNECT authority",
        ));
    }
    let port = parse_strict_port(port_str)?;
    let host = parse_host_without_brackets(host_str)?;
    TargetAddr::new(host, port)
}

fn targets_host_eq(a: &TargetHost, b: &TargetHost) -> bool {
    match (a, b) {
        (TargetHost::Ipv4(x), TargetHost::Ipv4(y)) => x == y,
        (TargetHost::Ipv6(x), TargetHost::Ipv6(y)) => x == y,
        (TargetHost::Domain(x), TargetHost::Domain(y)) => x.eq_ignore_ascii_case(y),
        _ => false,
    }
}

fn validate_host_header_matches(raw_host: &[u8], target: &TargetAddr) -> Result<(), Layer2Error> {
    let trimmed = trim_http_ows(raw_host);
    let host_str = std::str::from_utf8(trimmed)
        .map_err(|_| Layer2Error::InvalidHttp("non-UTF8 Host header"))?;
    if host_str.is_empty() {
        return Err(Layer2Error::InvalidHttp("empty Host header"));
    }

    // `Host` may be `[ipv6]:port`, `[ipv6]`, `host:port`, or `host`.
    if let Some(rest) = host_str.strip_prefix('[') {
        let Some((ip_str, after)) = rest.split_once(']') else {
            return Err(Layer2Error::InvalidHttp("malformed IPv6 Host header"));
        };
        let v6 = ip_str
            .parse::<Ipv6Addr>()
            .map_err(|_| Layer2Error::InvalidHttp("invalid IPv6 in Host header"))?;
        if !targets_host_eq(&TargetHost::Ipv6(v6), &target.host) {
            return Err(Layer2Error::InvalidHttp(
                "Host header does not match CONNECT authority",
            ));
        }
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(Layer2Error::InvalidHttp("malformed port in Host header"));
            };
            let port = parse_strict_port(port_str)
                .map_err(|_| Layer2Error::InvalidHttp("invalid port in Host header"))?;
            if port != target.port {
                return Err(Layer2Error::InvalidHttp(
                    "Host header port does not match CONNECT authority",
                ));
            }
        }
        return Ok(());
    }

    if let Some((h, p)) = host_str.split_once(':') {
        let port = parse_strict_port(p)
            .map_err(|_| Layer2Error::InvalidHttp("invalid port in Host header"))?;
        if port != target.port {
            return Err(Layer2Error::InvalidHttp(
                "Host header port does not match CONNECT authority",
            ));
        }
        let parsed_host = parse_host_without_brackets(h)
            .map_err(|_| Layer2Error::InvalidHttp("invalid host in Host header"))?;
        if !targets_host_eq(&parsed_host, &target.host) {
            return Err(Layer2Error::InvalidHttp(
                "Host header does not match CONNECT authority",
            ));
        }
    } else {
        let parsed_host = parse_host_without_brackets(host_str)
            .map_err(|_| Layer2Error::InvalidHttp("invalid host in Host header"))?;
        if !targets_host_eq(&parsed_host, &target.host) {
            return Err(Layer2Error::InvalidHttp(
                "Host header does not match CONNECT authority",
            ));
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Minimal Fail-Closed HTTP CONNECT Parser (httparse 1.10.1)
// ---------------------------------------------------------------------------

/// Result of parsing a valid HTTP `CONNECT` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedConnectRequest {
    /// Validated destination host and port.
    pub target: TargetAddr,
    /// HTTP minor version (`0` for HTTP/1.0, `1` for HTTP/1.1).
    pub http_minor_version: u8,
    /// Exact byte offset immediately after the `\r\n\r\n` header terminator.
    pub header_len: usize,
    /// Non-authentication headers retained after stripping all `Proxy-Authorization` headers.
    pub sanitized_headers: Vec<(String, Vec<u8>)>,
    /// Number of client `Proxy-Authorization` headers stripped.
    pub stripped_proxy_auth_count: usize,
}

/// Incremental HTTP `CONNECT` parse status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseConnectOutcome {
    /// More bytes are required before `\r\n\r\n` is complete.
    Partial,
    /// A complete, validated `CONNECT` request was parsed.
    Complete(ParsedConnectRequest),
}

fn trim_http_ows(mut slice: &[u8]) -> &[u8] {
    while let Some(&first) = slice.first() {
        if first == b' ' || first == b'\t' {
            slice = &slice[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = slice.last() {
        if last == b' ' || last == b'\t' {
            slice = &slice[..slice.len() - 1];
        } else {
            break;
        }
    }
    slice
}

fn check_partial_crlf(buf: &[u8]) -> Result<(), Layer2Error> {
    if buf.is_empty() {
        return Ok(());
    }
    if buf[0] == b'\r' || buf[0] == b'\n' {
        return Err(Layer2Error::InvalidHttp(
            "leading empty line in HTTP request is forbidden",
        ));
    }
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\n' {
            if i == 0 || buf[i - 1] != b'\r' {
                return Err(Layer2Error::InvalidHttp(
                    "bare LF line ending is forbidden (strict CRLF required)",
                ));
            }
        } else if b == b'\r' {
            if let Some(&next) = buf.get(i + 1) {
                if next != b'\n' {
                    return Err(Layer2Error::InvalidHttp(
                        "bare CR in HTTP header is forbidden (strict CRLF required)",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_strict_crlf(head: &[u8]) -> Result<(), Layer2Error> {
    if head.is_empty() || head[0] == b'\r' || head[0] == b'\n' {
        return Err(Layer2Error::InvalidHttp(
            "leading empty line in HTTP request is forbidden",
        ));
    }
    if !head.ends_with(b"\r\n\r\n") {
        return Err(Layer2Error::InvalidHttp(
            "HTTP header block must terminate with strict CRLFCRLF",
        ));
    }
    for (i, &b) in head.iter().enumerate() {
        if b == b'\r' {
            if head.get(i + 1) != Some(&b'\n') {
                return Err(Layer2Error::InvalidHttp(
                    "bare CR in HTTP header is forbidden (strict CRLF required)",
                ));
            }
        } else if b == b'\n' && (i == 0 || head[i - 1] != b'\r') {
            return Err(Layer2Error::InvalidHttp(
                "bare LF line ending is forbidden (strict CRLF required)",
            ));
        }
    }
    Ok(())
}

/// Pure, bounded, fail-closed HTTP `CONNECT` parser backed by `httparse 1.10.1`.
///
/// Enforces:
/// - `<= 16 KiB` header block (`MAX_CONNECT_HEADER_BYTES`)
/// - `<= 64` headers (`MAX_CONNECT_HEADERS`)
/// - strict CRLF (no leading newlines, no bare CR/LF)
/// - strict `CONNECT`-only method (plaintext HTTP methods return [`Layer2Error::MethodNotAllowed`])
/// - rejects `Transfer-Encoding` and non-zero/duplicate `Content-Length`
/// - strips all client `Proxy-Authorization` headers
/// - rejects loopback, unspecified, link-local, multicast/broadcast, and `localhost` targets
pub fn parse_connect_request(buf: &[u8]) -> Result<ParseConnectOutcome, Layer2Error> {
    if buf.is_empty() {
        return Ok(ParseConnectOutcome::Partial);
    }

    let inspect_len = buf.len().min(MAX_CONNECT_HEADER_BYTES);
    let slice = &buf[..inspect_len];

    // Reject leading newlines early before httparse's `skip_empty_lines` can hide them.
    if slice[0] == b'\r' || slice[0] == b'\n' {
        return Err(Layer2Error::InvalidHttp(
            "leading empty line in HTTP request is forbidden",
        ));
    }

    let mut headers = [httparse::EMPTY_HEADER; MAX_CONNECT_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    let config = httparse::ParserConfig::default();

    let head_len = match config.parse_request(&mut req, slice) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            check_partial_crlf(slice)?;
            if buf.len() >= MAX_CONNECT_HEADER_BYTES {
                return Err(Layer2Error::HeaderTooLarge {
                    limit: MAX_CONNECT_HEADER_BYTES,
                });
            }
            return Ok(ParseConnectOutcome::Partial);
        }
        Err(httparse::Error::TooManyHeaders) => {
            return Err(Layer2Error::TooManyHeaders {
                limit: MAX_CONNECT_HEADERS,
            });
        }
        Err(_) => {
            return Err(Layer2Error::InvalidHttp("httparse rejected HTTP request"));
        }
    };

    if head_len > MAX_CONNECT_HEADER_BYTES {
        return Err(Layer2Error::HeaderTooLarge {
            limit: MAX_CONNECT_HEADER_BYTES,
        });
    }

    // Verify strict CRLF across the exact header block (never inspecting post-header tunnel bytes).
    validate_strict_crlf(&slice[..head_len])?;

    let method = req
        .method
        .ok_or(Layer2Error::InvalidHttp("missing HTTP method"))?;
    let path = req
        .path
        .ok_or(Layer2Error::InvalidHttp("missing HTTP request-target"))?;
    let version = req
        .version
        .ok_or(Layer2Error::InvalidHttp("missing HTTP version"))?;

    if version > 1 {
        return Err(Layer2Error::InvalidHttp("unsupported HTTP minor version"));
    }

    // Strict CONNECT-only default: any other valid HTTP method gets 405 Method Not Allowed.
    if method != "CONNECT" {
        return Err(Layer2Error::MethodNotAllowed(method.to_owned()));
    }

    // Parse & validate CONNECT authority-form target (`host:port` / `[ipv6]:port`).
    let target = parse_connect_authority(path)?;

    let mut saw_content_length = false;
    let mut saw_host = false;
    let mut stripped_proxy_auth_count = 0usize;
    let mut sanitized_headers = Vec::with_capacity(req.headers.len());

    for h in req.headers.iter() {
        // Defense in depth: forbid NUL/CR/LF inside header values.
        if h.value
            .iter()
            .any(|&b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(Layer2Error::InvalidHttp(
                "forbidden control byte in header value",
            ));
        }

        if h.name.eq_ignore_ascii_case("proxy-authorization") {
            // Unconditionally strip client Proxy-Authorization (never stored or relayed).
            stripped_proxy_auth_count += 1;
            continue;
        }

        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(Layer2Error::InvalidHttp(
                "Transfer-Encoding is forbidden on CONNECT",
            ));
        }

        if h.name.eq_ignore_ascii_case("content-length") {
            if saw_content_length {
                return Err(Layer2Error::InvalidHttp(
                    "duplicate Content-Length header is forbidden on CONNECT",
                ));
            }
            saw_content_length = true;
            let trimmed = trim_http_ows(h.value);
            if trimmed != b"0" {
                return Err(Layer2Error::InvalidHttp(
                    "non-zero or malformed Content-Length is forbidden on CONNECT",
                ));
            }
            continue;
        }

        if h.name.eq_ignore_ascii_case("host") {
            if saw_host {
                return Err(Layer2Error::InvalidHttp(
                    "duplicate Host header is forbidden on CONNECT",
                ));
            }
            saw_host = true;
            validate_host_header_matches(h.value, &target)?;
        }

        sanitized_headers.push((h.name.to_owned(), h.value.to_vec()));
    }

    Ok(ParseConnectOutcome::Complete(ParsedConnectRequest {
        target,
        http_minor_version: version,
        header_len: head_len,
        sanitized_headers,
        stripped_proxy_auth_count,
    }))
}

/// Never relay upstream HTTP `407 Proxy Authentication Required` to any client:
/// converts `407` to `502 Bad Gateway`.
pub const fn sanitize_upstream_http_status(status: u16) -> u16 {
    if status == 407 {
        502
    } else {
        status
    }
}

/// Returns `true` if `header_name` is a proxy authentication header that MUST
/// never be forwarded in either direction (`Proxy-Authorization` or `Proxy-Authenticate`).
pub fn is_forbidden_proxy_auth_header(header_name: &str) -> bool {
    header_name.eq_ignore_ascii_case("proxy-authorization")
        || header_name.eq_ignore_ascii_case("proxy-authenticate")
}

// ---------------------------------------------------------------------------
// 4. Deadline-Bounded Async I/O Helpers (CLOCK_MONOTONIC)
// ---------------------------------------------------------------------------

fn remaining_duration(
    clock: &dyn Clock,
    deadline_ns: MonotonicNs,
    is_upstream: bool,
) -> Result<Duration, Layer2Error> {
    let now = clock.now_ns();
    if now >= deadline_ns {
        return Err(if is_upstream {
            Layer2Error::UpstreamHandshakeTimeout
        } else {
            Layer2Error::ClientHandshakeTimeout
        });
    }
    Ok(Duration::from_nanos(deadline_ns - now))
}

async fn run_io_with_deadline<F, T>(
    clock: &dyn Clock,
    deadline_ns: MonotonicNs,
    is_upstream: bool,
    fut: F,
) -> Result<T, Layer2Error>
where
    F: Future<Output = std::io::Result<T>>,
{
    let timeout_err = || {
        if is_upstream {
            Layer2Error::UpstreamHandshakeTimeout
        } else {
            Layer2Error::ClientHandshakeTimeout
        }
    };
    let rem = remaining_duration(clock, deadline_ns, is_upstream)?;
    let value = tokio::time::timeout(rem, fut)
        .await
        .map_err(|_| timeout_err())?
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof if is_upstream => {
                Layer2Error::UpstreamSocks5Protocol("unexpected EOF from upstream SOCKS5")
            }
            std::io::ErrorKind::UnexpectedEof => Layer2Error::UnexpectedEof,
            _ => Layer2Error::Io(e.to_string()),
        })?;
    // Re-check against sleep-advancing CLOCK_MONOTONIC after waking.
    if clock.now_ns() >= deadline_ns {
        return Err(timeout_err());
    }
    Ok(value)
}

/// Reader that drains any pre-buffered bytes before reading from `inner`.
struct PrefixedReader<'a, S> {
    prebuf: &'a [u8],
    offset: usize,
    inner: &'a mut S,
}

impl<'a, S: AsyncRead + Unpin> PrefixedReader<'a, S> {
    fn new(prebuf: &'a [u8], inner: &'a mut S) -> Self {
        Self {
            prebuf,
            offset: 0,
            inner,
        }
    }

    fn remaining_prebuf(&self) -> Vec<u8> {
        self.prebuf[self.offset..].to_vec()
    }

    async fn read_exact_with_deadline(
        &mut self,
        dst: &mut [u8],
        clock: &dyn Clock,
        deadline_ns: MonotonicNs,
    ) -> Result<(), Layer2Error> {
        let mut filled = 0usize;
        if self.offset < self.prebuf.len() {
            let avail = self.prebuf.len() - self.offset;
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.prebuf[self.offset..self.offset + take]);
            self.offset += take;
            filled += take;
        }
        if filled < dst.len() {
            run_io_with_deadline(
                clock,
                deadline_ns,
                false,
                self.inner.read_exact(&mut dst[filled..]),
            )
            .await?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 5. Binary RFC 1928 / RFC 1929 SOCKS5 Upstream Dialer
// ---------------------------------------------------------------------------

/// Perform the binary RFC 1928 / RFC 1929 authenticated SOCKS5 client handshake
/// over an already-connected loopback upstream `TcpStream`.
///
/// Security invariants:
/// - Re-validates `target` against forbidden loopback/unspecified/link-local/localhost rules.
/// - Offers ONLY method `0x02` (username/password).
/// - Fails closed if upstream replies `0x00` (unauthenticated), `0xFF`, or any other byte.
/// - Sends RFC 1929 auth from a volatile-zeroizing buffer and verifies status `0x00`.
/// - Sends `CMD=0x01 CONNECT` with `ATYP=0x03` (domain name — ZERO local DNS!) or
///   `ATYP=0x01`/`0x04` for IP literals, verifies `REP=0x00`, and drains `BND.ADDR`/`BND.PORT`.
pub async fn socks5_handshake_authenticated_stream(
    upstream: &mut TcpStream,
    creds: &ProxyCredentials,
    target: &TargetAddr,
    clock: &dyn Clock,
    deadline_ns: MonotonicNs,
) -> Result<(), Layer2Error> {
    // Defense in depth: validate target even if caller built TargetAddr directly.
    validate_target_addr(target)?;

    let uname = creds.username().as_bytes();
    let passwd = creds.password().expose_bytes();
    if uname.is_empty() || uname.len() > MAX_SECRET_LEN {
        return Err(Layer2Error::InvalidCredentials(
            "username length out of RFC 1929 range 1..=255",
        ));
    }
    if passwd.is_empty() || passwd.len() > MAX_SECRET_LEN {
        return Err(Layer2Error::InvalidCredentials(
            "password length out of RFC 1929 range 1..=255",
        ));
    }

    // Step 1: RFC 1928 Greeting — offer ONLY 0x02 (Username/Password).
    let greeting = [SOCKS5_VERSION, 0x01, SOCKS5_AUTH_USERPASS];
    run_io_with_deadline(clock, deadline_ns, true, upstream.write_all(&greeting)).await?;
    run_io_with_deadline(clock, deadline_ns, true, upstream.flush()).await?;

    let mut method_reply = [0u8; 2];
    run_io_with_deadline(
        clock,
        deadline_ns,
        true,
        upstream.read_exact(&mut method_reply),
    )
    .await?;

    if method_reply[0] != SOCKS5_VERSION {
        return Err(Layer2Error::UpstreamSocks5Protocol(
            "invalid SOCKS5 version in method selection reply",
        ));
    }
    match method_reply[1] {
        SOCKS5_AUTH_USERPASS => {}
        SOCKS5_AUTH_NONE => return Err(Layer2Error::UpstreamUnauthenticated),
        SOCKS5_AUTH_NO_ACCEPTABLE => return Err(Layer2Error::UpstreamNoAcceptableAuth),
        other => return Err(Layer2Error::UpstreamUnexpectedAuthMethod(other)),
    }

    // Step 2: RFC 1929 Username/Password subnegotiation (zeroized on Drop).
    {
        let mut auth_buf = ZeroizingBuf::with_capacity(3 + uname.len() + passwd.len());
        auth_buf.push(SOCKS5_USERPASS_VERSION);
        auth_buf.push(uname.len() as u8);
        auth_buf.extend_from_slice(uname);
        auth_buf.push(passwd.len() as u8);
        auth_buf.extend_from_slice(passwd);

        run_io_with_deadline(
            clock,
            deadline_ns,
            true,
            upstream.write_all(auth_buf.as_slice()),
        )
        .await?;
        run_io_with_deadline(clock, deadline_ns, true, upstream.flush()).await?;
    }

    let mut auth_reply = [0u8; 2];
    run_io_with_deadline(
        clock,
        deadline_ns,
        true,
        upstream.read_exact(&mut auth_reply),
    )
    .await?;

    if auth_reply[0] != SOCKS5_USERPASS_VERSION {
        return Err(Layer2Error::UpstreamSocks5Protocol(
            "invalid RFC 1929 subnegotiation version in auth reply",
        ));
    }
    if auth_reply[1] != SOCKS5_AUTH_STATUS_OK {
        return Err(Layer2Error::UpstreamAuthFailed(auth_reply[1]));
    }

    // Step 3: RFC 1928 CMD=0x01 CONNECT (ATYP=0x03 for domains — ZERO local DNS!).
    let mut req_buf = Vec::with_capacity(7 + 255);
    req_buf.extend_from_slice(&[SOCKS5_VERSION, SOCKS5_CMD_CONNECT, 0x00]);
    match &target.host {
        TargetHost::Ipv4(v4) => {
            req_buf.push(SOCKS5_ATYP_IPV4);
            req_buf.extend_from_slice(&v4.octets());
        }
        TargetHost::Ipv6(v6) => {
            req_buf.push(SOCKS5_ATYP_IPV6);
            req_buf.extend_from_slice(&v6.octets());
        }
        TargetHost::Domain(dom) => {
            let bytes = dom.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(Layer2Error::InvalidTarget(
                    "domain length out of RFC 1928 range 1..=255",
                ));
            }
            req_buf.push(SOCKS5_ATYP_DOMAIN);
            req_buf.push(bytes.len() as u8);
            req_buf.extend_from_slice(bytes);
        }
    }
    req_buf.extend_from_slice(&target.port.to_be_bytes());

    run_io_with_deadline(clock, deadline_ns, true, upstream.write_all(&req_buf)).await?;
    run_io_with_deadline(clock, deadline_ns, true, upstream.flush()).await?;

    // Step 4: Read and verify RFC 1928 CONNECT reply & drain BND.ADDR + BND.PORT.
    let mut rep_hdr = [0u8; 4];
    run_io_with_deadline(clock, deadline_ns, true, upstream.read_exact(&mut rep_hdr)).await?;

    if rep_hdr[0] != SOCKS5_VERSION {
        return Err(Layer2Error::UpstreamSocks5Protocol(
            "invalid SOCKS5 version in CONNECT reply",
        ));
    }
    if rep_hdr[2] != 0x00 {
        return Err(Layer2Error::UpstreamSocks5Protocol(
            "non-zero RSV byte in CONNECT reply",
        ));
    }
    if rep_hdr[1] != SOCKS5_REP_SUCCEEDED {
        return Err(Layer2Error::UpstreamConnectRejected(rep_hdr[1]));
    }

    match rep_hdr[3] {
        SOCKS5_ATYP_IPV4 => {
            let mut drain = [0u8; 4 + 2];
            run_io_with_deadline(clock, deadline_ns, true, upstream.read_exact(&mut drain)).await?;
        }
        SOCKS5_ATYP_IPV6 => {
            let mut drain = [0u8; 16 + 2];
            run_io_with_deadline(clock, deadline_ns, true, upstream.read_exact(&mut drain)).await?;
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len_byte = [0u8; 1];
            run_io_with_deadline(clock, deadline_ns, true, upstream.read_exact(&mut len_byte))
                .await?;
            let drain_len = (len_byte[0] as usize) + 2;
            let mut drain = vec![0u8; drain_len];
            run_io_with_deadline(clock, deadline_ns, true, upstream.read_exact(&mut drain)).await?;
        }
        _other => {
            return Err(Layer2Error::UpstreamSocks5Protocol(
                "unsupported address type in upstream SOCKS5 CONNECT reply",
            ))
        }
    }

    Ok(())
}

/// Dial `127.0.0.1:upstream_port` and complete an authenticated RFC 1928 / RFC 1929
/// SOCKS5 `CONNECT` handshake using an explicit sleep-advancing [`Clock`] and
/// nanosecond timeout budget.
pub async fn socks5_connect_authenticated_with_clock(
    upstream_port: u16,
    creds: &ProxyCredentials,
    target: &TargetAddr,
    clock: &dyn Clock,
    timeout_ns: MonotonicNs,
) -> Result<TcpStream, Layer2Error> {
    if upstream_port == 0 {
        return Err(Layer2Error::InvalidUpstreamPort);
    }
    validate_target_addr(target)?;

    let deadline_ns = clock.now_ns().saturating_add(timeout_ns);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_port));
    let mut upstream =
        run_io_with_deadline(clock, deadline_ns, true, TcpStream::connect(addr)).await?;
    let _ = upstream.set_nodelay(true);

    socks5_handshake_authenticated_stream(&mut upstream, creds, target, clock, deadline_ns)
        .await?;
    Ok(upstream)
}

/// Dial `127.0.0.1:upstream_port` and complete an authenticated RFC 1928 / RFC 1929
/// SOCKS5 `CONNECT` handshake using [`SystemMonotonicClock`] and the default
/// `5s` ([`HANDSHAKE_TIMEOUT_NS`]) timeout.
///
/// Offers ONLY `0x02` (username/password auth), fails closed if upstream replies
/// `0x00` or `0xFF`, uses `ATYP=0x03` for domains (zero local DNS), and drains
/// the upstream bound address.
pub async fn socks5_connect_authenticated(
    upstream_port: u16,
    creds: &ProxyCredentials,
    target: &TargetAddr,
) -> Result<TcpStream, Layer2Error> {
    let clock = SystemMonotonicClock::new();
    socks5_connect_authenticated_with_clock(
        upstream_port,
        creds,
        target,
        &clock,
        HANDSHAKE_TIMEOUT_NS,
    )
    .await
}

// ---------------------------------------------------------------------------
// 6. Client-Side Layer-2 Handshake & SOCKS5 0x00 -> 0x02 Bridge
// ---------------------------------------------------------------------------

/// Protocol negotiated on Listener 1A during Layer-2 establishment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeProtocol {
    /// External Clash Verge mode: transparent L4 TCP forwarding.
    TransparentL4,
    /// Built-in Managed Mihomo mode: HTTP `CONNECT` -> RFC 1929 SOCKS5.
    HttpConnect,
    /// Built-in Managed Mihomo mode: client SOCKS5 `0x00` -> upstream RFC 1929 SOCKS5 `0x02`.
    Socks5Bridge,
}

/// Outcome of a successful Layer-2 upstream establishment, ready for raw
/// bidirectional forwarding.
#[derive(Debug)]
pub struct EstablishedUpstream {
    /// Connected upstream TCP stream (tunneled to target in Managed mode).
    pub upstream: TcpStream,
    /// Any client bytes read past the handshake boundary (or full `prebuf` in External mode).
    pub client_leftover: Vec<u8>,
    /// Negotiated protocol mode.
    pub protocol: HandshakeProtocol,
    /// Validated destination target (present in Managed mode; `None` in transparent L4 mode).
    pub target: Option<TargetAddr>,
    /// Count of client `Proxy-Authorization` headers stripped (HTTP `CONNECT` only).
    pub stripped_proxy_auth_count: usize,
}

/// Outcome of running the Managed Layer-2 handshake on an already-connected upstream stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedHandshakeOutcome {
    /// Any client bytes read past the handshake boundary.
    pub client_leftover: Vec<u8>,
    /// Negotiated protocol (`HttpConnect` or `Socks5Bridge`).
    pub protocol: HandshakeProtocol,
    /// Validated destination target.
    pub target: TargetAddr,
    /// Count of client `Proxy-Authorization` headers stripped.
    pub stripped_proxy_auth_count: usize,
}

async fn write_best_effort_http_error(
    client: &mut TcpStream,
    err: &Layer2Error,
    clock: &dyn Clock,
) {
    if let Some(resp) = err.http_client_response() {
        let write_deadline = clock.now_ns().saturating_add(NS_PER_SEC);
        let _ = run_io_with_deadline(clock, write_deadline, false, client.write_all(resp)).await;
        let _ = run_io_with_deadline(clock, write_deadline, false, client.flush()).await;
    }
}

async fn write_best_effort_socks5_reply(client: &mut TcpStream, rep: u8, clock: &dyn Clock) {
    let reply = [
        SOCKS5_VERSION,
        rep,
        0x00,
        SOCKS5_ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let write_deadline = clock.now_ns().saturating_add(NS_PER_SEC);
    let _ = run_io_with_deadline(clock, write_deadline, false, client.write_all(&reply)).await;
    let _ = run_io_with_deadline(clock, write_deadline, false, client.flush()).await;
}

async fn read_http_connect_from_client(
    client: &mut TcpStream,
    initial: ZeroizingBuf,
    clock: &dyn Clock,
    deadline_ns: MonotonicNs,
) -> Result<(ParsedConnectRequest, Vec<u8>), Layer2Error> {
    // Pre-allocate to MAX_CONNECT_HEADER_BYTES inside a Drop-zeroizing guard so
    // extending never reallocates an unzeroized copy and any timeout/error/cancel
    // wipes all raw header bytes (including client Proxy-Authorization).
    let mut buf = ZeroizingBuf::from_vec_min_capacity(initial.into_vec(), MAX_CONNECT_HEADER_BYTES);
    let mut chunk = ZeroizingArray::<4096>::zeroed();

    loop {
        match parse_connect_request(buf.as_slice()) {
            Ok(ParseConnectOutcome::Complete(parsed)) => {
                let leftover = buf.as_slice()[parsed.header_len..].to_vec();
                // `buf` and `chunk` volatile-zeroize their full capacity on Drop.
                return Ok((parsed, leftover));
            }
            Ok(ParseConnectOutcome::Partial) => {
                if buf.len() >= MAX_CONNECT_HEADER_BYTES {
                    return Err(Layer2Error::HeaderTooLarge {
                        limit: MAX_CONNECT_HEADER_BYTES,
                    });
                }
                let max_read = (MAX_CONNECT_HEADER_BYTES - buf.len()).min(chunk.as_slice().len());
                let n = run_io_with_deadline(
                    clock,
                    deadline_ns,
                    false,
                    client.read(&mut chunk.as_mut_slice()[..max_read]),
                )
                .await?;
                if n == 0 {
                    return Err(Layer2Error::UnexpectedEof);
                }
                buf.extend_from_slice(&chunk.as_slice()[..n]);
            }
            Err(err) => {
                return Err(err);
            }
        }
    }
}

async fn negotiate_socks5_client_request(
    client: &mut TcpStream,
    initial: &[u8],
    clock: &dyn Clock,
    deadline_ns: MonotonicNs,
) -> Result<(TargetAddr, Vec<u8>), Layer2Error> {
    let mut reader = PrefixedReader::new(initial, client);

    // 1. Greeting: [VER=0x05, NMETHODS, METHODS...]
    let mut hdr = [0u8; 2];
    reader
        .read_exact_with_deadline(&mut hdr, clock, deadline_ns)
        .await?;
    if hdr[0] != SOCKS5_VERSION {
        return Err(Layer2Error::ClientSocks5Protocol(
            "expected SOCKS5 version 0x05",
        ));
    }
    let nmethods = hdr[1] as usize;
    if nmethods == 0 {
        return Err(Layer2Error::ClientSocks5Protocol("NMETHODS must be >= 1"));
    }
    let mut methods = [0u8; 255];
    reader
        .read_exact_with_deadline(&mut methods[..nmethods], clock, deadline_ns)
        .await?;

    let offers_no_auth = methods[..nmethods].contains(&SOCKS5_AUTH_NONE);
    let leftover_after_greeting = reader.remaining_prebuf();
    drop(reader);

    if !offers_no_auth {
        let reject = [SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE];
        let _ = run_io_with_deadline(clock, deadline_ns, false, client.write_all(&reject)).await;
        let _ = run_io_with_deadline(clock, deadline_ns, false, client.flush()).await;
        return Err(Layer2Error::ClientSocks5NoAcceptableAuth);
    }

    // Reply 0x00 (No Auth) to protected local client.
    let accept = [SOCKS5_VERSION, SOCKS5_AUTH_NONE];
    run_io_with_deadline(clock, deadline_ns, false, client.write_all(&accept)).await?;
    run_io_with_deadline(clock, deadline_ns, false, client.flush()).await?;

    // 2. Client request: [VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT]
    let mut reader = PrefixedReader::new(&leftover_after_greeting, client);
    let mut req_hdr = [0u8; 4];
    reader
        .read_exact_with_deadline(&mut req_hdr, clock, deadline_ns)
        .await?;

    if req_hdr[0] != SOCKS5_VERSION {
        return Err(Layer2Error::ClientSocks5Protocol(
            "invalid SOCKS5 version in request",
        ));
    }
    if req_hdr[2] != 0x00 {
        return Err(Layer2Error::ClientSocks5Protocol(
            "non-zero RSV byte in client SOCKS5 request",
        ));
    }

    let cmd = req_hdr[1];
    if cmd != SOCKS5_CMD_CONNECT {
        drop(reader);
        let err = Layer2Error::UnsupportedSocks5Command(cmd);
        write_best_effort_socks5_reply(client, err.socks5_client_reply_code(), clock).await;
        return Err(err);
    }

    let atyp = req_hdr[3];
    let target_res = match atyp {
        SOCKS5_ATYP_IPV4 => {
            let mut raw = [0u8; 6];
            reader
                .read_exact_with_deadline(&mut raw, clock, deadline_ns)
                .await?;
            let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
            let port = u16::from_be_bytes([raw[4], raw[5]]);
            TargetAddr::new(TargetHost::Ipv4(ip), port)
        }
        SOCKS5_ATYP_IPV6 => {
            let mut raw = [0u8; 18];
            reader
                .read_exact_with_deadline(&mut raw, clock, deadline_ns)
                .await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([raw[16], raw[17]]);
            TargetAddr::new(TargetHost::Ipv6(ip), port)
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len_b = [0u8; 1];
            reader
                .read_exact_with_deadline(&mut len_b, clock, deadline_ns)
                .await?;
            let dlen = len_b[0] as usize;
            if dlen == 0 {
                Err(Layer2Error::InvalidTarget("empty SOCKS5 domain name"))
            } else {
                let mut raw = vec![0u8; dlen + 2];
                reader
                    .read_exact_with_deadline(&mut raw, clock, deadline_ns)
                    .await?;
                let port = u16::from_be_bytes([raw[dlen], raw[dlen + 1]]);
                match std::str::from_utf8(&raw[..dlen]) {
                    Ok(host_str) => TargetAddr::from_host_and_port(host_str, port),
                    Err(_) => Err(Layer2Error::InvalidTarget("non-UTF8 SOCKS5 domain")),
                }
            }
        }
        other => Err(Layer2Error::UnsupportedSocks5Atyp(other)),
    };

    let client_leftover = reader.remaining_prebuf();
    drop(reader);

    match target_res {
        Ok(target) => Ok((target, client_leftover)),
        Err(err) => {
            write_best_effort_socks5_reply(client, err.socks5_client_reply_code(), clock).await;
            Err(err)
        }
    }
}

async fn read_initial_protocol_bytes(
    client: &mut TcpStream,
    prebuf: &[u8],
    clock: &dyn Clock,
    deadline_ns: MonotonicNs,
) -> Result<ZeroizingBuf, Layer2Error> {
    if !prebuf.is_empty() {
        let mut out = ZeroizingBuf::with_capacity(MAX_CONNECT_HEADER_BYTES.max(prebuf.len()));
        out.extend_from_slice(prebuf);
        return Ok(out);
    }
    let mut first = ZeroizingArray::<4096>::zeroed();
    let n = run_io_with_deadline(clock, deadline_ns, false, client.read(first.as_mut_slice()))
        .await?;
    if n == 0 {
        return Err(Layer2Error::UnexpectedEof);
    }
    let mut out = ZeroizingBuf::with_capacity(MAX_CONNECT_HEADER_BYTES);
    out.extend_from_slice(&first.as_slice()[..n]);
    Ok(out)
}

/// Parsed client-side HTTP `CONNECT` or SOCKS5 `0x00` proxy request before
/// policy inspection and outbound dialing (used by self-developed `cm-core`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedClientProxyRequest {
    pub protocol: HandshakeProtocol,
    pub target: TargetAddr,
    pub client_leftover: Vec<u8>,
}

/// Parse an inbound HTTP `CONNECT` or SOCKS5 `0x00` client request without
/// dialing any upstream yet (so `intercept.rs` can enforce domain/app rules
/// and zero-MITM TLS SNI checks with 0 bytes sent upstream on block).
pub async fn accept_client_proxy_request(
    client: &mut TcpStream,
    prebuf: &[u8],
    clock: &dyn Clock,
    timeout_ns: MonotonicNs,
) -> Result<ParsedClientProxyRequest, Layer2Error> {
    let deadline_ns = clock.now_ns().saturating_add(timeout_ns);
    let initial = read_initial_protocol_bytes(client, prebuf, clock, deadline_ns).await?;
    let first_byte = initial.as_slice()[0];

    if first_byte == SOCKS5_VERSION {
        let (target, client_leftover) =
            negotiate_socks5_client_request(client, initial.as_slice(), clock, deadline_ns).await?;
        return Ok(ParsedClientProxyRequest {
            protocol: HandshakeProtocol::Socks5Bridge,
            target,
            client_leftover,
        });
    }

    if first_byte.is_ascii_alphabetic() {
        let (parsed, client_leftover) =
            match read_http_connect_from_client(client, initial, clock, deadline_ns).await {
                Ok(v) => v,
                Err(err) => {
                    write_best_effort_http_error(client, &err, clock).await;
                    return Err(err);
                }
            };
        return Ok(ParsedClientProxyRequest {
            protocol: HandshakeProtocol::HttpConnect,
            target: parsed.target,
            client_leftover,
        });
    }

    Err(Layer2Error::UnknownProtocolByte(first_byte))
}

/// Reply `200 Connection Established` or SOCKS5 `REP=0x00` to the local client.
pub async fn write_client_proxy_established(
    client: &mut TcpStream,
    protocol: HandshakeProtocol,
    clock: &dyn Clock,
    timeout_ns: MonotonicNs,
) -> Result<(), Layer2Error> {
    let deadline_ns = clock.now_ns().saturating_add(timeout_ns);
    match protocol {
        HandshakeProtocol::HttpConnect => {
            run_io_with_deadline(clock, deadline_ns, false, client.write_all(HTTP_200_ESTABLISHED))
                .await?;
            run_io_with_deadline(clock, deadline_ns, false, client.flush()).await?;
        }
        HandshakeProtocol::Socks5Bridge => {
            let ok_reply = [
                SOCKS5_VERSION,
                SOCKS5_REP_SUCCEEDED,
                0x00,
                SOCKS5_ATYP_IPV4,
                0,
                0,
                0,
                0,
                0,
                0,
            ];
            run_io_with_deadline(clock, deadline_ns, false, client.write_all(&ok_reply)).await?;
            run_io_with_deadline(clock, deadline_ns, false, client.flush()).await?;
        }
        HandshakeProtocol::TransparentL4 => {}
    }
    Ok(())
}

/// Reply `403 Forbidden` or SOCKS5 `REP=0x02 (Not Allowed)` to the local client.
pub async fn write_client_proxy_forbidden(
    client: &mut TcpStream,
    protocol: HandshakeProtocol,
    clock: &dyn Clock,
) {
    match protocol {
        HandshakeProtocol::HttpConnect => {
            write_best_effort_http_error(client, &Layer2Error::ForbiddenTarget("blocked"), clock)
                .await;
        }
        HandshakeProtocol::Socks5Bridge => {
            write_best_effort_socks5_reply(client, SOCKS5_REP_NOT_ALLOWED, clock).await;
        }
        HandshakeProtocol::TransparentL4 => {}
    }
}

/// Reply `502 Bad Gateway` or SOCKS5 `REP=0x01 (General Failure)` to the local client.
pub async fn write_client_proxy_bad_gateway(
    client: &mut TcpStream,
    protocol: HandshakeProtocol,
    clock: &dyn Clock,
) {
    match protocol {
        HandshakeProtocol::HttpConnect => {
            write_best_effort_http_error(client, &Layer2Error::Io("upstream error".into()), clock)
                .await;
        }
        HandshakeProtocol::Socks5Bridge => {
            write_best_effort_socks5_reply(client, SOCKS5_REP_GENERAL_FAILURE, clock).await;
        }
        HandshakeProtocol::TransparentL4 => {}
    }
}

/// Run the Managed Layer-2 client + upstream handshake over an already-connected
/// loopback upstream stream (e.g. dialed to `127.0.0.1:17893` before entering
/// handshake so connect failures can immediately fence the gate).
pub async fn run_managed_handshake_on_upstream(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    prebuf: &[u8],
    creds: &ProxyCredentials,
    clock: &dyn Clock,
    timeout_ns: MonotonicNs,
) -> Result<ManagedHandshakeOutcome, Layer2Error> {
    let deadline_ns = clock.now_ns().saturating_add(timeout_ns);
    let initial = read_initial_protocol_bytes(client, prebuf, clock, deadline_ns).await?;
    let first_byte = initial.as_slice()[0];

    if first_byte == SOCKS5_VERSION {
        let (target, client_leftover) =
            negotiate_socks5_client_request(client, initial.as_slice(), clock, deadline_ns).await?;
        if let Err(err) =
            socks5_handshake_authenticated_stream(upstream, creds, &target, clock, deadline_ns)
                .await
        {
            write_best_effort_socks5_reply(client, SOCKS5_REP_GENERAL_FAILURE, clock).await;
            return Err(err);
        }
        let ok_reply = [
            SOCKS5_VERSION,
            SOCKS5_REP_SUCCEEDED,
            0x00,
            SOCKS5_ATYP_IPV4,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        run_io_with_deadline(clock, deadline_ns, false, client.write_all(&ok_reply)).await?;
        run_io_with_deadline(clock, deadline_ns, false, client.flush()).await?;

        return Ok(ManagedHandshakeOutcome {
            client_leftover,
            protocol: HandshakeProtocol::Socks5Bridge,
            target,
            stripped_proxy_auth_count: 0,
        });
    }

    if first_byte.is_ascii_alphabetic() {
        let (parsed, client_leftover) =
            match read_http_connect_from_client(client, initial, clock, deadline_ns).await {
                Ok(v) => v,
                Err(err) => {
                    write_best_effort_http_error(client, &err, clock).await;
                    return Err(err);
                }
            };

        if let Err(err) = socks5_handshake_authenticated_stream(
            upstream,
            creds,
            &parsed.target,
            clock,
            deadline_ns,
        )
        .await
        {
            write_best_effort_http_error(client, &err, clock).await;
            return Err(err);
        }

        run_io_with_deadline(
            clock,
            deadline_ns,
            false,
            client.write_all(HTTP_200_ESTABLISHED),
        )
        .await?;
        run_io_with_deadline(clock, deadline_ns, false, client.flush()).await?;

        return Ok(ManagedHandshakeOutcome {
            client_leftover,
            protocol: HandshakeProtocol::HttpConnect,
            target: parsed.target,
            stripped_proxy_auth_count: parsed.stripped_proxy_auth_count,
        });
    }

    // Unknown leading byte: fail closed with ZERO bytes sent to client or upstream.
    Err(Layer2Error::UnknownProtocolByte(first_byte))
}

/// Establish the Layer-2 upstream connection for Listener 1A according to `mode`,
/// using an explicit sleep-advancing [`Clock`] and nanosecond timeout budget.
///
/// - [`UpstreamMode::ExternalPlain`]: dials `127.0.0.1:port` and returns `prebuf`
///   untouched for transparent L4 forwarding.
/// - [`UpstreamMode::ManagedAuth`]: performs fail-closed HTTP `CONNECT` or SOCKS5
///   `0x00` client parsing, dials `127.0.0.1:port` using authenticated RFC 1928 /
///   RFC 1929 SOCKS5 (`0x02` only), and replies to the client without ever
///   emitting `407` or `Proxy-Authenticate`.
pub async fn establish_upstream_with_clock(
    client: &mut TcpStream,
    prebuf: &[u8],
    mode: &UpstreamMode,
    clock: &dyn Clock,
    timeout_ns: MonotonicNs,
) -> Result<EstablishedUpstream, Layer2Error> {
    let port = mode.port();
    if port == 0 {
        return Err(Layer2Error::InvalidUpstreamPort);
    }
    let deadline_ns = clock.now_ns().saturating_add(timeout_ns);

    match mode {
        UpstreamMode::ExternalPlain { port } => {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, *port));
            let upstream =
                run_io_with_deadline(clock, deadline_ns, true, TcpStream::connect(addr)).await?;
            let _ = upstream.set_nodelay(true);
            Ok(EstablishedUpstream {
                upstream,
                client_leftover: prebuf.to_vec(),
                protocol: HandshakeProtocol::TransparentL4,
                target: None,
                stripped_proxy_auth_count: 0,
            })
        }
        UpstreamMode::ManagedUnconfigured | UpstreamMode::DirectOutbound(_) => {
            Err(Layer2Error::InvalidUpstreamPort)
        }
        UpstreamMode::ManagedAuth { port, creds } => {
            let initial = read_initial_protocol_bytes(client, prebuf, clock, deadline_ns).await?;
            let first_byte = initial.as_slice()[0];

            if first_byte == SOCKS5_VERSION {
                let (target, client_leftover) = negotiate_socks5_client_request(
                    client,
                    initial.as_slice(),
                    clock,
                    deadline_ns,
                )
                .await?;

                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, *port));
                let mut upstream = match run_io_with_deadline(
                    clock,
                    deadline_ns,
                    true,
                    TcpStream::connect(addr),
                )
                .await
                {
                    Ok(s) => s,
                    Err(err) => {
                        write_best_effort_socks5_reply(client, SOCKS5_REP_GENERAL_FAILURE, clock)
                            .await;
                        return Err(err);
                    }
                };
                let _ = upstream.set_nodelay(true);

                if let Err(err) = socks5_handshake_authenticated_stream(
                    &mut upstream,
                    creds,
                    &target,
                    clock,
                    deadline_ns,
                )
                .await
                {
                    write_best_effort_socks5_reply(client, SOCKS5_REP_GENERAL_FAILURE, clock).await;
                    return Err(err);
                }

                let ok_reply = [
                    SOCKS5_VERSION,
                    SOCKS5_REP_SUCCEEDED,
                    0x00,
                    SOCKS5_ATYP_IPV4,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ];
                run_io_with_deadline(clock, deadline_ns, false, client.write_all(&ok_reply)).await?;
                run_io_with_deadline(clock, deadline_ns, false, client.flush()).await?;

                return Ok(EstablishedUpstream {
                    upstream,
                    client_leftover,
                    protocol: HandshakeProtocol::Socks5Bridge,
                    target: Some(target),
                    stripped_proxy_auth_count: 0,
                });
            }

            if first_byte.is_ascii_alphabetic() {
                let (parsed, client_leftover) =
                    match read_http_connect_from_client(client, initial, clock, deadline_ns).await {
                        Ok(v) => v,
                        Err(err) => {
                            write_best_effort_http_error(client, &err, clock).await;
                            return Err(err);
                        }
                    };

                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, *port));
                let mut upstream = match run_io_with_deadline(
                    clock,
                    deadline_ns,
                    true,
                    TcpStream::connect(addr),
                )
                .await
                {
                    Ok(s) => s,
                    Err(err) => {
                        write_best_effort_http_error(client, &err, clock).await;
                        return Err(err);
                    }
                };
                let _ = upstream.set_nodelay(true);

                if let Err(err) = socks5_handshake_authenticated_stream(
                    &mut upstream,
                    creds,
                    &parsed.target,
                    clock,
                    deadline_ns,
                )
                .await
                {
                    write_best_effort_http_error(client, &err, clock).await;
                    return Err(err);
                }

                run_io_with_deadline(
                    clock,
                    deadline_ns,
                    false,
                    client.write_all(HTTP_200_ESTABLISHED),
                )
                .await?;
                run_io_with_deadline(clock, deadline_ns, false, client.flush()).await?;

                return Ok(EstablishedUpstream {
                    upstream,
                    client_leftover,
                    protocol: HandshakeProtocol::HttpConnect,
                    target: Some(parsed.target),
                    stripped_proxy_auth_count: parsed.stripped_proxy_auth_count,
                });
            }

            // Unknown leading byte: fail closed with ZERO bytes sent.
            Err(Layer2Error::UnknownProtocolByte(first_byte))
        }
    }
}

/// Establish the Layer-2 upstream connection using [`SystemMonotonicClock`] and
/// the default `5s` ([`HANDSHAKE_TIMEOUT_NS`]) handshake timeout.
pub async fn establish_upstream(
    client: &mut TcpStream,
    prebuf: &[u8],
    mode: &UpstreamMode,
) -> Result<EstablishedUpstream, Layer2Error> {
    let clock = SystemMonotonicClock::new();
    establish_upstream_with_clock(client, prebuf, mode, &clock, HANDSHAKE_TIMEOUT_NS).await
}

// ---------------------------------------------------------------------------
// Unit & Mock-TCP Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::VirtualClock;
    use tokio::net::TcpListener;

    fn test_creds() -> Arc<ProxyCredentials> {
        Arc::new(
            ProxyCredentials::from_parts(
                "cfc_user_0123456789abcdef",
                b"super_secret_session_password_9876543210".to_vec(),
            )
            .expect("valid test credentials"),
        )
    }

    async fn spawn_tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_fut = TcpStream::connect(addr);
        let accept_fut = listener.accept();
        let (client, (server, _)) = tokio::try_join!(client_fut, accept_fut).unwrap();
        (client, server)
    }

    /// Mock upstream SOCKS5 server with configurable method selection, auth status,
    /// CONNECT reply, and bound address encoding.
    #[derive(Clone)]
    struct MockSocks5Config {
        expected_user: String,
        expected_pass: String,
        force_method_reply: Option<u8>,
        force_auth_status: Option<u8>,
        force_connect_rep: u8,
        bound_addr_bytes: Vec<u8>, // starts with ATYP byte
        echo_after_connect: bool,
    }

    impl MockSocks5Config {
        fn accepting(creds: &ProxyCredentials) -> Self {
            Self {
                expected_user: creds.username().to_owned(),
                expected_pass: String::from_utf8(creds.password().expose_bytes().to_vec()).unwrap(),
                force_method_reply: None,
                force_auth_status: None,
                force_connect_rep: SOCKS5_REP_SUCCEEDED,
                bound_addr_bytes: vec![SOCKS5_ATYP_IPV4, 127, 0, 0, 1, 0x45, 0xe5],
                echo_after_connect: true,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ObservedSocks5Upstream {
        offered_methods: Vec<u8>,
        auth_user: Option<String>,
        auth_pass: Option<String>,
        cmd: Option<u8>,
        atyp: Option<u8>,
        target_host: Option<String>,
        target_port: Option<u16>,
    }

    async fn spawn_mock_socks5_server(
        cfg: MockSocks5Config,
    ) -> (u16, tokio::task::JoinHandle<ObservedSocks5Upstream>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut obs = ObservedSocks5Upstream {
                offered_methods: Vec::new(),
                auth_user: None,
                auth_pass: None,
                cmd: None,
                atyp: None,
                target_host: None,
                target_port: None,
            };

            // 1. Read greeting
            let mut hdr = [0u8; 2];
            if sock.read_exact(&mut hdr).await.is_err() {
                return obs;
            }
            assert_eq!(hdr[0], SOCKS5_VERSION);
            let mut methods = vec![0u8; hdr[1] as usize];
            if sock.read_exact(&mut methods).await.is_err() {
                return obs;
            }
            obs.offered_methods = methods.clone();

            let selected_method = cfg.force_method_reply.unwrap_or_else(|| {
                if methods.contains(&SOCKS5_AUTH_USERPASS) {
                    SOCKS5_AUTH_USERPASS
                } else {
                    SOCKS5_AUTH_NO_ACCEPTABLE
                }
            });
            let _ = sock.write_all(&[SOCKS5_VERSION, selected_method]).await;
            let _ = sock.flush().await;
            if selected_method != SOCKS5_AUTH_USERPASS {
                return obs;
            }

            // 2. Read RFC 1929 auth
            let mut v_ulen = [0u8; 2];
            if sock.read_exact(&mut v_ulen).await.is_err() {
                return obs;
            }
            assert_eq!(v_ulen[0], SOCKS5_USERPASS_VERSION);
            let mut u = vec![0u8; v_ulen[1] as usize];
            sock.read_exact(&mut u).await.unwrap();
            let mut plen = [0u8; 1];
            sock.read_exact(&mut plen).await.unwrap();
            let mut p = vec![0u8; plen[0] as usize];
            sock.read_exact(&mut p).await.unwrap();

            let u_str = String::from_utf8(u).unwrap();
            let p_str = String::from_utf8(p).unwrap();
            let auth_ok = u_str == cfg.expected_user && p_str == cfg.expected_pass;
            obs.auth_user = Some(u_str);
            obs.auth_pass = Some(p_str);

            let status = cfg
                .force_auth_status
                .unwrap_or(if auth_ok { 0x00 } else { 0x01 });
            let _ = sock.write_all(&[SOCKS5_USERPASS_VERSION, status]).await;
            let _ = sock.flush().await;
            if status != SOCKS5_AUTH_STATUS_OK {
                return obs;
            }

            // 3. Read CONNECT request
            let mut req_hdr = [0u8; 4];
            if sock.read_exact(&mut req_hdr).await.is_err() {
                return obs;
            }
            assert_eq!(req_hdr[0], SOCKS5_VERSION);
            assert_eq!(req_hdr[2], 0x00);
            obs.cmd = Some(req_hdr[1]);
            obs.atyp = Some(req_hdr[3]);

            let host_str = match req_hdr[3] {
                SOCKS5_ATYP_IPV4 => {
                    let mut b = [0u8; 4];
                    sock.read_exact(&mut b).await.unwrap();
                    Ipv4Addr::from(b).to_string()
                }
                SOCKS5_ATYP_IPV6 => {
                    let mut b = [0u8; 16];
                    sock.read_exact(&mut b).await.unwrap();
                    Ipv6Addr::from(b).to_string()
                }
                SOCKS5_ATYP_DOMAIN => {
                    let mut l = [0u8; 1];
                    sock.read_exact(&mut l).await.unwrap();
                    let mut d = vec![0u8; l[0] as usize];
                    sock.read_exact(&mut d).await.unwrap();
                    String::from_utf8(d).unwrap()
                }
                other => panic!("unexpected ATYP 0x{other:02x}"),
            };
            let mut port_b = [0u8; 2];
            sock.read_exact(&mut port_b).await.unwrap();
            obs.target_host = Some(host_str);
            obs.target_port = Some(u16::from_be_bytes(port_b));

            let mut reply = vec![SOCKS5_VERSION, cfg.force_connect_rep, 0x00];
            reply.extend_from_slice(&cfg.bound_addr_bytes);
            let _ = sock.write_all(&reply).await;
            let _ = sock.flush().await;

            if cfg.force_connect_rep == SOCKS5_REP_SUCCEEDED && cfg.echo_after_connect {
                let mut buf = [0u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await {
                    if n > 0 {
                        let _ = sock.write_all(&buf[..n]).await;
                        let _ = sock.flush().await;
                    }
                }
            }
            obs
        });
        (port, handle)
    }

    // -----------------------------------------------------------------------
    // Secret Redaction & Volatile Zeroization Tests
    // -----------------------------------------------------------------------

    #[test]
    fn credentials_debug_display_and_upstream_mode_redact_secrets() {
        let user = "unique_user_token_alpha_77";
        let pass = "unique_pass_token_omega_99";
        let creds = Arc::new(ProxyCredentials::from_parts(user, pass.as_bytes().to_vec()).unwrap());
        let mode = UpstreamMode::ManagedAuth {
            port: MANAGED_UPSTREAM_PORT,
            creds: Arc::clone(&creds),
        };

        let dbg_creds = format!("{creds:?}");
        let disp_creds = format!("{creds}");
        let dbg_mode = format!("{mode:?}");

        assert_eq!(dbg_creds, "ProxyCredentials([REDACTED])");
        assert_eq!(disp_creds, "[REDACTED]");
        assert!(!dbg_creds.contains(user));
        assert!(!dbg_creds.contains(pass));
        assert!(!disp_creds.contains(user));
        assert!(!disp_creds.contains(pass));
        assert!(!dbg_mode.contains(user));
        assert!(!dbg_mode.contains(pass));
        assert!(dbg_mode.contains("17893"));
        assert!(dbg_mode.contains("[REDACTED]"));

        // Generated credentials have 32-char hex username & 64-char hex password and redact cleanly.
        let gen = ProxyCredentials::generate().unwrap();
        assert_eq!(gen.username().len(), 32);
        assert_eq!(gen.password().len(), 64);
        let gen_dbg = format!("{gen:?}");
        assert!(!gen_dbg.contains(gen.username()));
        assert!(!gen_dbg.contains(std::str::from_utf8(gen.password().expose_bytes()).unwrap()));
    }

    #[test]
    fn volatile_zeroization_overwrites_buffers_and_strings() {
        let mut raw = b"sensitive_material_123456".to_vec();
        volatile_zeroize_bytes(&mut raw);
        assert!(raw.iter().all(|&b| b == 0));

        let mut s = String::from("secret_username_abcdef");
        // Verify in-place byte wipe before clearing.
        let bytes = unsafe { s.as_bytes_mut() };
        volatile_zeroize_bytes(bytes);
        assert!(s.as_bytes().iter().all(|&b| b == 0));
        volatile_zeroize_string(&mut s);
        assert!(s.is_empty());

        // Reject invalid credential characters & bounds.
        assert!(ProxyCredentials::from_parts("", b"pass".to_vec()).is_err());
        assert!(ProxyCredentials::from_parts("bad:user", b"pass".to_vec()).is_err());
        assert!(ProxyCredentials::from_parts("bad\r\nuser", b"pass".to_vec()).is_err());
        assert!(ProxyCredentials::from_parts("a".repeat(256), b"pass".to_vec()).is_err());
        assert!(ProxyCredentials::from_parts("user", b"".to_vec()).is_err());
    }

    // -----------------------------------------------------------------------
    // Pure HTTP CONNECT Parser Tests
    // -----------------------------------------------------------------------

    #[test]
    fn parse_connect_strips_proxy_auth_and_accepts_zero_content_length() {
        let raw = b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\
Host: api.anthropic.com:443\r\n\
Proxy-Authorization: Basic c2VjcmV0OnBhc3M=\r\n\
User-Agent: ClaudeDesktop/1.0\r\n\
Content-Length: 0\r\n\
\r\n";
        let outcome = parse_connect_request(raw).unwrap();
        let ParseConnectOutcome::Complete(parsed) = outcome else {
            panic!("expected Complete");
        };
        assert_eq!(
            parsed.target,
            TargetAddr {
                host: TargetHost::Domain("api.anthropic.com".to_owned()),
                port: 443,
            }
        );
        assert_eq!(parsed.header_len, raw.len());
        assert_eq!(parsed.stripped_proxy_auth_count, 1);
        assert!(!parsed
            .sanitized_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization")));
        assert!(parsed
            .sanitized_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("user-agent")));
    }

    #[test]
    fn parse_connect_rejects_framing_smuggling_and_crlf_violations() {
        // Non-zero Content-Length rejected
        let cl_nonzero = b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\
Host: api.anthropic.com:443\r\n\
Content-Length: 5\r\n\
\r\n";
        assert!(matches!(
            parse_connect_request(cl_nonzero),
            Err(Layer2Error::InvalidHttp(_))
        ));

        // Duplicate Content-Length rejected
        let cl_dup = b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\
Content-Length: 0\r\n\
Content-Length: 0\r\n\
\r\n";
        assert!(matches!(
            parse_connect_request(cl_dup),
            Err(Layer2Error::InvalidHttp(_))
        ));

        // Transfer-Encoding rejected
        let te = b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\
Host: api.anthropic.com:443\r\n\
Transfer-Encoding: chunked\r\n\
\r\n";
        assert!(matches!(
            parse_connect_request(te),
            Err(Layer2Error::InvalidHttp(_))
        ));

        // Bare LF rejected (strict CRLF)
        let bare_lf = b"CONNECT api.anthropic.com:443 HTTP/1.1\nHost: api.anthropic.com:443\n\n";
        assert!(matches!(
            parse_connect_request(bare_lf),
            Err(Layer2Error::InvalidHttp(_))
        ));

        // Bare CR rejected
        let bare_cr = b"CONNECT api.anthropic.com:443 HTTP/1.1\rHost: api.anthropic.com:443\r\n\r\n";
        assert!(matches!(
            parse_connect_request(bare_cr),
            Err(Layer2Error::InvalidHttp(_))
        ));

        // Leading CRLF empty line rejected
        let leading_crlf = b"\r\nCONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n";
        assert!(matches!(
            parse_connect_request(leading_crlf),
            Err(Layer2Error::InvalidHttp(_))
        ));

        // Host mismatch smuggling rejected
        let host_mismatch = b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\
Host: 127.0.0.1:80\r\n\
\r\n";
        assert!(matches!(
            parse_connect_request(host_mismatch),
            Err(Layer2Error::InvalidHttp(_))
        ));
    }

    #[test]
    fn parse_connect_enforces_16kib_and_64_header_bounds() {
        // Exactly 64 headers accepted
        let mut req_64 = b"CONNECT example.com:443 HTTP/1.1\r\n".to_vec();
        for i in 0..64 {
            req_64.extend_from_slice(format!("X-H-{i}: v\r\n").as_bytes());
        }
        req_64.extend_from_slice(b"\r\n");
        assert!(matches!(
            parse_connect_request(&req_64),
            Ok(ParseConnectOutcome::Complete(_))
        ));

        // 65 headers rejected
        let mut req_65 = b"CONNECT example.com:443 HTTP/1.1\r\n".to_vec();
        for i in 0..65 {
            req_65.extend_from_slice(format!("X-H-{i}: v\r\n").as_bytes());
        }
        req_65.extend_from_slice(b"\r\n");
        assert!(matches!(
            parse_connect_request(&req_65),
            Err(Layer2Error::TooManyHeaders { limit: 64 })
        ));

        // Header > 16 KiB rejected
        let mut big = b"CONNECT example.com:443 HTTP/1.1\r\nX-Pad: ".to_vec();
        big.resize(MAX_CONNECT_HEADER_BYTES + 16, b'A');
        big.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(
            parse_connect_request(&big),
            Err(Layer2Error::HeaderTooLarge {
                limit: MAX_CONNECT_HEADER_BYTES
            })
        ));
    }

    #[test]
    fn target_validation_rejects_loopback_unspecified_link_local_and_localhost() {
        let forbidden_targets = [
            "127.0.0.1:443",
            "127.0.0.2:80",
            "127.255.255.254:8080",
            "[::1]:443",
            "[::ffff:127.0.0.1]:443",
            "[::127.0.0.1]:443",
            "0.0.0.0:443",
            "0.1.2.3:443",
            "[::]:443",
            "[::ffff:0.0.0.0]:443",
            "169.254.169.254:80",
            "169.254.0.1:443",
            "[::ffff:169.254.169.254]:80",
            "[fe80::1]:443",
            "[febf::abcd]:443",
            "localhost:443",
            "LOCALHOST:443",
            "localhost.:443",
            "sub.localhost:443",
            "foo.LOCALHOST.:443",
            "localhost.localdomain:443",
            // Non-canonical numeric/hex IPv4 bypasses
            "127.1:443",
            "0177.0.0.1:443",
            "2130706433:443",
            "0x7f000001:443",
            "0x7f.0x0.0x0.0x1:443",
        ];

        for target in forbidden_targets {
            let res = parse_connect_authority(target);
            assert!(
                matches!(res, Err(Layer2Error::ForbiddenTarget(_))),
                "expected ForbiddenTarget for {target}, got {res:?}"
            );
        }

        // Valid public IPv4, IPv6, and domain targets accepted
        assert!(parse_connect_authority("api.anthropic.com:443").is_ok());
        assert!(parse_connect_authority("1.1.1.1:443").is_ok());
        assert!(parse_connect_authority("93.184.216.34:443").is_ok());
        assert!(parse_connect_authority("[2606:4700:4700::1111]:443").is_ok());
        assert!(parse_connect_authority("[::ffff:93.184.216.34]:443").is_ok());
    }

    // -----------------------------------------------------------------------
    // Async Mock-TCP Integration Tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn connect_to_socks5_authenticated_domain_strips_client_auth_and_tunnels() {
        let creds = test_creds();
        let mut mock_cfg = MockSocks5Config::accepting(&creds);
        // Use ATYP=0x03 domain bound address to verify bound address draining too.
        let mut bnd = vec![SOCKS5_ATYP_DOMAIN, 10];
        bnd.extend_from_slice(b"bound.test");
        bnd.extend_from_slice(&443u16.to_be_bytes());
        mock_cfg.bound_addr_bytes = bnd;

        let (upstream_port, server_handle) = spawn_mock_socks5_server(mock_cfg).await;
        let mode = UpstreamMode::ManagedAuth {
            port: upstream_port,
            creds: Arc::clone(&creds),
        };

        let (mut client_end, mut gw_client_side) = spawn_tcp_pair().await;

        let gw_task = tokio::spawn(async move {
            let mut est = establish_upstream(&mut gw_client_side, &[], &mode)
                .await
                .expect("CONNECT -> SOCKS5 auth should succeed");
            assert_eq!(est.protocol, HandshakeProtocol::HttpConnect);
            assert_eq!(est.stripped_proxy_auth_count, 1);
            assert_eq!(
                est.target,
                Some(TargetAddr {
                    host: TargetHost::Domain("api.anthropic.com".to_owned()),
                    port: 443,
                })
            );
            // Forward one payload round-trip to prove bound address was drained cleanly.
            let mut payload = [0u8; 16];
            let n = gw_client_side.read(&mut payload).await.unwrap();
            est.upstream.write_all(&payload[..n]).await.unwrap();
            let mut echoed = [0u8; 16];
            let m = est.upstream.read(&mut echoed).await.unwrap();
            gw_client_side.write_all(&echoed[..m]).await.unwrap();
        });

        let req = b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\
Host: api.anthropic.com:443\r\n\
Proxy-Authorization: Basic Y2xpZW50OmxlYWtlZA==\r\n\
\r\n";
        client_end.write_all(req).await.unwrap();

        let mut resp = vec![0u8; HTTP_200_ESTABLISHED.len()];
        client_end.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, HTTP_200_ESTABLISHED);

        client_end.write_all(b"ping-tunnel").await.unwrap();
        let mut echoed = [0u8; 11];
        client_end.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping-tunnel");

        gw_task.await.unwrap();
        let obs = server_handle.await.unwrap();
        assert_eq!(obs.offered_methods, vec![SOCKS5_AUTH_USERPASS]);
        assert_eq!(obs.auth_user.as_deref(), Some(creds.username()));
        assert_eq!(
            obs.auth_pass.as_deref(),
            Some(std::str::from_utf8(creds.password().expose_bytes()).unwrap())
        );
        assert_eq!(obs.cmd, Some(SOCKS5_CMD_CONNECT));
        assert_eq!(obs.atyp, Some(SOCKS5_ATYP_DOMAIN));
        assert_eq!(obs.target_host.as_deref(), Some("api.anthropic.com"));
        assert_eq!(obs.target_port, Some(443));
    }

    #[tokio::test]
    async fn socks5_connect_authenticated_supports_ipv4_and_ipv6_literals() {
        let creds = test_creds();

        // IPv4 target + IPv4 bound addr
        let (port4, h4) = spawn_mock_socks5_server(MockSocks5Config::accepting(&creds)).await;
        let t4 = TargetAddr::new(TargetHost::Ipv4(Ipv4Addr::new(93, 184, 216, 34)), 443).unwrap();
        let mut s4 = socks5_connect_authenticated(port4, &creds, &t4)
            .await
            .unwrap();
        s4.write_all(b"v4ok").await.unwrap();
        let mut buf4 = [0u8; 4];
        s4.read_exact(&mut buf4).await.unwrap();
        assert_eq!(&buf4, b"v4ok");
        let obs4 = h4.await.unwrap();
        assert_eq!(obs4.offered_methods, vec![SOCKS5_AUTH_USERPASS]);
        assert_eq!(obs4.atyp, Some(SOCKS5_ATYP_IPV4));
        assert_eq!(obs4.target_host.as_deref(), Some("93.184.216.34"));
        assert_eq!(obs4.target_port, Some(443));

        // IPv6 target + IPv6 bound addr
        let mut cfg6 = MockSocks5Config::accepting(&creds);
        let mut bnd6 = vec![SOCKS5_ATYP_IPV6];
        bnd6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        bnd6.extend_from_slice(&17893u16.to_be_bytes());
        cfg6.bound_addr_bytes = bnd6;

        let (port6, h6) = spawn_mock_socks5_server(cfg6).await;
        let v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let t6 = TargetAddr::new(TargetHost::Ipv6(v6), 8443).unwrap();
        let mut s6 = socks5_connect_authenticated(port6, &creds, &t6)
            .await
            .unwrap();
        s6.write_all(b"v6ok").await.unwrap();
        let mut buf6 = [0u8; 4];
        s6.read_exact(&mut buf6).await.unwrap();
        assert_eq!(&buf6, b"v6ok");
        let obs6 = h6.await.unwrap();
        assert_eq!(obs6.atyp, Some(SOCKS5_ATYP_IPV6));
        assert_eq!(obs6.target_host.as_deref(), Some("2606:4700:4700::1111"));
        assert_eq!(obs6.target_port, Some(8443));
    }

    #[tokio::test]
    async fn plaintext_http_methods_return_exact_405_response() {
        let creds = test_creds();
        let mode = UpstreamMode::ManagedAuth {
            port: 1, // never dialed
            creds,
        };

        let requests: &[&[u8]] = &[
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"POST http://example.com/api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nbody",
            b"HEAD http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"PUT http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ];

        for &raw in requests {
            let (mut client_end, mut gw_client_side) = spawn_tcp_pair().await;
            let mode_cloned = mode.clone();
            let gw_task = tokio::spawn(async move {
                establish_upstream(&mut gw_client_side, &[], &mode_cloned).await
            });

            client_end.write_all(raw).await.unwrap();
            let mut resp = Vec::new();
            client_end.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, HTTP_405_RESPONSE);

            let res = gw_task.await.unwrap();
            assert!(matches!(res, Err(Layer2Error::MethodNotAllowed(_))));
        }
    }

    #[tokio::test]
    async fn connect_rejects_loopback_and_localhost_with_403_without_dialing_upstream() {
        let creds = test_creds();
        let mode = UpstreamMode::ManagedAuth {
            port: 1, // never dialed
            creds,
        };

        for target in [
            "127.0.0.1:7893",
            "[::1]:17893",
            "0.0.0.0:80",
            "169.254.169.254:80",
            "[fe80::1]:443",
            "localhost:443",
        ] {
            let (mut client_end, mut gw_client_side) = spawn_tcp_pair().await;
            let mode_cloned = mode.clone();
            let gw_task = tokio::spawn(async move {
                establish_upstream(&mut gw_client_side, &[], &mode_cloned).await
            });

            let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            client_end.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            client_end.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, HTTP_403_RESPONSE, "expected 403 for {target}");

            let res = gw_task.await.unwrap();
            assert!(matches!(res, Err(Layer2Error::ForbiddenTarget(_))));
        }
    }

    #[tokio::test]
    async fn unauthenticated_or_failing_upstream_fails_closed_and_never_emits_407() {
        let creds = test_creds();
        let target = TargetAddr::parse_authority("api.anthropic.com:443").unwrap();

        // Case 1: Upstream replies 0x00 (unauthenticated) -> MUST fail closed!
        let mut cfg_unauth = MockSocks5Config::accepting(&creds);
        cfg_unauth.force_method_reply = Some(SOCKS5_AUTH_NONE);
        let (p_unauth, h_unauth) = spawn_mock_socks5_server(cfg_unauth).await;
        let err = socks5_connect_authenticated(p_unauth, &creds, &target)
            .await
            .unwrap_err();
        assert_eq!(err, Layer2Error::UpstreamUnauthenticated);
        let obs = h_unauth.await.unwrap();
        assert_eq!(obs.offered_methods, vec![SOCKS5_AUTH_USERPASS]);
        assert!(obs.auth_user.is_none());

        // Case 2: Upstream replies 0xFF (no acceptable auth) -> fail closed!
        let mut cfg_ff = MockSocks5Config::accepting(&creds);
        cfg_ff.force_method_reply = Some(SOCKS5_AUTH_NO_ACCEPTABLE);
        let (p_ff, h_ff) = spawn_mock_socks5_server(cfg_ff).await;
        let err = socks5_connect_authenticated(p_ff, &creds, &target)
            .await
            .unwrap_err();
        assert_eq!(err, Layer2Error::UpstreamNoAcceptableAuth);
        let _ = h_ff.await.unwrap();

        // Case 3: Upstream rejects RFC 1929 password (status 0x01) -> HTTP client gets 502, NEVER 407!
        let mut cfg_bad_auth = MockSocks5Config::accepting(&creds);
        cfg_bad_auth.force_auth_status = Some(0x01);
        let (p_bad, h_bad) = spawn_mock_socks5_server(cfg_bad_auth).await;
        let mode = UpstreamMode::ManagedAuth {
            port: p_bad,
            creds: Arc::clone(&creds),
        };
        let (mut client_end, mut gw_client_side) = spawn_tcp_pair().await;
        let gw_task = tokio::spawn(async move {
            establish_upstream(&mut gw_client_side, &[], &mode).await
        });

        client_end
            .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        client_end.read_to_end(&mut resp).await.unwrap();
        let resp_text = String::from_utf8(resp).unwrap();
        assert_eq!(resp_text.as_bytes(), HTTP_502_RESPONSE);
        assert!(!resp_text.contains("407"));
        assert!(!resp_text.to_ascii_lowercase().contains("proxy-authenticate"));
        assert!(!resp_text.contains(creds.username()));

        let err = gw_task.await.unwrap().unwrap_err();
        assert_eq!(err, Layer2Error::UpstreamAuthFailed(0x01));
        let _ = h_bad.await.unwrap();

        // Verify helper never passes through 407.
        assert_eq!(sanitize_upstream_http_status(407), 502);
        assert!(is_forbidden_proxy_auth_header("Proxy-Authenticate"));
        assert!(is_forbidden_proxy_auth_header("proxy-authorization"));
    }

    #[tokio::test]
    async fn socks5_client_noauth_bridges_to_upstream_rfc1929_and_rejects_bind_udp() {
        let creds = test_creds();
        let (upstream_port, server_handle) =
            spawn_mock_socks5_server(MockSocks5Config::accepting(&creds)).await;
        let mode = UpstreamMode::ManagedAuth {
            port: upstream_port,
            creds: Arc::clone(&creds),
        };

        // 1. Successful SOCKS5 0x00 -> upstream 0x02 CMD=0x01 ATYP=0x03 bridge
        let (mut client_end, mut gw_client_side) = spawn_tcp_pair().await;
        let mode_ok = mode.clone();
        let gw_task = tokio::spawn(async move {
            let mut est = establish_upstream(&mut gw_client_side, &[], &mode_ok)
                .await
                .expect("SOCKS5 0x00 -> 0x02 bridge should succeed");
            assert_eq!(est.protocol, HandshakeProtocol::Socks5Bridge);
            assert_eq!(
                est.target,
                Some(TargetAddr {
                    host: TargetHost::Domain("claude.ai".to_owned()),
                    port: 443,
                })
            );
            let mut buf = [0u8; 8];
            let n = gw_client_side.read(&mut buf).await.unwrap();
            est.upstream.write_all(&buf[..n]).await.unwrap();
            let mut out = [0u8; 8];
            let m = est.upstream.read(&mut out).await.unwrap();
            gw_client_side.write_all(&out[..m]).await.unwrap();
        });

        client_end
            .write_all(&[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_NONE])
            .await
            .unwrap();
        let mut method_resp = [0u8; 2];
        client_end.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [SOCKS5_VERSION, SOCKS5_AUTH_NONE]);

        let mut req = vec![
            SOCKS5_VERSION,
            SOCKS5_CMD_CONNECT,
            0x00,
            SOCKS5_ATYP_DOMAIN,
            9,
        ];
        req.extend_from_slice(b"claude.ai");
        req.extend_from_slice(&443u16.to_be_bytes());
        client_end.write_all(&req).await.unwrap();

        let mut rep = [0u8; 10];
        client_end.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0], SOCKS5_VERSION);
        assert_eq!(rep[1], SOCKS5_REP_SUCCEEDED);

        client_end.write_all(b"hello-s5").await.unwrap();
        let mut echoed = [0u8; 8];
        client_end.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello-s5");

        gw_task.await.unwrap();
        let obs = server_handle.await.unwrap();
        assert_eq!(obs.offered_methods, vec![SOCKS5_AUTH_USERPASS]);
        assert_eq!(obs.cmd, Some(SOCKS5_CMD_CONNECT));
        assert_eq!(obs.atyp, Some(SOCKS5_ATYP_DOMAIN));
        assert_eq!(obs.target_host.as_deref(), Some("claude.ai"));
        assert_eq!(obs.target_port, Some(443));

        // 2. Reject BIND (0x02) and UDP ASSOCIATE (0x03) with REP=0x07
        for bad_cmd in [SOCKS5_CMD_BIND, SOCKS5_CMD_UDP_ASSOCIATE] {
            let (mut c, mut g) = spawn_tcp_pair().await;
            let m = mode.clone();
            let t = tokio::spawn(async move { establish_upstream(&mut g, &[], &m).await });

            c.write_all(&[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_NONE])
                .await
                .unwrap();
            let mut mr = [0u8; 2];
            c.read_exact(&mut mr).await.unwrap();
            assert_eq!(mr, [SOCKS5_VERSION, SOCKS5_AUTH_NONE]);

            c.write_all(&[
                SOCKS5_VERSION,
                bad_cmd,
                0x00,
                SOCKS5_ATYP_IPV4,
                93,
                184,
                216,
                34,
                0x01,
                0xbb,
            ])
            .await
            .unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[0], SOCKS5_VERSION);
            assert_eq!(rep[1], SOCKS5_REP_COMMAND_NOT_SUPPORTED);

            let err = t.await.unwrap().unwrap_err();
            assert_eq!(err, Layer2Error::UnsupportedSocks5Command(bad_cmd));
        }

        // 3. Reject loopback inside SOCKS5 client request with REP=0x02
        let (mut c, mut g) = spawn_tcp_pair().await;
        let m = mode.clone();
        let t = tokio::spawn(async move { establish_upstream(&mut g, &[], &m).await });
        c.write_all(&[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_NONE])
            .await
            .unwrap();
        let mut mr = [0u8; 2];
        c.read_exact(&mut mr).await.unwrap();
        c.write_all(&[
            SOCKS5_VERSION,
            SOCKS5_CMD_CONNECT,
            0x00,
            SOCKS5_ATYP_IPV4,
            127,
            0,
            0,
            1,
            0x01,
            0xbb,
        ])
        .await
        .unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], SOCKS5_REP_NOT_ALLOWED);
        assert!(matches!(
            t.await.unwrap(),
            Err(Layer2Error::ForbiddenTarget(_))
        ));
    }

    #[tokio::test]
    async fn unknown_leading_byte_closes_with_zero_bytes_sent() {
        let creds = test_creds();
        let mode = UpstreamMode::ManagedAuth { port: 1, creds };

        for first in [0x16u8, 0x04u8, 0x00u8] {
            let (mut c, mut g) = spawn_tcp_pair().await;
            let m = mode.clone();
            let t = tokio::spawn(async move { establish_upstream(&mut g, &[], &m).await });

            c.write_all(&[first, 0x03, 0x01, 0x00]).await.unwrap();
            let mut resp = Vec::new();
            c.read_to_end(&mut resp).await.unwrap();
            assert!(resp.is_empty(), "expected 0 bytes sent for 0x{first:02x}");
            assert_eq!(
                t.await.unwrap().unwrap_err(),
                Layer2Error::UnknownProtocolByte(first)
            );
        }
    }

    #[tokio::test]
    async fn handshake_respects_virtual_clock_deadline_and_external_plain_passthrough() {
        // 1. VirtualClock already past deadline triggers immediate ClientHandshakeTimeout.
        let creds = test_creds();
        let mode = UpstreamMode::ManagedAuth {
            port: 1,
            creds: Arc::clone(&creds),
        };
        let clock = VirtualClock::from_secs(1000);
        let (mut _c, mut g) = spawn_tcp_pair().await;
        let err = establish_upstream_with_clock(&mut g, &[], &mode, &clock, 0)
            .await
            .unwrap_err();
        assert_eq!(err, Layer2Error::ClientHandshakeTimeout);

        // 2. ExternalPlain mode dials transparently without parsing client bytes.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 9];
            s.read_exact(&mut buf).await.unwrap();
            buf
        });

        let (_c2, mut g2) = spawn_tcp_pair().await;
        let ext_mode = UpstreamMode::ExternalPlain { port };
        let mut est = establish_upstream(&mut g2, b"raw-bytes", &ext_mode)
            .await
            .unwrap();
        assert_eq!(est.protocol, HandshakeProtocol::TransparentL4);
        assert_eq!(est.client_leftover, b"raw-bytes");
        est.upstream.write_all(&est.client_leftover).await.unwrap();
        assert_eq!(&accept_task.await.unwrap(), b"raw-bytes");
    }

    #[test]
    fn parse_connect_exact_16kib_boundary_and_pipelined_binary_payload() {
        // Exact 16 KiB (16384 bytes) header MUST succeed.
        let prefix = b"CONNECT example.com:443 HTTP/1.1\r\nX-Pad: ";
        let suffix = b"\r\n\r\n";
        let pad_len = MAX_CONNECT_HEADER_BYTES - prefix.len() - suffix.len();
        let mut exact_16k = Vec::with_capacity(MAX_CONNECT_HEADER_BYTES);
        exact_16k.extend_from_slice(prefix);
        exact_16k.resize(prefix.len() + pad_len, b'B');
        exact_16k.extend_from_slice(suffix);
        assert_eq!(exact_16k.len(), MAX_CONNECT_HEADER_BYTES);
        let ParseConnectOutcome::Complete(parsed) = parse_connect_request(&exact_16k).unwrap()
        else {
            panic!("exact 16 KiB header should parse as Complete");
        };
        assert_eq!(parsed.header_len, MAX_CONNECT_HEADER_BYTES);

        // 16385 bytes (1 byte over 16 KiB) MUST be rejected.
        let mut over_16k = Vec::with_capacity(MAX_CONNECT_HEADER_BYTES + 1);
        over_16k.extend_from_slice(prefix);
        over_16k.resize(prefix.len() + pad_len + 1, b'B');
        over_16k.extend_from_slice(suffix);
        assert_eq!(over_16k.len(), MAX_CONNECT_HEADER_BYTES + 1);
        assert_eq!(
            parse_connect_request(&over_16k),
            Err(Layer2Error::HeaderTooLarge {
                limit: MAX_CONNECT_HEADER_BYTES
            })
        );

        // Pipelined binary payload containing bare \r and \n AFTER \r\n\r\n must NOT fail CRLF check.
        let mut pipelined =
            b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"
                .to_vec();
        let head_len = pipelined.len();
        let binary_tls = b"\x16\x03\x01\x00\x0a\n\r\x00\xff";
        pipelined.extend_from_slice(binary_tls);
        let ParseConnectOutcome::Complete(p) = parse_connect_request(&pipelined).unwrap() else {
            panic!("expected Complete");
        };
        assert_eq!(p.header_len, head_len);
        assert_eq!(&pipelined[p.header_len..], binary_tls);
    }

    #[tokio::test]
    async fn stalled_client_and_stalled_upstream_hit_408_and_504_timeouts() {
        let creds = test_creds();
        let clock = SystemMonotonicClock::new();
        let short_timeout_ns = 80 * crate::types::NS_PER_MS;

        // 1. Stalled HTTP client sends partial headers and stops -> 408 Request Timeout.
        let mode_unused = UpstreamMode::ManagedAuth {
            port: 1,
            creds: Arc::clone(&creds),
        };
        let (mut c, mut g) = spawn_tcp_pair().await;
        let gw = tokio::spawn(async move {
            establish_upstream_with_clock(&mut g, &[], &mode_unused, &clock, short_timeout_ns).await
        });
        c.write_all(b"CONNECT example.com:443 HTTP/1.1\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, HTTP_408_RESPONSE);
        assert_eq!(
            gw.await.unwrap().unwrap_err(),
            Layer2Error::ClientHandshakeTimeout
        );

        // 2. Stalled upstream accepts TCP but never replies to SOCKS5 greeting -> 504 Gateway Timeout.
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall_listener.local_addr().unwrap().port();
        let _stall_task = tokio::spawn(async move {
            let (_s, _) = stall_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let mode_stall = UpstreamMode::ManagedAuth {
            port: stall_port,
            creds: Arc::clone(&creds),
        };
        let (mut c2, mut g2) = spawn_tcp_pair().await;
        let gw2 = tokio::spawn(async move {
            establish_upstream_with_clock(&mut g2, &[], &mode_stall, &clock, short_timeout_ns).await
        });
        c2.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp2 = Vec::new();
        c2.read_to_end(&mut resp2).await.unwrap();
        assert_eq!(resp2, HTTP_504_RESPONSE);
        assert_eq!(
            gw2.await.unwrap().unwrap_err(),
            Layer2Error::UpstreamHandshakeTimeout
        );
    }

    #[tokio::test]
    async fn socks5_client_rejects_non_zero_auth_and_domain_encoded_loopback() {
        let creds = test_creds();
        let mode = UpstreamMode::ManagedAuth {
            port: 1,
            creds: Arc::clone(&creds),
        };

        // 1. Client offers only 0x02 (no 0x00) -> server replies [0x05, 0xFF] and fails closed.
        let (mut c, mut g) = spawn_tcp_pair().await;
        let m = mode.clone();
        let gw = tokio::spawn(async move { establish_upstream(&mut g, &[], &m).await });
        c.write_all(&[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_USERPASS])
            .await
            .unwrap();
        let mut resp = [0u8; 2];
        c.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE]);
        assert_eq!(
            gw.await.unwrap().unwrap_err(),
            Layer2Error::ClientSocks5NoAcceptableAuth
        );

        // 2. Client sends "127.0.0.1" or "localhost" encoded as ATYP=0x03 domain -> REP=0x02.
        for sneaky in ["127.0.0.1", "localhost", "::1"] {
            let (mut c2, mut g2) = spawn_tcp_pair().await;
            let m2 = mode.clone();
            let gw2 = tokio::spawn(async move { establish_upstream(&mut g2, &[], &m2).await });
            c2.write_all(&[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_NONE])
                .await
                .unwrap();
            let mut mr = [0u8; 2];
            c2.read_exact(&mut mr).await.unwrap();
            assert_eq!(mr, [SOCKS5_VERSION, SOCKS5_AUTH_NONE]);

            let mut req = vec![
                SOCKS5_VERSION,
                SOCKS5_CMD_CONNECT,
                0x00,
                SOCKS5_ATYP_DOMAIN,
                sneaky.len() as u8,
            ];
            req.extend_from_slice(sneaky.as_bytes());
            req.extend_from_slice(&443u16.to_be_bytes());
            c2.write_all(&req).await.unwrap();

            let mut rep = [0u8; 10];
            c2.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], SOCKS5_REP_NOT_ALLOWED, "expected REP=0x02 for {sneaky}");
            assert!(matches!(
                gw2.await.unwrap(),
                Err(Layer2Error::ForbiddenTarget(_))
            ));
        }
    }

    #[tokio::test]
    async fn run_managed_handshake_on_preconnected_upstream_works_with_split_connect() {
        let creds = test_creds();
        let (upstream_port, server_handle) =
            spawn_mock_socks5_server(MockSocks5Config::accepting(&creds)).await;
        let clock = SystemMonotonicClock::new();

        let (mut client_end, mut gw_client_side) = spawn_tcp_pair().await;
        let mut upstream = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_port)))
            .await
            .unwrap();
        let creds_clone = Arc::clone(&creds);

        let gw_task = tokio::spawn(async move {
            let outcome = run_managed_handshake_on_upstream(
                &mut gw_client_side,
                &mut upstream,
                b"CON", // simulate split prebuf!
                &creds_clone,
                &clock,
                HANDSHAKE_TIMEOUT_NS,
            )
            .await
            .expect("preconnected handshake should succeed");
            assert_eq!(outcome.protocol, HandshakeProtocol::HttpConnect);
            assert_eq!(outcome.client_leftover, b"EARLY");
            assert_eq!(
                outcome.target,
                TargetAddr::parse_authority("claude.ai:443").unwrap()
            );
            upstream.write_all(&outcome.client_leftover).await.unwrap();
            let mut echoed = [0u8; 5];
            upstream.read_exact(&mut echoed).await.unwrap();
            gw_client_side.write_all(&echoed).await.unwrap();
        });

        // Send remainder of request in two chunks plus pipelined payload.
        client_end
            .write_all(b"NECT claude.ai:443 HTTP/1.1\r\n")
            .await
            .unwrap();
        client_end
            .write_all(b"Host: claude.ai\r\n\r\nEARLY")
            .await
            .unwrap();

        let mut resp = vec![0u8; HTTP_200_ESTABLISHED.len()];
        client_end.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, HTTP_200_ESTABLISHED);

        let mut echoed = [0u8; 5];
        client_end.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"EARLY");

        gw_task.await.unwrap();
        let obs = server_handle.await.unwrap();
        assert_eq!(obs.target_host.as_deref(), Some("claude.ai"));
        assert_eq!(obs.target_port, Some(443));
    }
}

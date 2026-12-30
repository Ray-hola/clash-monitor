//! Self-developed pure-Rust pluggable outbound proxy drivers (`cm-core`) for
//! Claude Monitor 0.7:
//!
//! 1. [`CmTunnelDriver`]: First-class `CM-Tunnel v1` client over TLS 1.3 + HTTP/2
//!    multiplexing with SPKI pinning, mTLS / anti-replay PSK authentication,
//!    live `/ctrl` health & egress attestation, OS TCP keepalive, automatic
//!    dead-pool eviction + single transparent reconnect retry, and instant
//!    server-side revocation (`0x05 RevokeSession`) synchronized with
//!    [`crate::gate::Gate`].
//! 2. [`TrojanTlsDriver`]: Standard Trojan-over-TLS (`SHA224(password)` + SOCKS5
//!    address header over `rustls`) with real in-tunnel HTTPS DoH + egress IP/CC
//!    verification.
//! 3. [`Socks5TlsDriver`]: Standard SOCKS5-over-TLS (`ATYP=DOMAIN`, zero local
//!    DNS) with single-deadline handshake timeout and real in-tunnel HTTPS DoH +
//!    egress IP/CC verification.
//! 4. [`CmCoreManager`]: Zero-GPL in-process node profile persistence (`0o600`
//!    atomic `O_CREAT|O_EXCL|O_NOFOLLOW`), `cm://` / `CmProfile` JSON /
//!    `trojan://` import, Config Digest V2 calculation, node selection,
//!    deletion, RTT probing, and hot-swapping.
//!
//! Zero GPL dependencies — 100% MIT / Apache-2.0 / ISC crates.

use base64::Engine as _;
use bytes::{Buf, Bytes};
use cm_proto::auth::{
    decode_hex, encode_hex_lower, random_hex, sign_psk_header, unix_now_secs, SecretBytes,
};
use cm_proto::cert::{parse_certs_pem, parse_private_key_pem, PinnedSpkiServerVerifier};
use crate::grpc_gun::grpc_gun_handshake;
use crate::hysteria2::{Hysteria2Driver, Hysteria2NodeConfig};
use crate::reality::{reality_connect, RealityConfig};
use crate::shadowsocks::{
    shadowsocks_handshake, ShadowsocksCipher, ShadowsocksDriver, ShadowsocksNodeConfig,
};
use crate::tuic::{TuicDriver, TuicNodeConfig};
use crate::vmess::{
    build_vmess_tls_connector, vmess_handshake, VmessCipher, VmessDriver, VmessNodeConfig,
    VmessTransport,
};
use cm_proto::chain::{ChainHopConfig, ChainRouteConfig, TrojanHopConfig};
use cm_proto::ssrf::{
    is_forbidden_egress_ip, validate_domain_name, validate_target_with_opts,
    TargetAddr as ProtoTargetAddr, ValidatedTarget,
};
use cm_proto::uri::{
    CmAuthConfig, CmNodeConfig, CmProfile, HttpProxyNodeConfig, Socks5NodeConfig,
};
use cm_proto::wire::{
    decode_tun_reply, encode_control_frame, encode_tun_open, try_pop_control_frame, ClientHello,
    ControlMessage, ControlPing, RevokeSession, TunOpenRequest, TUN_STATUS_OK,
};
use cm_proto::CM_PROTOCOL_VERSION;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha224, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions, Permissions};
use std::future::Future;
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// Boxed `Send` future alias for object-safe [`OutboundDriver`].
pub type OutboundFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Persisted `cm-core` profile filename inside `<support_dir>/managed/`.
pub const CM_PROFILE_FILE: &str = "cm-profile.json";

/// Maximum HTTP/2 write chunk size per `poll_write`.
const H2_WRITE_CHUNK_MAX: usize = 16 * 1024;

/// Maximum in-tunnel HTTPS probe response size (32 KiB).
const MAX_TUNNEL_PROBE_RESPONSE_BYTES: usize = 32 * 1024;

/// Maximum permitted HTTP `CONNECT` proxy response header block size (16 KiB).
const MAX_HTTP_CONNECT_RESPONSE_BYTES: usize = 16 * 1024;

static CM_PROFILE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Enable OS-level TCP keepalive on an outbound proxy socket so silent half-open
/// disconnects and server restarts are detected promptly.
pub(crate) fn enable_tcp_keepalive(stream: &TcpStream) {
    let fd = stream.as_raw_fd();
    let enable: libc::c_int = 1;
    // SAFETY: `fd` is a valid live socket owned by `stream`.
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&enable as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    #[cfg(target_os = "macos")]
    unsafe {
        const TCP_KEEPALIVE: libc::c_int = 0x10;
        const TCP_KEEPINTVL: libc::c_int = 0x101;
        const TCP_KEEPCNT: libc::c_int = 0x102;
        let idle: libc::c_int = 30;
        let intvl: libc::c_int = 10;
        let cnt: libc::c_int = 3;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_KEEPALIVE,
            (&idle as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_KEEPINTVL,
            (&intvl as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_KEEPCNT,
            (&cnt as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

// ---------------------------------------------------------------------------
// 1. OutboundError, Attestation, ProbeResult & Unified OutboundStream
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum OutboundError {
    InvalidConfig(String),
    ConnectFailed(String),
    TlsFailed(String),
    ProtocolError(String),
    AuthRejected(String),
    TargetRejected(String),
    Timeout(String),
    Revoked,
}

impl OutboundError {
    fn is_retryable_pooled_error(&self) -> bool {
        matches!(
            self,
            Self::ConnectFailed(_)
                | Self::TlsFailed(_)
                | Self::ProtocolError(_)
                | Self::Timeout(_)
        )
    }
}

impl fmt::Display for OutboundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(s) => write!(f, "invalid outbound config: {s}"),
            Self::ConnectFailed(s) => write!(f, "outbound TCP connect failed: {s}"),
            Self::TlsFailed(s) => write!(f, "outbound TLS handshake failed: {s}"),
            Self::ProtocolError(s) => write!(f, "outbound protocol error: {s}"),
            Self::AuthRejected(s) => write!(f, "outbound authentication rejected: {s}"),
            Self::TargetRejected(s) => write!(f, "outbound target rejected: {s}"),
            Self::Timeout(s) => write!(f, "outbound operation timed out: {s}"),
            Self::Revoked => f.write_str("outbound session revoked"),
        }
    }
}

impl std::error::Error for OutboundError {}

/// Verified server-side egress attestation returned by `cm-server` on `/ctrl`
/// or via in-tunnel HTTPS egress probe for `TrojanTlsDriver`/`Socks5TlsDriver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAttestation {
    pub server_version: String,
    pub session_id: String,
    pub egress_ip: Option<String>,
    pub egress_cc: Option<String>,
    pub updated_at_unix_ms: u64,
}

/// Result of a live control-stream / in-tunnel HTTPS RTT + egress probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundProbeResult {
    pub node: String,
    pub protocol: String,
    pub rtt_ms: u64,
    pub egress_ip: Option<String>,
    pub egress_cc: Option<String>,
}

/// Result of a remote DNS resolution check executed inside the encrypted tunnel
/// (`POST /<prefix>/dns` on `cm-server`, or in-tunnel HTTPS DoH for Trojan/SOCKS5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDnsResult {
    pub ok: bool,
    pub ips: Vec<String>,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Strictly fail-closed egress country policy matching `checks-rs/src/vpn.rs`
/// (rejects domestic CN/HK/MO and restricted/unknown country labels).
pub fn is_safe_egress_country(country: &str) -> bool {
    let trimmed = country.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "unknown"
            | "n/a"
            | "none"
            | "null"
            | "--"
            | "cn"
            | "chn"
            | "hk"
            | "hkg"
            | "mo"
            | "mac"
            | "ru"
            | "rus"
            | "ir"
            | "irn"
            | "kp"
            | "prk"
            | "by"
            | "blr"
            | "sy"
            | "cu"
    ) || lower.contains("china")
        || trimmed.contains("中国")
    {
        return false;
    }
    true
}

/// Configurable HTTPS endpoints used for real in-tunnel DoH and egress IP/country
/// probes on [`TrojanTlsDriver`] and [`Socks5TlsDriver`].
///
/// Production uses public DoH (`dns.google`, `cloudflare-dns.com`) and egress
/// endpoints (`claude.ai/cdn-cgi/trace`, `api.ip.sb/geoip`, `ipinfo.io/json`)
/// verified with `webpki-roots`. Offline tests can inject a local mock HTTPS
/// server and SPKI pin.
#[derive(Debug, Clone)]
pub struct TunnelProbeEndpoints {
    /// Ordered `(host, port, path_template)` entries for DoH JSON queries
    /// (`{host}` is replaced with the validated query domain).
    pub doh_endpoints: Vec<(String, u16, String)>,
    /// Ordered `(host, port, path)` entries for egress IP & country queries.
    pub egress_endpoints: Vec<(String, u16, String)>,
    /// Optional SPKI SHA-256 hex pin (used by offline tests against a mock HTTPS server).
    pub test_spki_pin: Option<String>,
    /// Allow loopback targets in `validate_target_with_opts` (strictly `false` in production).
    pub allow_loopback_target: bool,
}

impl Default for TunnelProbeEndpoints {
    fn default() -> Self {
        Self {
            doh_endpoints: vec![
                (
                    "dns.google".to_string(),
                    443,
                    "/resolve?name={host}&type=A".to_string(),
                ),
                (
                    "cloudflare-dns.com".to_string(),
                    443,
                    "/dns-query?name={host}&type=A".to_string(),
                ),
            ],
            egress_endpoints: vec![
                (
                    "claude.ai".to_string(),
                    443,
                    "/cdn-cgi/trace".to_string(),
                ),
                ("api.ip.sb".to_string(), 443, "/geoip".to_string()),
                ("ipinfo.io".to_string(), 443, "/json".to_string()),
            ],
            test_spki_pin: None,
            allow_loopback_target: false,
        }
    }
}

/// Production full-duplex HTTP/2 stream implementing `AsyncRead + AsyncWrite`
/// with active revocation waker registration so `Gate::block` / `kill_rx` wakes
/// stalled reads and writes immediately.
pub struct H2DataStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    read_buf: Bytes,
    revoke_rx: watch::Receiver<bool>,
    revoke_wait: Option<Pin<Box<dyn Future<Output = bool> + Send>>>,
    revoke_closed: bool,
    send_closed: bool,
}

impl H2DataStream {
    pub fn new(
        send: h2::SendStream<Bytes>,
        recv: h2::RecvStream,
        initial_read: Bytes,
        revoke_rx: watch::Receiver<bool>,
    ) -> Self {
        Self {
            send,
            recv,
            read_buf: initial_read,
            revoke_rx,
            revoke_wait: None,
            revoke_closed: false,
            send_closed: false,
        }
    }

    pub fn is_revoked(&self) -> bool {
        *self.revoke_rx.borrow()
    }

    /// Check revocation AND register `cx.waker()` with `revoke_rx` when not yet
    /// revoked so any future `revoke_tx.send(true)` immediately wakes this stream.
    fn poll_revoked(&mut self, cx: &mut Context<'_>) -> bool {
        if *self.revoke_rx.borrow() {
            return true;
        }
        if self.revoke_closed {
            return false;
        }
        loop {
            let fut = self.revoke_wait.get_or_insert_with(|| {
                let mut rx = self.revoke_rx.clone();
                Box::pin(async move { rx.changed().await.is_ok() })
            });
            match fut.as_mut().poll(cx) {
                Poll::Ready(channel_open) => {
                    self.revoke_wait = None;
                    if *self.revoke_rx.borrow() {
                        return true;
                    }
                    if !channel_open {
                        self.revoke_closed = true;
                        return false;
                    }
                }
                Poll::Pending => return false,
            }
        }
    }
}

impl AsyncRead for H2DataStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.poll_revoked(cx) {
            self.send.send_reset(h2::Reason::CANCEL);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "cm-tunnel session revoked",
            )));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.read_buf.is_empty() {
                let take = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf[..take]);
                self.read_buf.advance(take);
                return Poll::Ready(Ok(()));
            }
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("h2 recv error: {e}"),
                    )));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    self.read_buf = chunk;
                }
            }
        }
    }
}

impl AsyncWrite for H2DataStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.poll_revoked(cx) {
            self.send.send_reset(h2::Reason::CANCEL);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "cm-tunnel session revoked",
            )));
        }
        if self.send_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 send stream already half-closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let want = buf.len().min(H2_WRITE_CHUNK_MAX);
        self.send.reserve_capacity(want);
        match self.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 send stream closed by peer",
            ))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("h2 send capacity error: {e}"),
            ))),
            Poll::Ready(Some(Ok(avail))) => {
                let n = avail.min(want);
                if n == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(|e| {
                        io::Error::new(io::ErrorKind::BrokenPipe, format!("h2 send_data: {e}"))
                    })?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.send_closed {
            self.send_closed = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

/// Lock-light generational revocation epoch for outbound drivers.
///
/// Active streams subscribe via [`Self::subscribe`]. When [`Self::revoke_all`]
/// fires (triggered synchronously by [`OutboundDriver::on_gate_revoked`]), the
/// previous watch sender signals `true` (waking every active stream immediately)
/// and is atomically swapped with a fresh `false` epoch for future dials.
pub(crate) struct RevokeEpoch {
    tx: StdMutex<watch::Sender<bool>>,
}

impl RevokeEpoch {
    pub(crate) fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self {
            tx: StdMutex::new(tx),
        }
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .subscribe()
    }

    pub(crate) fn revoke_all(&self) {
        let (fresh_tx, _fresh_rx) = watch::channel(false);
        let prev = {
            let mut guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *guard, fresh_tx)
        };
        let _ = prev.send(true);
    }
}

/// Async stream that replays a small prefix buffer (e.g. early target bytes
/// coalesced into an HTTP `CONNECT 200` TCP segment) before delegating reads
/// to the underlying [`OutboundStream`].
pub struct PrefixedStream {
    prefix: Bytes,
    inner: Box<OutboundStream>,
}

impl PrefixedStream {
    pub fn new(prefix: Bytes, inner: OutboundStream) -> Self {
        Self {
            prefix,
            inner: Box::new(inner),
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..take]);
            self.prefix.advance(take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(self.inner.as_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.inner.as_mut()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_shutdown(cx)
    }
}

/// Async stream wrapper that watches a revocation channel (`watch::Receiver<bool>`)
/// and immediately cancels the underlying [`OutboundStream`] (0 trailing bytes)
/// when `Gate::block` / `on_gate_revoked` fires.
pub struct RevocableStream {
    inner: Box<OutboundStream>,
    revoke_rx: watch::Receiver<bool>,
    revoke_wait: Option<Pin<Box<dyn Future<Output = bool> + Send>>>,
    revoke_closed: bool,
}

impl RevocableStream {
    pub fn new(inner: OutboundStream, revoke_rx: watch::Receiver<bool>) -> Self {
        Self {
            inner: Box::new(inner),
            revoke_rx,
            revoke_wait: None,
            revoke_closed: false,
        }
    }

    pub fn is_revoked(&self) -> bool {
        *self.revoke_rx.borrow()
    }

    fn poll_revoked(&mut self, cx: &mut Context<'_>) -> bool {
        if *self.revoke_rx.borrow() {
            self.inner.cancel_immediately();
            return true;
        }
        if self.revoke_closed {
            return false;
        }
        loop {
            let fut = self.revoke_wait.get_or_insert_with(|| {
                let mut rx = self.revoke_rx.clone();
                Box::pin(async move { rx.changed().await.is_ok() })
            });
            match fut.as_mut().poll(cx) {
                Poll::Ready(channel_open) => {
                    self.revoke_wait = None;
                    if *self.revoke_rx.borrow() {
                        self.inner.cancel_immediately();
                        return true;
                    }
                    if !channel_open {
                        self.revoke_closed = true;
                        return false;
                    }
                }
                Poll::Pending => return false,
            }
        }
    }
}

impl AsyncRead for RevocableStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.poll_revoked(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "outbound session revoked",
            )));
        }
        Pin::new(self.inner.as_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for RevocableStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.poll_revoked(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "outbound session revoked",
            )));
        }
        Pin::new(self.inner.as_mut()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.poll_revoked(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "outbound session revoked",
            )));
        }
        Pin::new(self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.poll_revoked(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "outbound session revoked",
            )));
        }
        Pin::new(self.inner.as_mut()).poll_shutdown(cx)
    }
}

/// Object-safe async read/write stream trait for pluggable drivers (e.g. `VlessStream`).
pub trait AsyncReadWriteStream: AsyncRead + AsyncWrite + Send + Unpin {
    fn cancel_immediately(&mut self) {}
}

/// Unified async outbound transport stream returned by any [`OutboundDriver`].
pub enum OutboundStream {
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    CmH2(H2DataStream),
    NestedTls(Box<TlsStream<OutboundStream>>),
    Prefixed(Box<PrefixedStream>),
    Revocable(Box<RevocableStream>),
    Boxed(Box<dyn AsyncReadWriteStream>),
}

impl OutboundStream {
    /// Wrap any [`AsyncReadWriteStream`] into [`OutboundStream::Boxed`].
    pub(crate) fn boxed<S: AsyncReadWriteStream + 'static>(stream: S) -> Self {
        Self::Boxed(Box::new(stream))
    }

    /// Immediately terminate the underlying transport stream (`RST_STREAM(CANCEL)`
    /// for HTTP/2, or `shutdown(SHUT_RDWR)` for raw TCP / TLS sockets).
    pub fn cancel_immediately(&mut self) {
        match self {
            Self::CmH2(h2s) => {
                h2s.send.send_reset(h2::Reason::CANCEL);
            }
            Self::Tcp(s) => {
                // SAFETY: `s` owns a live TCP socket fd.
                unsafe {
                    let _ = libc::shutdown(s.as_raw_fd(), libc::SHUT_RDWR);
                }
            }
            Self::Tls(s) => {
                let fd = s.get_ref().0.as_raw_fd();
                // SAFETY: underlying `TcpStream` owns a live TCP socket fd.
                unsafe {
                    let _ = libc::shutdown(fd, libc::SHUT_RDWR);
                }
            }
            Self::NestedTls(s) => {
                s.get_mut().0.cancel_immediately();
            }
            Self::Prefixed(p) => {
                p.inner.cancel_immediately();
            }
            Self::Revocable(r) => {
                r.inner.cancel_immediately();
            }
            Self::Boxed(b) => {
                b.cancel_immediately();
            }
        }
    }
}

impl AsyncRead for OutboundStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::CmH2(s) => Pin::new(s).poll_read(cx, buf),
            Self::NestedTls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Prefixed(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Revocable(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Boxed(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for OutboundStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::CmH2(s) => Pin::new(s).poll_write(cx, buf),
            Self::NestedTls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Prefixed(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Revocable(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Boxed(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::CmH2(s) => Pin::new(s).poll_flush(cx),
            Self::NestedTls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Prefixed(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Revocable(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Boxed(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::CmH2(s) => Pin::new(s).poll_shutdown(cx),
            Self::NestedTls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Prefixed(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Revocable(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Boxed(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Pluggable outbound proxy driver trait (`CM-Tunnel v1`, `Trojan-TLS`, `SOCKS5-TLS`).
pub trait OutboundDriver: Send + Sync + 'static {
    fn kind(&self) -> &'static str;
    fn active_node_name(&self) -> String;
    fn dial_tcp(
        &self,
        target: ValidatedTarget,
        timeout: Duration,
    ) -> OutboundFuture<'_, Result<OutboundStream, OutboundError>>;
    fn probe_rtt(
        &self,
        timeout: Duration,
    ) -> OutboundFuture<'_, Result<OutboundProbeResult, OutboundError>>;
    /// Execute a remote DNS resolution check strictly inside the encrypted tunnel
    /// (`POST /<prefix>/dns` on `cm-server`, or in-tunnel HTTPS DoH on Trojan/SOCKS5)
    /// with zero local DNS fallback.
    fn probe_remote_dns(
        &self,
        host: &str,
        timeout: Duration,
    ) -> OutboundFuture<'_, Result<RemoteDnsResult, OutboundError>>;
    /// Synchronous revocation hook invoked by [`crate::gate::Gate::block`] / `close`.
    /// Must never block the caller; triggers immediate local teardown and remote
    /// `0x05 RevokeSession` if supported by the protocol.
    fn on_gate_revoked(&self, reason: &str);
    fn last_egress_attestation(&self) -> Option<EgressAttestation>;
}

// ---------------------------------------------------------------------------
// 2. CM-Tunnel v1 Client Driver (`TLS 1.3 + HTTP/2 + Control Stream + Revoke`)
// ---------------------------------------------------------------------------

struct RevokeHandle {
    ctrl_tx: mpsc::Sender<ControlMessage>,
    revoke_tx: watch::Sender<bool>,
    alive: Arc<AtomicBool>,
}

struct PooledCmSession {
    send_request: h2::client::SendRequest<Bytes>,
    ctrl_tx: mpsc::Sender<ControlMessage>,
    pending_pongs: Arc<StdMutex<HashMap<u64, oneshot::Sender<(bool, Option<String>)>>>>,
    revoke_rx: watch::Receiver<bool>,
    alive: Arc<AtomicBool>,
    attestation: EgressAttestation,
}

struct CmSessionHandles {
    send_request: h2::client::SendRequest<Bytes>,
    ctrl_tx: mpsc::Sender<ControlMessage>,
    pending_pongs: Arc<StdMutex<HashMap<u64, oneshot::Sender<(bool, Option<String>)>>>>,
    revoke_rx: watch::Receiver<bool>,
    alive: Arc<AtomicBool>,
    attestation: EgressAttestation,
    reused: bool,
}

/// Production `CM-Tunnel v1` client driver with pooled HTTP/2 multiplexing,
/// SPKI pinning, mTLS / PSK authentication, live `/ctrl` RTT & egress attestation,
/// OS TCP keepalive, automatic dead-pool eviction + single retry, and instant
/// dual-end `RevokeSession` teardown.
pub struct CmTunnelDriver {
    node: CmNodeConfig,
    tls_connector: TlsConnector,
    psk_auth: Option<(String, SecretBytes)>,
    session: AsyncMutex<Option<PooledCmSession>>,
    revoke_hook: StdMutex<Option<RevokeHandle>>,
    revoke_epoch: RevokeEpoch,
    last_attestation: RwLock<Option<EgressAttestation>>,
    ping_seq: AtomicU64,
}

impl fmt::Debug for CmTunnelDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CmTunnelDriver")
            .field("node", &self.node.name)
            .field("server", &self.node.server)
            .field("port", &self.node.port)
            .finish()
    }
}

impl CmTunnelDriver {
    pub fn new(node: CmNodeConfig) -> Result<Self, OutboundError> {
        node.validate()
            .map_err(|e| OutboundError::InvalidConfig(e.to_string()))?;

        let verifier = Arc::new(
            PinnedSpkiServerVerifier::new(&node.spki_sha256, node.require_webpki)
                .map_err(|e| OutboundError::InvalidConfig(format!("invalid spki_sha256: {e}")))?,
        );
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| OutboundError::TlsFailed(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier);

        let (mut tls_cfg, psk_auth) = match &node.auth {
            CmAuthConfig::Mtls {
                client_cert_pem,
                client_key_pem,
            } => {
                let certs = parse_certs_pem(client_cert_pem.as_bytes())
                    .map_err(|e| OutboundError::InvalidConfig(format!("client cert: {e}")))?;
                let key = parse_private_key_pem(client_key_pem.as_bytes())
                    .map_err(|e| OutboundError::InvalidConfig(format!("client key: {e}")))?;
                let cfg = builder
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;
                (cfg, None)
            }
            CmAuthConfig::Psk { key_id, psk_hex } => {
                let raw = decode_hex(psk_hex)
                    .map_err(|e| OutboundError::InvalidConfig(format!("psk_hex: {e}")))?;
                let cfg = builder.with_no_client_auth();
                (cfg, Some((key_id.clone(), SecretBytes::new(raw))))
            }
        };
        tls_cfg.alpn_protocols = vec![b"h2".to_vec()];

        Ok(Self {
            node,
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            psk_auth,
            session: AsyncMutex::new(None),
            revoke_hook: StdMutex::new(None),
            revoke_epoch: RevokeEpoch::new(),
            last_attestation: RwLock::new(None),
            ping_seq: AtomicU64::new(1),
        })
    }

    fn build_request_headers(&self, path: &str) -> Result<http::Request<()>, OutboundError> {
        let mut req_builder = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("https://{}{}", self.node.sni, path))
            .header("content-type", "application/octet-stream");
        if let Some((ref key_id, ref secret)) = self.psk_auth {
            let auth_val = sign_psk_header(
                key_id,
                secret.expose(),
                "POST",
                path,
                unix_now_secs(),
            )
            .map_err(|e| OutboundError::AuthRejected(e.to_string()))?;
            req_builder = req_builder.header("x-cm-auth", auth_val);
        }
        req_builder
            .body(())
            .map_err(|e| OutboundError::ProtocolError(format!("build h2 request: {e}")))
    }

    async fn connect_fresh(
        &self,
        timeout: Duration,
        epoch_rx: &mut watch::Receiver<bool>,
    ) -> Result<PooledCmSession, OutboundError> {
        if *epoch_rx.borrow() {
            return Err(OutboundError::Revoked);
        }
        let mut cancel_rx = epoch_rx.clone();
        tokio::select! {
            biased;
            _ = cancel_rx.changed() => Err(OutboundError::Revoked),
            res = self.connect_fresh_inner(timeout, epoch_rx) => res,
        }
    }

    async fn connect_fresh_inner(
        &self,
        timeout: Duration,
        epoch_rx: &watch::Receiver<bool>,
    ) -> Result<PooledCmSession, OutboundError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let addr_str = format_connect_addr(&self.node.server, self.node.port);
        let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(&addr_str))
            .await
            .map_err(|_| OutboundError::Timeout(format!("TCP connect to {addr_str} timed out")))?
            .map_err(|e| OutboundError::ConnectFailed(format!("{addr_str}: {e}")))?;
        let _ = tcp.set_nodelay(true);
        enable_tcp_keepalive(&tcp);

        let server_name = ServerName::try_from(self.node.sni.clone())
            .map_err(|_| OutboundError::InvalidConfig(format!("invalid SNI: {}", self.node.sni)))?;
        let tls = tokio::time::timeout_at(deadline, self.tls_connector.connect(server_name, tcp))
            .await
            .map_err(|_| OutboundError::Timeout("TLS handshake timed out".into()))?
            .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;

        let (mut send_request, h2_conn) =
            tokio::time::timeout_at(deadline, h2::client::handshake(tls))
                .await
                .map_err(|_| OutboundError::Timeout("HTTP/2 handshake timed out".into()))?
                .map_err(|e| OutboundError::ProtocolError(format!("h2 handshake: {e}")))?;

        let alive = Arc::new(AtomicBool::new(true));
        let alive_conn = Arc::clone(&alive);
        tokio::spawn(async move {
            let _ = h2_conn.await;
            alive_conn.store(false, Ordering::Release);
        });

        // Open Control Stream (`POST /<secret_prefix>/ctrl`).
        let ctrl_req = self.build_request_headers(&self.node.ctrl_path())?;
        let (ctrl_resp_fut, mut ctrl_send) = send_request
            .send_request(ctrl_req, false)
            .map_err(|e| OutboundError::ProtocolError(format!("open /ctrl: {e}")))?;

        let session_id = random_hex(16)
            .map_err(|e| OutboundError::ProtocolError(format!("session_id csprng: {e}")))?;
        let hello_bytes = encode_control_frame(&ControlMessage::ClientHello(ClientHello {
            protocol: CM_PROTOCOL_VERSION,
            session_id: session_id.clone(),
            client_version: "0.7.0".into(),
            max_streams: 256,
        }))
        .map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
        ctrl_send
            .send_data(Bytes::from(hello_bytes), false)
            .map_err(|e| OutboundError::ProtocolError(format!("send ClientHello: {e}")))?;

        let ctrl_resp = tokio::time::timeout_at(deadline, ctrl_resp_fut)
            .await
            .map_err(|_| OutboundError::Timeout("waiting for /ctrl response".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("/ctrl response: {e}")))?;
        if ctrl_resp.status() != http::StatusCode::OK {
            return Err(OutboundError::AuthRejected(format!(
                "/ctrl returned HTTP {}",
                ctrl_resp.status().as_u16()
            )));
        }

        let mut ctrl_recv = ctrl_resp.into_body();
        let mut ctrl_buf = Vec::new();
        let server_hello = tokio::time::timeout_at(deadline, async {
            loop {
                if let Some(frame) = try_pop_control_frame(&mut ctrl_buf)
                    .map_err(|e| OutboundError::ProtocolError(e.to_string()))?
                {
                    return Ok(frame);
                }
                match ctrl_recv.data().await {
                    Some(Ok(chunk)) => {
                        let _ = ctrl_recv.flow_control().release_capacity(chunk.len());
                        ctrl_buf.extend_from_slice(&chunk);
                    }
                    Some(Err(e)) => {
                        return Err(OutboundError::ProtocolError(format!("/ctrl recv: {e}")))
                    }
                    None => {
                        return Err(OutboundError::ProtocolError(
                            "/ctrl closed before ServerHello".into(),
                        ))
                    }
                }
            }
        })
        .await
        .map_err(|_| OutboundError::Timeout("ServerHello timed out".into()))??;

        let (server_version, egress_ip, egress_cc) = match server_hello {
            ControlMessage::ServerHello(sh) => {
                (sh.server_version, sh.egress_ip, sh.egress_country)
            }
            other => {
                return Err(OutboundError::ProtocolError(format!(
                    "expected ServerHello, got {other:?}"
                )));
            }
        };

        let attestation = EgressAttestation {
            server_version,
            session_id,
            egress_ip,
            egress_cc,
            updated_at_unix_ms: unix_now_ms(),
        };

        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlMessage>(32);
        let (revoke_tx, revoke_rx) = watch::channel(false);
        let pending_pongs: Arc<StdMutex<HashMap<u64, oneshot::Sender<(bool, Option<String>)>>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        // Writer loop for `/ctrl` (handles Ping and immediate RevokeSession).
        let alive_w = Arc::clone(&alive);
        tokio::spawn(async move {
            while let Some(frame) = ctrl_rx.recv().await {
                let is_revoke = matches!(frame, ControlMessage::RevokeSession(_));
                let Ok(encoded) = encode_control_frame(&frame) else {
                    break;
                };
                if ctrl_send
                    .send_data(Bytes::from(encoded), is_revoke)
                    .is_err()
                {
                    break;
                }
                if is_revoke {
                    break;
                }
            }
            alive_w.store(false, Ordering::Release);
        });

        // Reader loop for `/ctrl` (handles Pong & ServerNotice/Revoke).
        let pongs_r = Arc::clone(&pending_pongs);
        let alive_r = Arc::clone(&alive);
        let revoke_tx_r = revoke_tx.clone();
        tokio::spawn(async move {
            let mut buf = ctrl_buf;
            loop {
                loop {
                    match try_pop_control_frame(&mut buf) {
                        Ok(Some(frame)) => match frame {
                            ControlMessage::Pong(p) => {
                                if let Ok(mut map) = pongs_r.lock() {
                                    if let Some(tx) = map.remove(&p.seq) {
                                        let _ = tx.send((p.egress_ok, p.egress_ip));
                                    }
                                }
                            }
                            ControlMessage::RevokeSession(_) => {
                                let _ = revoke_tx_r.send(true);
                                alive_r.store(false, Ordering::Release);
                                return;
                            }
                            _ => {}
                        },
                        Ok(None) => break,
                        Err(_) => {
                            alive_r.store(false, Ordering::Release);
                            return;
                        }
                    }
                }
                match ctrl_recv.data().await {
                    Some(Ok(chunk)) => {
                        let _ = ctrl_recv.flow_control().release_capacity(chunk.len());
                        buf.extend_from_slice(&chunk);
                    }
                    _ => {
                        alive_r.store(false, Ordering::Release);
                        return;
                    }
                }
            }
        });

        // Linearizably check revocation and register synchronous revocation hook
        // under `self.revoke_hook` lock so `on_gate_revoked` cannot race installation.
        {
            let mut hook = self.revoke_hook.lock().unwrap_or_else(|e| e.into_inner());
            if *epoch_rx.borrow() {
                alive.store(false, Ordering::Release);
                let _ = revoke_tx.send(true);
                let _ = ctrl_tx.try_send(ControlMessage::RevokeSession(RevokeSession {
                    reason: "revoked_during_connect".to_string(),
                }));
                return Err(OutboundError::Revoked);
            }
            *hook = Some(RevokeHandle {
                ctrl_tx: ctrl_tx.clone(),
                revoke_tx,
                alive: Arc::clone(&alive),
            });
        }

        if let Ok(mut slot) = self.last_attestation.write() {
            *slot = Some(attestation.clone());
        }

        Ok(PooledCmSession {
            send_request,
            ctrl_tx,
            pending_pongs,
            revoke_rx,
            alive,
            attestation,
        })
    }

    async fn invalidate_session(&self, alive: &Arc<AtomicBool>) {
        alive.store(false, Ordering::Release);
        {
            let mut guard = self.session.lock().await;
            if guard
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(&s.alive, alive))
            {
                *guard = None;
            }
        }
        if let Ok(mut hook) = self.revoke_hook.lock() {
            if hook
                .as_ref()
                .is_some_and(|h| Arc::ptr_eq(&h.alive, alive))
            {
                *hook = None;
            }
        }
    }

    async fn get_ready_handles(
        &self,
        timeout: Duration,
        epoch_rx: &mut watch::Receiver<bool>,
    ) -> Result<CmSessionHandles, OutboundError> {
        if *epoch_rx.borrow() {
            return Err(OutboundError::Revoked);
        }
        let mut guard = tokio::select! {
            biased;
            _ = epoch_rx.changed() => return Err(OutboundError::Revoked),
            g = self.session.lock() => g,
        };
        if *epoch_rx.borrow() {
            return Err(OutboundError::Revoked);
        }
        let healthy = guard
            .as_ref()
            .is_some_and(|s| s.alive.load(Ordering::Acquire) && !*s.revoke_rx.borrow());
        let reused = if !healthy {
            let fresh = self.connect_fresh(timeout, epoch_rx).await?;
            if *epoch_rx.borrow() || *fresh.revoke_rx.borrow() {
                fresh.alive.store(false, Ordering::Release);
                let _ = fresh
                    .ctrl_tx
                    .try_send(ControlMessage::RevokeSession(RevokeSession {
                        reason: "revoked_before_pool_commit".to_string(),
                    }));
                return Err(OutboundError::Revoked);
            }
            *guard = Some(fresh);
            false
        } else {
            true
        };
        let s = guard.as_ref().expect("just connected");
        Ok(CmSessionHandles {
            send_request: s.send_request.clone(),
            ctrl_tx: s.ctrl_tx.clone(),
            pending_pongs: Arc::clone(&s.pending_pongs),
            revoke_rx: s.revoke_rx.clone(),
            alive: Arc::clone(&s.alive),
            attestation: s.attestation.clone(),
            reused,
        })
    }

    async fn dial_tcp_once(
        &self,
        handles: &CmSessionHandles,
        target: ValidatedTarget,
        timeout: Duration,
    ) -> Result<OutboundStream, OutboundError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut ready_sr = tokio::time::timeout_at(deadline, handles.send_request.clone().ready())
            .await
            .map_err(|_| OutboundError::Timeout("h2 ready timed out".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("h2 ready: {e}")))?;

        let req = self.build_request_headers(&self.node.tun_path())?;
        let (resp_fut, mut send_stream) = ready_sr
            .send_request(req, false)
            .map_err(|e| OutboundError::ProtocolError(format!("open /tun: {e}")))?;

        let open_hdr = encode_tun_open(&TunOpenRequest { target, flags: 0 })
            .map_err(|e| OutboundError::ProtocolError(format!("encode tun open: {e}")))?;
        send_stream
            .send_data(Bytes::from(open_hdr), false)
            .map_err(|e| OutboundError::ProtocolError(format!("send tun open: {e}")))?;

        let resp = tokio::time::timeout_at(deadline, resp_fut)
            .await
            .map_err(|_| OutboundError::Timeout("waiting for /tun reply".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("/tun reply: {e}")))?;

        if resp.status() != http::StatusCode::OK {
            return Err(OutboundError::AuthRejected(format!(
                "/tun returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        let mut recv_stream = resp.into_body();
        let mut reply_buf = Vec::new();
        let status_bytes = tokio::time::timeout_at(deadline, async {
            while reply_buf.len() < 2 {
                match recv_stream.data().await {
                    Some(Ok(chunk)) => {
                        let _ = recv_stream.flow_control().release_capacity(chunk.len());
                        reply_buf.extend_from_slice(&chunk);
                    }
                    Some(Err(e)) => {
                        return Err(OutboundError::ProtocolError(format!(
                            "/tun status read: {e}"
                        )));
                    }
                    None => {
                        return Err(OutboundError::ProtocolError(
                            "/tun closed before 2-byte status reply".into(),
                        ));
                    }
                }
            }
            Ok([reply_buf[0], reply_buf[1]])
        })
        .await
        .map_err(|_| OutboundError::Timeout("/tun status reply timed out".into()))??;

        let status_code = decode_tun_reply(status_bytes)
            .map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
        if status_code != TUN_STATUS_OK {
            return Err(OutboundError::TargetRejected(format!(
                "cm-server rejected target (status=0x{status_code:02x})",
            )));
        }

        let initial_data = if reply_buf.len() > 2 {
            Bytes::copy_from_slice(&reply_buf[2..])
        } else {
            Bytes::new()
        };

        Ok(OutboundStream::CmH2(H2DataStream::new(
            send_stream,
            recv_stream,
            initial_data,
            handles.revoke_rx.clone(),
        )))
    }

    async fn probe_rtt_once(
        &self,
        handles: &CmSessionHandles,
        started: Instant,
        timeout: Duration,
    ) -> Result<OutboundProbeResult, OutboundError> {
        let seq = self.ping_seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut map = handles
                .pending_pongs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.insert(seq, tx);
        }
        if handles
            .ctrl_tx
            .send(ControlMessage::Ping(ControlPing {
                seq,
                client_mono_ns: unix_now_ms().saturating_mul(1_000_000),
            }))
            .await
            .is_err()
        {
            let mut map = handles
                .pending_pongs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&seq);
            return Err(OutboundError::ProtocolError("ctrl channel closed".into()));
        }
        let pong = tokio::time::timeout(timeout, rx).await;
        match pong {
            Ok(Ok((true, egress_ip))) => {
                let rtt_ms = started.elapsed().as_millis().max(1) as u64;
                let resolved_ip = egress_ip.or_else(|| handles.attestation.egress_ip.clone());
                Ok(OutboundProbeResult {
                    node: self.node.name.clone(),
                    protocol: self.kind().to_string(),
                    rtt_ms,
                    egress_ip: resolved_ip,
                    egress_cc: handles.attestation.egress_cc.clone(),
                })
            }
            Ok(Ok((false, _))) => Err(OutboundError::ProtocolError(
                "cm-server reported egress_ok=false".into(),
            )),
            Ok(Err(_)) => {
                let mut map = handles
                    .pending_pongs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.remove(&seq);
                Err(OutboundError::ProtocolError(
                    "ctrl Ping/Pong channel closed".into(),
                ))
            }
            Err(_) => {
                let mut map = handles
                    .pending_pongs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.remove(&seq);
                Err(OutboundError::Timeout("ctrl Ping/Pong timed out".into()))
            }
        }
    }

    async fn probe_remote_dns_once(
        &self,
        handles: &CmSessionHandles,
        host: &str,
        started: Instant,
        timeout: Duration,
    ) -> Result<RemoteDnsResult, OutboundError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut ready_sr = tokio::time::timeout_at(deadline, handles.send_request.clone().ready())
            .await
            .map_err(|_| OutboundError::Timeout("h2 ready for /dns timed out".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("h2 ready /dns: {e}")))?;

        let req = self.build_request_headers(&self.node.dns_path())?;
        let (resp_fut, mut send_stream) = ready_sr
            .send_request(req, false)
            .map_err(|e| OutboundError::ProtocolError(format!("open /dns: {e}")))?;

        let body_bytes = serde_json::to_vec(&serde_json::json!({ "host": host }))
            .map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
        send_stream
            .send_data(Bytes::from(body_bytes), true)
            .map_err(|e| OutboundError::ProtocolError(format!("send /dns body: {e}")))?;

        let resp = tokio::time::timeout_at(deadline, resp_fut)
            .await
            .map_err(|_| OutboundError::Timeout("/dns response timed out".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("/dns response: {e}")))?;

        if resp.status() != http::StatusCode::OK {
            return Err(OutboundError::AuthRejected(format!(
                "/dns returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        let mut recv = resp.into_body();
        let mut raw = Vec::new();
        tokio::time::timeout_at(deadline, async {
            while let Some(chunk_res) = recv.data().await {
                let chunk = chunk_res.map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
                let _ = recv.flow_control().release_capacity(chunk.len());
                if raw.len() + chunk.len() > 8192 {
                    return Err(OutboundError::ProtocolError("/dns reply oversized".into()));
                }
                raw.extend_from_slice(&chunk);
            }
            Ok(())
        })
        .await
        .map_err(|_| OutboundError::Timeout("/dns body read timed out".into()))??;

        let val: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|e| OutboundError::ProtocolError(format!("parse /dns JSON: {e}")))?;
        let ok = val
            .get("ok")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let ips: Vec<String> = val
            .get("ips")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let reason = val
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        Ok(RemoteDnsResult {
            ok: ok && !ips.is_empty(),
            ips,
            elapsed_ms: started.elapsed().as_millis().max(1) as u64,
            reason,
        })
    }
}

impl OutboundDriver for CmTunnelDriver {
    fn kind(&self) -> &'static str {
        "cm-tunnel-v1"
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
            let mut epoch_rx = self.revoke_epoch.subscribe();
            let handles = self.get_ready_handles(timeout, &mut epoch_rx).await?;
            let first_res = {
                let mut cancel_rx = epoch_rx.clone();
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => Err(OutboundError::Revoked),
                    res = self.dial_tcp_once(&handles, target.clone(), timeout) => res,
                }
            };
            match first_res {
                Ok(mut stream) => {
                    if *epoch_rx.borrow() || *handles.revoke_rx.borrow() {
                        stream.cancel_immediately();
                        return Err(OutboundError::Revoked);
                    }
                    Ok(stream)
                }
                Err(err) => {
                    if err.is_retryable_pooled_error() {
                        self.invalidate_session(&handles.alive).await;
                        if handles.reused && !*epoch_rx.borrow() {
                            let fresh = self.get_ready_handles(timeout, &mut epoch_rx).await?;
                            let retry = {
                                let mut cancel_rx = epoch_rx.clone();
                                tokio::select! {
                                    biased;
                                    _ = cancel_rx.changed() => Err(OutboundError::Revoked),
                                    res = self.dial_tcp_once(&fresh, target, timeout) => res,
                                }
                            };
                            return match retry {
                                Ok(mut stream) => {
                                    if *epoch_rx.borrow() || *fresh.revoke_rx.borrow() {
                                        stream.cancel_immediately();
                                        return Err(OutboundError::Revoked);
                                    }
                                    Ok(stream)
                                }
                                Err(e2) => {
                                    if e2.is_retryable_pooled_error() {
                                        self.invalidate_session(&fresh.alive).await;
                                    }
                                    Err(e2)
                                }
                            };
                        }
                    }
                    Err(err)
                }
            }
        })
    }

    fn probe_rtt(
        &self,
        timeout: Duration,
    ) -> OutboundFuture<'_, Result<OutboundProbeResult, OutboundError>> {
        Box::pin(async move {
            let started = Instant::now();
            let mut epoch_rx = self.revoke_epoch.subscribe();
            let handles = match self.get_ready_handles(timeout, &mut epoch_rx).await {
                Ok(h) => h,
                Err(OutboundError::Revoked) => {
                    // Control-plane health probes run while Gate is blocked (e.g. during
                    // `authorize` transitions). Retry once on the fresh post-revoke epoch
                    // without caching any session from the revoked epoch.
                    epoch_rx = self.revoke_epoch.subscribe();
                    self.get_ready_handles(timeout, &mut epoch_rx).await?
                }
                Err(e) => return Err(e),
            };
            match self.probe_rtt_once(&handles, started, timeout).await {
                Ok(res) => Ok(res),
                Err(err) => {
                    if err.is_retryable_pooled_error() {
                        self.invalidate_session(&handles.alive).await;
                        if handles.reused || *epoch_rx.borrow() {
                            let mut fresh_epoch_rx = self.revoke_epoch.subscribe();
                            let fresh = self
                                .get_ready_handles(timeout, &mut fresh_epoch_rx)
                                .await?;
                            let retry = self.probe_rtt_once(&fresh, started, timeout).await;
                            if let Err(ref e2) = retry {
                                if e2.is_retryable_pooled_error() {
                                    self.invalidate_session(&fresh.alive).await;
                                }
                            }
                            return retry;
                        }
                    }
                    Err(err)
                }
            }
        })
    }

    fn probe_remote_dns(
        &self,
        host: &str,
        timeout: Duration,
    ) -> OutboundFuture<'_, Result<RemoteDnsResult, OutboundError>> {
        let host = host.to_string();
        Box::pin(async move {
            let started = Instant::now();
            let mut epoch_rx = self.revoke_epoch.subscribe();
            let handles = match self.get_ready_handles(timeout, &mut epoch_rx).await {
                Ok(h) => h,
                Err(OutboundError::Revoked) => {
                    epoch_rx = self.revoke_epoch.subscribe();
                    self.get_ready_handles(timeout, &mut epoch_rx).await?
                }
                Err(e) => return Err(e),
            };
            match self
                .probe_remote_dns_once(&handles, &host, started, timeout)
                .await
            {
                Ok(res) => Ok(res),
                Err(err) => {
                    if err.is_retryable_pooled_error() {
                        self.invalidate_session(&handles.alive).await;
                        if handles.reused || *epoch_rx.borrow() {
                            let mut fresh_epoch_rx = self.revoke_epoch.subscribe();
                            let fresh = self
                                .get_ready_handles(timeout, &mut fresh_epoch_rx)
                                .await?;
                            let retry = self
                                .probe_remote_dns_once(&fresh, &host, started, timeout)
                                .await;
                            if let Err(ref e2) = retry {
                                if e2.is_retryable_pooled_error() {
                                    self.invalidate_session(&fresh.alive).await;
                                }
                            }
                            return retry;
                        }
                    }
                    Err(err)
                }
            }
        })
    }

    fn on_gate_revoked(&self, reason: &str) {
        // Hold `revoke_hook` across `revoke_epoch.revoke_all()` so any in-flight
        // `connect_fresh` either observes the revoked epoch BEFORE installing its
        // hook or has its installed hook torn down right here (linearizable).
        let mut guard = self.revoke_hook.lock().unwrap_or_else(|e| e.into_inner());
        self.revoke_epoch.revoke_all();
        if let Some(handle) = guard.take() {
            handle.alive.store(false, Ordering::Release);
            let _ = handle.revoke_tx.send(true);
            let _ = handle
                .ctrl_tx
                .try_send(ControlMessage::RevokeSession(RevokeSession {
                    reason: reason.to_string(),
                }));
        }
    }

    fn last_egress_attestation(&self) -> Option<EgressAttestation> {
        self.last_attestation.read().ok().and_then(|g| g.clone())
    }
}

// ---------------------------------------------------------------------------
// 3. Real In-Tunnel HTTPS Egress & DoH Helper (for Trojan-TLS & SOCKS5-TLS)
// ---------------------------------------------------------------------------

fn decode_http_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, OutboundError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(crlf_rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(OutboundError::ProtocolError(
                "malformed chunked HTTPS probe body".into(),
            ));
        };
        let line = std::str::from_utf8(&raw[pos..pos + crlf_rel])
            .map_err(|_| OutboundError::ProtocolError("non-UTF-8 chunk size".into()))?;
        let hex = line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex, 16)
            .map_err(|_| OutboundError::ProtocolError("invalid chunk hex size".into()))?;
        pos += crlf_rel + 2;
        if len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(len) > max_bytes {
            return Err(OutboundError::ProtocolError(
                "chunked HTTPS probe body exceeded limit".into(),
            ));
        }
        let end = pos
            .checked_add(len)
            .ok_or_else(|| OutboundError::ProtocolError("chunk overflow".into()))?;
        if end + 2 > raw.len() || &raw[end..end + 2] != b"\r\n" {
            return Err(OutboundError::ProtocolError(
                "truncated chunked HTTPS probe body".into(),
            ));
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end + 2;
    }
}

/// Execute a real HTTPS/1.1 GET strictly inside `driver.dial_tcp(...)` (TLS over
/// the proxy stream using `rustls` + `webpki-roots` or test SPKI pin).
async fn in_tunnel_https_get(
    driver: &dyn OutboundDriver,
    host: &str,
    port: u16,
    path: &str,
    accept: &str,
    endpoints: &TunnelProbeEndpoints,
    deadline: tokio::time::Instant,
) -> Result<(u16, Vec<u8>), OutboundError> {
    let rem = || {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            Err(OutboundError::Timeout(
                "in-tunnel HTTPS probe deadline exceeded".into(),
            ))
        } else {
            Ok(deadline - now)
        }
    };

    let target = validate_target_with_opts(host, port, endpoints.allow_loopback_target)
        .map_err(|e| OutboundError::TargetRejected(e.to_string()))?;
    let stream = driver.dial_tcp(target, rem()?).await?;

    let tls_connector = build_standard_tls_connector(endpoints.test_spki_pin.as_deref())?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| OutboundError::InvalidConfig(format!("invalid probe host: {host}")))?;
    let mut tls = tokio::time::timeout_at(deadline, tls_connector.connect(server_name, stream))
        .await
        .map_err(|_| OutboundError::Timeout("in-tunnel TLS handshake timed out".into()))?
        .map_err(|e| OutboundError::TlsFailed(format!("in-tunnel TLS handshake: {e}")))?;

    let host_header = if port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: ClashMonitor/0.7\r\nAccept: {accept}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout_at(deadline, tls.write_all(req.as_bytes()))
        .await
        .map_err(|_| OutboundError::Timeout("in-tunnel HTTPS write timed out".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("in-tunnel HTTPS write: {e}")))?;
    tokio::time::timeout_at(deadline, tls.flush())
        .await
        .map_err(|_| OutboundError::Timeout("in-tunnel HTTPS flush timed out".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("in-tunnel HTTPS flush: {e}")))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let max_total = MAX_TUNNEL_PROBE_RESPONSE_BYTES + 8192;
    tokio::time::timeout_at(deadline, async {
        loop {
            match tls.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len().saturating_add(n) > max_total {
                        return Err(OutboundError::ProtocolError(
                            "in-tunnel HTTPS response exceeded limit".into(),
                        ));
                    }
                    raw.extend_from_slice(&chunk[..n]);
                }
                Err(e) => {
                    // Some HTTPS servers drop TCP without TLS close_notify after sending full body.
                    if !raw.is_empty() && e.kind() == io::ErrorKind::UnexpectedEof {
                        break;
                    }
                    return Err(OutboundError::ProtocolError(format!(
                        "in-tunnel HTTPS read: {e}"
                    )));
                }
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| OutboundError::Timeout("in-tunnel HTTPS read timed out".into()))??;

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    let body_start = match resp.parse(&raw) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => {
            return Err(OutboundError::ProtocolError(
                "incomplete or malformed in-tunnel HTTPS response".into(),
            ));
        }
    };
    let status = resp
        .code
        .ok_or_else(|| OutboundError::ProtocolError("missing HTTPS status code".into()))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            if String::from_utf8_lossy(h.value)
                .to_ascii_lowercase()
                .contains("chunked")
            {
                is_chunked = true;
            }
        } else if h.name.eq_ignore_ascii_case("content-length") {
            if let Ok(s) = std::str::from_utf8(h.value) {
                content_length = s.trim().parse::<usize>().ok();
            }
        }
    }

    let raw_body = &raw[body_start..];
    let body = if is_chunked {
        decode_http_chunked_body(raw_body, MAX_TUNNEL_PROBE_RESPONSE_BYTES)?
    } else {
        let slice = match content_length {
            Some(cl) if cl > MAX_TUNNEL_PROBE_RESPONSE_BYTES => {
                return Err(OutboundError::ProtocolError(
                    "in-tunnel HTTPS Content-Length exceeded limit".into(),
                ));
            }
            Some(cl) if cl <= raw_body.len() => &raw_body[..cl],
            _ => raw_body,
        };
        if slice.len() > MAX_TUNNEL_PROBE_RESPONSE_BYTES {
            return Err(OutboundError::ProtocolError(
                "in-tunnel HTTPS body exceeded limit".into(),
            ));
        }
        slice.to_vec()
    };

    Ok((status, body))
}

fn parse_doh_json_ips(body: &[u8]) -> Result<Vec<String>, OutboundError> {
    let val: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| OutboundError::ProtocolError(format!("invalid DoH JSON: {e}")))?;
    if let Some(status) = val.get("Status").and_then(serde_json::Value::as_u64) {
        if status != 0 {
            return Err(OutboundError::ProtocolError(format!(
                "DoH returned non-zero DNS Status={status}"
            )));
        }
    }
    let answers = val
        .get("Answer")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| OutboundError::ProtocolError("DoH response missing Answer array".into()))?;
    let mut ips = Vec::new();
    for ans in answers {
        let rtype = ans
            .get("type")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        // Accept A (1) and AAAA (28) records only.
        if rtype != 1 && rtype != 28 {
            continue;
        }
        let Some(data) = ans.get("data").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let ip: IpAddr = data.trim().parse().map_err(|_| {
            OutboundError::ProtocolError(format!("DoH returned non-IP record data: {data}"))
        })?;
        if is_forbidden_egress_ip(ip) {
            return Err(OutboundError::TargetRejected(format!(
                "DoH resolved to forbidden non-global IP: {ip}"
            )));
        }
        ips.push(ip.to_string());
    }
    if ips.is_empty() {
        return Err(OutboundError::ProtocolError(
            "DoH returned zero global A/AAAA records".into(),
        ));
    }
    Ok(ips)
}

fn parse_egress_ip_and_country(body: &[u8]) -> Result<(String, String), OutboundError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| OutboundError::ProtocolError("egress probe body is not UTF-8".into()))?
        .trim();
    let (ip_str, cc_str) = if text.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(text)
            .map_err(|e| OutboundError::ProtocolError(format!("egress JSON parse error: {e}")))?;
        let ip = val
            .get("ip")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OutboundError::ProtocolError("egress JSON missing ip".into()))?;
        let cc = val
            .get("country_code")
            .or_else(|| val.get("country"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OutboundError::ProtocolError("egress JSON missing country".into()))?;
        (ip.to_string(), cc.to_string())
    } else {
        // Cloudflare `/cdn-cgi/trace` key=value format (`ip=...` + `loc=...`)
        let mut ip: Option<String> = None;
        let mut loc: Option<String> = None;
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim();
                if k == "ip" && !v.is_empty() {
                    ip = Some(v.to_string());
                } else if k == "loc" && !v.is_empty() {
                    loc = Some(v.to_string());
                }
            }
        }
        match (ip, loc) {
            (Some(i), Some(c)) => (i, c),
            _ => {
                return Err(OutboundError::ProtocolError(
                    "egress trace missing ip or loc".into(),
                ));
            }
        }
    };

    let parsed_ip: IpAddr = ip_str
        .parse()
        .map_err(|_| OutboundError::ProtocolError(format!("invalid egress IP: {ip_str}")))?;
    if is_forbidden_egress_ip(parsed_ip) {
        return Err(OutboundError::TargetRejected(format!(
            "egress IP is non-global: {parsed_ip}"
        )));
    }
    Ok((parsed_ip.to_string(), cc_str))
}

pub(crate) async fn probe_doh_in_tunnel(
    driver: &dyn OutboundDriver,
    query_host: &str,
    endpoints: &TunnelProbeEndpoints,
    timeout: Duration,
) -> Result<RemoteDnsResult, OutboundError> {
    let started = Instant::now();
    let validated_domain = validate_domain_name(query_host)
        .map_err(|e| OutboundError::TargetRejected(e.to_string()))?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_err: Option<OutboundError> = None;

    for (doh_host, doh_port, path_tmpl) in &endpoints.doh_endpoints {
        let path = path_tmpl.replace("{host}", &validated_domain);
        match in_tunnel_https_get(
            driver,
            doh_host,
            *doh_port,
            &path,
            "application/dns-json",
            endpoints,
            deadline,
        )
        .await
        {
            Ok((200, body)) => match parse_doh_json_ips(&body) {
                Ok(ips) => {
                    return Ok(RemoteDnsResult {
                        ok: true,
                        ips,
                        elapsed_ms: started.elapsed().as_millis().max(1) as u64,
                        reason: None,
                    });
                }
                Err(e) => last_err = Some(e),
            },
            Ok((code, _)) => {
                last_err = Some(OutboundError::ProtocolError(format!(
                    "DoH endpoint {doh_host} returned HTTP {code}"
                )));
            }
            Err(e) => last_err = Some(e),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        OutboundError::ProtocolError("all in-tunnel DoH endpoints failed".into())
    }))
}

pub(crate) async fn probe_egress_in_tunnel(
    driver: &dyn OutboundDriver,
    endpoints: &TunnelProbeEndpoints,
    timeout: Duration,
) -> Result<OutboundProbeResult, OutboundError> {
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_err: Option<OutboundError> = None;

    for (eg_host, eg_port, path) in &endpoints.egress_endpoints {
        match in_tunnel_https_get(driver, eg_host, *eg_port, path, "*/*", endpoints, deadline).await
        {
            Ok((200, body)) => match parse_egress_ip_and_country(&body) {
                Ok((egress_ip, egress_cc)) => {
                    return Ok(OutboundProbeResult {
                        node: driver.active_node_name(),
                        protocol: driver.kind().to_string(),
                        rtt_ms: started.elapsed().as_millis().max(1) as u64,
                        egress_ip: Some(egress_ip),
                        egress_cc: Some(egress_cc),
                    });
                }
                Err(e) => last_err = Some(e),
            },
            Ok((code, _)) => {
                last_err = Some(OutboundError::ProtocolError(format!(
                    "egress probe {eg_host} returned HTTP {code}"
                )));
            }
            Err(e) => last_err = Some(e),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        OutboundError::ProtocolError("all in-tunnel egress probe endpoints failed".into())
    }))
}

// ---------------------------------------------------------------------------
// 4. Trojan-over-TLS Driver (Standard Trojan Protocol, Zero GPL)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrojanNodeConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
}

impl Drop for TrojanNodeConfig {
    fn drop(&mut self) {
        crate::layer2::volatile_zeroize_string(&mut self.password);
    }
}

impl fmt::Debug for TrojanNodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanNodeConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("sni", &self.sni)
            .field("password", &"[REDACTED]")
            .field("ws_path", &self.ws_path)
            .field("ws_host", &self.ws_host)
            .field("grpc_service_name", &self.grpc_service_name)
            .field("spki_sha256", &self.spki_sha256)
            .finish()
    }
}

impl TrojanNodeConfig {
    pub fn protocol_label(&self) -> &'static str {
        if self.grpc_service_name.is_some() {
            "trojan-grpc-tls"
        } else if self.ws_path.is_some() {
            "trojan-ws-tls"
        } else {
            "trojan-tls"
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let hop = TrojanHopConfig {
            name: self.name.clone(),
            server: self.server.clone(),
            port: self.port,
            sni: self.sni.clone(),
            password: self.password.clone(),
            ws_path: self.ws_path.clone(),
            ws_host: self.ws_host.clone(),
            grpc_service_name: self.grpc_service_name.clone(),
            spki_sha256: self.spki_sha256.clone(),
        };
        hop.validate().map_err(|e| e.to_string())
    }

    /// Parse `trojan://<password>@<host>:<port>?sni=...&type=tcp|ws|grpc&...#<name>` URI
    /// using `cm_proto::chain::TrojanHopConfig::from_uri` (supports `@` in
    /// passwords via `rsplit_once('@')`, strict `is_valid_server_host`, CTL
    /// rejection, and unknown/duplicate query param rejection).
    pub fn from_uri(uri: &str) -> Result<Self, String> {
        let hop = TrojanHopConfig::from_uri(uri).map_err(|e| e.to_string())?;
        Ok(Self {
            name: hop.name.clone(),
            server: hop.server.clone(),
            port: hop.port,
            sni: hop.sni.clone(),
            password: hop.password.clone(),
            ws_path: hop.ws_path.clone(),
            ws_host: hop.ws_host.clone(),
            grpc_service_name: hop.grpc_service_name.clone(),
            spki_sha256: hop.spki_sha256.clone(),
        })
    }
}

fn build_standard_tls_connector(spki_pin: Option<&str>) -> Result<TlsConnector, OutboundError> {
    build_standard_tls_connector_alpn(spki_pin, &[])
}

fn build_standard_tls_connector_alpn(
    spki_pin: Option<&str>,
    alpn: &[&[u8]],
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
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    }
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn encode_socks5_target_addr(target: &ValidatedTarget) -> Result<Vec<u8>, OutboundError> {
    let mut out = Vec::with_capacity(260);
    match &target.addr {
        ProtoTargetAddr::Ipv4(ip) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        ProtoTargetAddr::Ipv6(ip) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
        ProtoTargetAddr::Domain(dom) => {
            let b = dom.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err(OutboundError::ProtocolError("domain length invalid".into()));
            }
            out.push(0x03);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(out)
}

fn format_connect_addr(server: &str, port: u16) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    }
}

fn remaining_until(
    deadline: tokio::time::Instant,
    label: &str,
) -> Result<Duration, OutboundError> {
    let now = tokio::time::Instant::now();
    if now >= deadline {
        Err(OutboundError::Timeout(format!("{label} deadline exceeded")))
    } else {
        Ok(deadline - now)
    }
}

fn contains_http_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_strict_crlf_block(header_block: &[u8]) -> Result<(), OutboundError> {
    if header_block.is_empty() {
        return Err(OutboundError::ProtocolError(
            "empty HTTP CONNECT response".into(),
        ));
    }
    for (i, &b) in header_block.iter().enumerate() {
        if b == 0x00 {
            return Err(OutboundError::ProtocolError(
                "NUL byte in HTTP CONNECT response".into(),
            ));
        }
        if b == b'\r' && header_block.get(i + 1) != Some(&b'\n') {
            return Err(OutboundError::ProtocolError(
                "bare CR in HTTP CONNECT response".into(),
            ));
        }
        if b == b'\n' && (i == 0 || header_block[i - 1] != b'\r') {
            return Err(OutboundError::ProtocolError(
                "bare LF in HTTP CONNECT response".into(),
            ));
        }
    }
    Ok(())
}

/// Execute standard Trojan request header (`hex(SHA224(password))\r\n` +
/// `CMD(0x01)` + SOCKS5 address + `\r\n`) over any async stream (typically TLS)
/// within a single unified `deadline`.
pub async fn trojan_handshake<S>(
    stream: &mut S,
    target: &ValidatedTarget,
    password_hash_hex: &str,
    deadline: tokio::time::Instant,
) -> Result<(), OutboundError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if password_hash_hex.len() != 56 || !password_hash_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(OutboundError::InvalidConfig(
            "trojan password hash must be 56 hex chars".into(),
        ));
    }
    let socks_addr = encode_socks5_target_addr(target)?;
    let mut frame =
        crate::layer2::ZeroizingBuf::with_capacity(56 + 2 + 1 + socks_addr.len() + 2);
    frame.extend_from_slice(password_hash_hex.as_bytes());
    frame.extend_from_slice(b"\r\n");
    frame.push(0x01); // CONNECT
    frame.extend_from_slice(&socks_addr);
    frame.extend_from_slice(b"\r\n");

    tokio::time::timeout_at(deadline, stream.write_all(frame.as_slice()))
        .await
        .map_err(|_| OutboundError::Timeout("trojan header write timed out".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("trojan write: {e}")))?;
    drop(frame);
    tokio::time::timeout_at(deadline, stream.flush())
        .await
        .map_err(|_| OutboundError::Timeout("trojan header flush timed out".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("trojan flush: {e}")))?;
    Ok(())
}

/// Execute RFC 1928 / RFC 1929 SOCKS5 client handshake (`CMD=0x01 CONNECT`,
/// mandatory `ATYP=0x03` for domains — zero local DNS) over any async stream
/// within a single unified `deadline`.
///
/// Reused by [`Socks5PlainDriver`], [`Socks5TlsDriver`], and
/// [`ChainedOutboundDriver`] so every SOCKS5 hop shares one audited handshake.
pub async fn socks5_handshake<S>(
    stream: &mut S,
    target: &ValidatedTarget,
    username: Option<&str>,
    password: Option<&str>,
    deadline: tokio::time::Instant,
) -> Result<(), OutboundError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let auth_pair = match (username, password) {
        (None, None) => None,
        (Some(u), Some(p)) => {
            if u.is_empty() || u.len() > 255 || p.is_empty() || p.len() > 255 {
                return Err(OutboundError::InvalidConfig(
                    "socks5 RFC1929 username and password must each be 1..=255 bytes".into(),
                ));
            }
            Some((u.as_bytes(), p.as_bytes()))
        }
        _ => {
            return Err(OutboundError::InvalidConfig(
                "socks5 username and password must either both be set or both omitted".into(),
            ));
        }
    };

    // Fail-closed method negotiation: when credentials are configured, offer ONLY 0x02.
    let greeting = if auth_pair.is_some() {
        [0x05u8, 0x01, 0x02]
    } else {
        [0x05u8, 0x01, 0x00]
    };
    tokio::time::timeout_at(deadline, stream.write_all(&greeting))
        .await
        .map_err(|_| OutboundError::Timeout("socks5 greeting write timeout".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("socks5 greeting write: {e}")))?;
    tokio::time::timeout_at(deadline, stream.flush())
        .await
        .map_err(|_| OutboundError::Timeout("socks5 greeting flush timeout".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("socks5 greeting flush: {e}")))?;

    let mut mrep = [0u8; 2];
    tokio::time::timeout_at(deadline, stream.read_exact(&mut mrep))
        .await
        .map_err(|_| OutboundError::Timeout("socks5 method reply timeout".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("socks5 method reply: {e}")))?;
    if mrep[0] != 0x05 || mrep[1] != greeting[2] {
        return Err(OutboundError::AuthRejected(format!(
            "socks5 auth method rejected (ver=0x{:02x}, method=0x{:02x})",
            mrep[0], mrep[1]
        )));
    }

    if let Some((u, p)) = auth_pair {
        let mut auth_buf = crate::layer2::ZeroizingBuf::with_capacity(3 + u.len() + p.len());
        auth_buf.push(0x01);
        auth_buf.push(u.len() as u8);
        auth_buf.extend_from_slice(u);
        auth_buf.push(p.len() as u8);
        auth_buf.extend_from_slice(p);
        let write_res = tokio::time::timeout_at(deadline, stream.write_all(auth_buf.as_slice()))
            .await;
        drop(auth_buf);
        write_res
            .map_err(|_| OutboundError::Timeout("socks5 auth write timeout".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("socks5 auth write: {e}")))?;
        tokio::time::timeout_at(deadline, stream.flush())
            .await
            .map_err(|_| OutboundError::Timeout("socks5 auth flush timeout".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("socks5 auth flush: {e}")))?;

        let mut arep = [0u8; 2];
        tokio::time::timeout_at(deadline, stream.read_exact(&mut arep))
            .await
            .map_err(|_| OutboundError::Timeout("socks5 auth reply timeout".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("socks5 auth reply: {e}")))?;
        if arep[0] != 0x01 || arep[1] != 0x00 {
            return Err(OutboundError::AuthRejected(
                "socks5 RFC1929 authentication rejected".into(),
            ));
        }
    }

    // RFC 1928 CONNECT with mandatory ATYP=0x03 for domains (zero local DNS).
    let socks_addr = encode_socks5_target_addr(target)?;
    let mut req = Vec::with_capacity(3 + socks_addr.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    req.extend_from_slice(&socks_addr);
    tokio::time::timeout_at(deadline, stream.write_all(&req))
        .await
        .map_err(|_| OutboundError::Timeout("socks5 connect write timeout".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("socks5 connect write: {e}")))?;
    tokio::time::timeout_at(deadline, stream.flush())
        .await
        .map_err(|_| OutboundError::Timeout("socks5 connect flush timeout".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("socks5 connect flush: {e}")))?;

    let mut rep = [0u8; 4];
    tokio::time::timeout_at(deadline, stream.read_exact(&mut rep))
        .await
        .map_err(|_| OutboundError::Timeout("socks5 connect reply timeout".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("socks5 connect reply: {e}")))?;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        return Err(OutboundError::TargetRejected(format!(
            "socks5 CONNECT rejected (rep=0x{:02x})",
            rep[1]
        )));
    }
    match rep[3] {
        0x01 => {
            let mut drain = [0u8; 6];
            tokio::time::timeout_at(deadline, stream.read_exact(&mut drain))
                .await
                .map_err(|_| OutboundError::Timeout("socks5 BND.ADDR(v4) drain timeout".into()))?
                .map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
        }
        0x04 => {
            let mut drain = [0u8; 18];
            tokio::time::timeout_at(deadline, stream.read_exact(&mut drain))
                .await
                .map_err(|_| OutboundError::Timeout("socks5 BND.ADDR(v6) drain timeout".into()))?
                .map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            tokio::time::timeout_at(deadline, stream.read_exact(&mut l))
                .await
                .map_err(|_| {
                    OutboundError::Timeout("socks5 BND.ADDR(dom len) timeout".into())
                })?
                .map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
            let mut drain = vec![0u8; l[0] as usize + 2];
            tokio::time::timeout_at(deadline, stream.read_exact(&mut drain))
                .await
                .map_err(|_| OutboundError::Timeout("socks5 BND.ADDR(dom) drain timeout".into()))?
                .map_err(|e| OutboundError::ProtocolError(e.to_string()))?;
        }
        _ => return Err(OutboundError::ProtocolError("invalid socks5 atyp".into())),
    }

    Ok(())
}

/// Execute HTTP/1.1 `CONNECT host:port HTTP/1.1` handshake over any async stream
/// within a single unified `deadline`.
///
/// Security invariants:
/// - Zero local DNS: domain targets are sent verbatim as `host:port`.
/// - Strict CRLF/CTL rejection on target authority and Basic Auth credentials.
/// - Volatile zeroization of Basic Auth credentials & request buffer immediately
///   after transmission.
/// - Strict fail-closed response parser: rejects `HTTP 407` without leaking
///   `Proxy-Authenticate` or credentials, rejects non-200 status codes, rejects
///   malformed/bare-CR/bare-LF/NUL/oversized (`>16 KiB`) headers.
/// - Returns any early bytes coalesced after `\r\n\r\n` so callers can wrap in
///   [`PrefixedStream`] without losing payload bytes.
pub async fn http_connect_handshake<S>(
    stream: &mut S,
    target: &ValidatedTarget,
    username: Option<&str>,
    password: Option<&str>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, OutboundError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let host_port = target.host_port_string();
    if host_port.is_empty()
        || contains_http_ctl(&host_port)
        || host_port
            .bytes()
            .any(|b| matches!(b, b' ' | b'\t' | b'/' | b'@' | b'?' | b'#'))
    {
        return Err(OutboundError::InvalidConfig(
            "invalid HTTP CONNECT target authority".into(),
        ));
    }

    let auth_pair = match (username, password) {
        (None, None) => None,
        (Some(u), Some(p)) => {
            if u.is_empty()
                || p.is_empty()
                || contains_http_ctl(u)
                || contains_http_ctl(p)
                || u.contains(':')
            {
                return Err(OutboundError::InvalidConfig(
                    "invalid HTTP proxy Basic Auth credentials (empty, CTL/CRLF, or ':' in username)"
                        .into(),
                ));
            }
            Some((u, p))
        }
        _ => {
            return Err(OutboundError::InvalidConfig(
                "HTTP proxy username and password must either both be set or both omitted".into(),
            ));
        }
    };

    let mut req = crate::layer2::ZeroizingBuf::with_capacity(256);
    req.extend_from_slice(b"CONNECT ");
    req.extend_from_slice(host_port.as_bytes());
    req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req.extend_from_slice(host_port.as_bytes());
    req.extend_from_slice(b"\r\nProxy-Connection: Keep-Alive\r\n");
    if let Some((u, p)) = auth_pair {
        let mut raw_creds = crate::layer2::ZeroizingBuf::with_capacity(u.len() + 1 + p.len());
        raw_creds.extend_from_slice(u.as_bytes());
        raw_creds.push(b':');
        raw_creds.extend_from_slice(p.as_bytes());
        let mut b64 = base64::engine::general_purpose::STANDARD.encode(raw_creds.as_slice());
        drop(raw_creds);
        req.extend_from_slice(b"Proxy-Authorization: Basic ");
        req.extend_from_slice(b64.as_bytes());
        req.extend_from_slice(b"\r\n");
        crate::layer2::volatile_zeroize_string(&mut b64);
    }
    req.extend_from_slice(b"\r\n");

    let write_res = tokio::time::timeout_at(deadline, stream.write_all(req.as_slice())).await;
    drop(req);
    write_res
        .map_err(|_| OutboundError::Timeout("HTTP CONNECT write timed out".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("HTTP CONNECT write: {e}")))?;
    tokio::time::timeout_at(deadline, stream.flush())
        .await
        .map_err(|_| OutboundError::Timeout("HTTP CONNECT flush timed out".into()))?
        .map_err(|e| OutboundError::ProtocolError(format!("HTTP CONNECT flush: {e}")))?;

    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HTTP_CONNECT_RESPONSE_BYTES {
            return Err(OutboundError::ProtocolError(
                "HTTP CONNECT response headers exceeded 16 KiB limit".into(),
            ));
        }
        let max_read = tmp.len().min(MAX_HTTP_CONNECT_RESPONSE_BYTES - buf.len());
        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp[..max_read]))
            .await
            .map_err(|_| OutboundError::Timeout("HTTP CONNECT response read timed out".into()))?
            .map_err(|e| OutboundError::ProtocolError(format!("HTTP CONNECT read: {e}")))?;
        if n == 0 {
            return Err(OutboundError::ProtocolError(
                "unexpected EOF reading HTTP CONNECT response".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_block = &buf[..header_end];
    validate_strict_crlf_block(header_block)?;

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    let parsed_len = match resp.parse(header_block) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            return Err(OutboundError::ProtocolError(
                "incomplete HTTP CONNECT response headers".into(),
            ));
        }
        Err(_) => {
            return Err(OutboundError::ProtocolError(
                "malformed HTTP CONNECT response".into(),
            ));
        }
    };
    if parsed_len != header_end {
        return Err(OutboundError::ProtocolError(
            "HTTP CONNECT response header framing mismatch".into(),
        ));
    }
    if !matches!(resp.version, Some(0) | Some(1)) {
        return Err(OutboundError::ProtocolError(
            "unsupported HTTP version in CONNECT response".into(),
        ));
    }

    let status = resp.code.ok_or_else(|| {
        OutboundError::ProtocolError("missing status code in HTTP CONNECT response".into())
    })?;
    match status {
        200 => Ok(buf[header_end..].to_vec()),
        407 => Err(OutboundError::AuthRejected(
            "HTTP proxy authentication rejected (HTTP 407)".into(),
        )),
        403 | 404 | 451 | 502 | 503 | 504 => Err(OutboundError::TargetRejected(format!(
            "HTTP proxy CONNECT rejected target (HTTP {status})"
        ))),
        other => Err(OutboundError::ProtocolError(format!(
            "HTTP proxy CONNECT failed (HTTP {other})"
        ))),
    }
}

/// Pure-Rust standard Trojan-over-TLS outbound driver.
pub struct TrojanTlsDriver {
    node: TrojanNodeConfig,
    password_hash_hex: String,
    tls_connector: TlsConnector,
    probe_endpoints: TunnelProbeEndpoints,
    last_attestation: RwLock<Option<EgressAttestation>>,
    revoke_epoch: RevokeEpoch,
}

impl Drop for TrojanTlsDriver {
    fn drop(&mut self) {
        crate::layer2::volatile_zeroize_string(&mut self.password_hash_hex);
    }
}

impl TrojanTlsDriver {
    pub fn new(node: TrojanNodeConfig) -> Result<Self, OutboundError> {
        node.validate().map_err(OutboundError::InvalidConfig)?;
        let digest = Sha224::digest(node.password.as_bytes());
        let password_hash_hex = encode_hex_lower(&digest);
        let alpn: &[&[u8]] = if node.grpc_service_name.is_some() {
            &[b"h2"]
        } else if node.ws_path.is_some() {
            &[b"http/1.1"]
        } else {
            &[]
        };
        let tls_connector =
            build_standard_tls_connector_alpn(node.spki_sha256.as_deref(), alpn)?;
        Ok(Self {
            node,
            password_hash_hex,
            tls_connector,
            probe_endpoints: TunnelProbeEndpoints::default(),
            last_attestation: RwLock::new(None),
            revoke_epoch: RevokeEpoch::new(),
        })
    }

    pub fn with_probe_endpoints(mut self, endpoints: TunnelProbeEndpoints) -> Self {
        self.probe_endpoints = endpoints;
        self
    }
}

impl OutboundDriver for TrojanTlsDriver {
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
            let deadline = tokio::time::Instant::now() + timeout;
            let addr_str = format_connect_addr(&self.node.server, self.node.port);
            let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(&addr_str))
                .await
                .map_err(|_| {
                    OutboundError::Timeout(format!("trojan connect {addr_str} timed out"))
                })?
                .map_err(|e| OutboundError::ConnectFailed(format!("{addr_str}: {e}")))?;
            let _ = tcp.set_nodelay(true);
            enable_tcp_keepalive(&tcp);

            let server_name = ServerName::try_from(self.node.sni.clone()).map_err(|_| {
                OutboundError::InvalidConfig(format!("invalid SNI: {}", self.node.sni))
            })?;
            let mut tls =
                tokio::time::timeout_at(deadline, self.tls_connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| OutboundError::Timeout("trojan TLS timed out".into()))?
                    .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;

            let inner = if let Some(ref svc) = self.node.grpc_service_name {
                let mut gs = grpc_gun_handshake(tls, &self.node.sni, svc, deadline).await?;
                trojan_handshake(&mut gs, &target, &self.password_hash_hex, deadline).await?;
                OutboundStream::boxed(gs)
            } else if let Some(ref path) = self.node.ws_path {
                let host = self.node.ws_host.as_deref().unwrap_or(self.node.sni.as_str());
                let mut ws = WsStream::connect(tls, host, path, deadline).await?;
                trojan_handshake(&mut ws, &target, &self.password_hash_hex, deadline).await?;
                OutboundStream::boxed(ws)
            } else {
                trojan_handshake(&mut tls, &target, &self.password_hash_hex, deadline).await?;
                OutboundStream::Tls(Box::new(tls))
            };
            if *revoke_rx.borrow() {
                return Err(OutboundError::Revoked);
            }
            Ok(OutboundStream::Revocable(Box::new(RevocableStream::new(
                inner,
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
                    server_version: "trojan-tls".to_string(),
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
        Box::pin(async move {
            probe_doh_in_tunnel(self, &host, &self.probe_endpoints, timeout).await
        })
    }

    fn on_gate_revoked(&self, _reason: &str) {
        self.revoke_epoch.revoke_all();
    }

    fn last_egress_attestation(&self) -> Option<EgressAttestation> {
        self.last_attestation.read().ok().and_then(|g| g.clone())
    }
}

// ---------------------------------------------------------------------------
// 5. SOCKS5-over-TLS Driver
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socks5TlsNodeConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub sni: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
}

impl Drop for Socks5TlsNodeConfig {
    fn drop(&mut self) {
        if let Some(ref mut u) = self.username {
            crate::layer2::volatile_zeroize_string(u);
        }
        if let Some(ref mut pw) = self.password {
            crate::layer2::volatile_zeroize_string(pw);
        }
    }
}

impl fmt::Debug for Socks5TlsNodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5TlsNodeConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("sni", &self.sni)
            .field(
                "auth",
                &if self.username.is_some() {
                    "[REDACTED]"
                } else {
                    "none"
                },
            )
            .finish()
    }
}

impl Socks5TlsNodeConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(|c| c.is_control())
        {
            return Err("socks5-tls node name must be 1..=64 chars".into());
        }
        if self.server.trim().is_empty() || self.port == 0 {
            return Err("invalid socks5-tls server or port".into());
        }
        if self.sni.trim().is_empty() || ServerName::try_from(self.sni.as_str()).is_err() {
            return Err("socks5-tls SNI must be a valid TLS server name".into());
        }
        if let Some(ref pin) = self.spki_sha256 {
            let decoded = decode_hex(pin).map_err(|e| format!("invalid spki_sha256: {e}"))?;
            if decoded.len() != 32 {
                return Err("spki_sha256 must be 64 hex chars".into());
            }
        }
        match (&self.username, &self.password) {
            (None, None) => {}
            (Some(u), Some(p)) => {
                if u.is_empty() || u.len() > 255 || p.is_empty() || p.len() > 255 {
                    return Err(
                        "socks5-tls RFC1929 username and password must each be 1..=255 bytes"
                            .into(),
                    );
                }
            }
            _ => {
                return Err(
                    "socks5-tls username and password must either both be set or both omitted"
                        .into(),
                );
            }
        }
        Ok(())
    }
}

pub struct Socks5TlsDriver {
    node: Socks5TlsNodeConfig,
    tls_connector: TlsConnector,
    probe_endpoints: TunnelProbeEndpoints,
    last_attestation: RwLock<Option<EgressAttestation>>,
    revoke_epoch: RevokeEpoch,
}

impl Socks5TlsDriver {
    pub fn new(node: Socks5TlsNodeConfig) -> Result<Self, OutboundError> {
        node.validate().map_err(OutboundError::InvalidConfig)?;
        let tls_connector = build_standard_tls_connector(node.spki_sha256.as_deref())?;
        Ok(Self {
            node,
            tls_connector,
            probe_endpoints: TunnelProbeEndpoints::default(),
            last_attestation: RwLock::new(None),
            revoke_epoch: RevokeEpoch::new(),
        })
    }

    pub fn with_probe_endpoints(mut self, endpoints: TunnelProbeEndpoints) -> Self {
        self.probe_endpoints = endpoints;
        self
    }

    /// Construct a [`Socks5TlsDriver`] from a `tls: true` [`Socks5NodeConfig`].
    pub fn from_socks5_node(node: Socks5NodeConfig) -> Result<Self, OutboundError> {
        node.validate()
            .map_err(|e| OutboundError::InvalidConfig(e.to_string()))?;
        if !node.tls {
            return Err(OutboundError::InvalidConfig(
                "Socks5TlsDriver requires tls=true; use Socks5PlainDriver for plaintext SOCKS5"
                    .into(),
            ));
        }
        let sni = node
            .effective_sni()
            .ok_or_else(|| OutboundError::InvalidConfig("socks5-tls requires valid SNI".into()))?
            .to_string();
        Self::new(Socks5TlsNodeConfig {
            name: node.name.clone(),
            server: node.server.clone(),
            port: node.port,
            sni,
            username: node.username.clone(),
            password: node.password.clone(),
            spki_sha256: node.spki_sha256.clone(),
        })
    }
}

impl OutboundDriver for Socks5TlsDriver {
    fn kind(&self) -> &'static str {
        "socks5-tls"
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
            let deadline = tokio::time::Instant::now() + timeout;
            let addr_str = format_connect_addr(&self.node.server, self.node.port);
            let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(&addr_str))
                .await
                .map_err(|_| OutboundError::Timeout("socks5-tls connect timed out".into()))?
                .map_err(|e| OutboundError::ConnectFailed(format!("{addr_str}: {e}")))?;
            let _ = tcp.set_nodelay(true);
            enable_tcp_keepalive(&tcp);

            let server_name = ServerName::try_from(self.node.sni.clone())
                .map_err(|_| OutboundError::InvalidConfig("invalid SNI".into()))?;
            let mut tls =
                tokio::time::timeout_at(deadline, self.tls_connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| OutboundError::Timeout("socks5-tls handshake timed out".into()))?
                    .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;

            socks5_handshake(
                &mut tls,
                &target,
                self.node.username.as_deref(),
                self.node.password.as_deref(),
                deadline,
            )
            .await?;

            if *revoke_rx.borrow() {
                return Err(OutboundError::Revoked);
            }
            Ok(OutboundStream::Revocable(Box::new(RevocableStream::new(
                OutboundStream::Tls(Box::new(tls)),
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
                    server_version: "socks5-tls".to_string(),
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
        Box::pin(async move {
            probe_doh_in_tunnel(self, &host, &self.probe_endpoints, timeout).await
        })
    }

    fn on_gate_revoked(&self, _reason: &str) {
        self.revoke_epoch.revoke_all();
    }

    fn last_egress_attestation(&self) -> Option<EgressAttestation> {
        self.last_attestation.read().ok().and_then(|g| g.clone())
    }
}

// ---------------------------------------------------------------------------
// 5b. Plain TCP SOCKS5 Driver (RFC 1928 / RFC 1929, Mandatory ATYP=0x03)
// ---------------------------------------------------------------------------

/// Pure-Rust RFC 1928 / RFC 1929 SOCKS5-over-TCP outbound driver (commonly used
/// for static residential exit nodes or inside an encrypted multi-hop chain).
///
/// Security invariants:
/// - Mandatory remote DNS (`ATYP=0x03`) for all domain targets (zero local DNS).
/// - Single unified deadline across TCP connect + handshake.
/// - Volatile-zeroized credentials on `Drop` (via [`Socks5NodeConfig`]) and
///   redacted `Debug`.
/// - OS TCP keepalive + immediate [`RevokeEpoch`] cancellation on `on_gate_revoked`.
/// - Real in-tunnel HTTPS DoH + egress IP/CC verification via existing probe helpers.
pub struct Socks5PlainDriver {
    node: Socks5NodeConfig,
    probe_endpoints: TunnelProbeEndpoints,
    last_attestation: RwLock<Option<EgressAttestation>>,
    revoke_epoch: RevokeEpoch,
}

impl fmt::Debug for Socks5PlainDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5PlainDriver")
            .field("node", &self.node)
            .finish()
    }
}

impl Socks5PlainDriver {
    pub fn new(node: Socks5NodeConfig) -> Result<Self, OutboundError> {
        node.validate()
            .map_err(|e| OutboundError::InvalidConfig(e.to_string()))?;
        if node.tls {
            return Err(OutboundError::InvalidConfig(
                "Socks5PlainDriver only supports plaintext TCP SOCKS5 (tls=false); use Socks5TlsDriver for TLS"
                    .into(),
            ));
        }
        if !node.remote_dns {
            return Err(OutboundError::InvalidConfig(
                "Socks5PlainDriver requires remote_dns=true (mandatory ATYP=0x03)".into(),
            ));
        }
        Ok(Self {
            node,
            probe_endpoints: TunnelProbeEndpoints::default(),
            last_attestation: RwLock::new(None),
            revoke_epoch: RevokeEpoch::new(),
        })
    }

    pub fn with_probe_endpoints(mut self, endpoints: TunnelProbeEndpoints) -> Self {
        self.probe_endpoints = endpoints;
        self
    }
}

impl OutboundDriver for Socks5PlainDriver {
    fn kind(&self) -> &'static str {
        "socks5"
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
            let deadline = tokio::time::Instant::now() + timeout;
            let addr_str = format_connect_addr(&self.node.server, self.node.port);
            let mut tcp = tokio::time::timeout_at(deadline, TcpStream::connect(&addr_str))
                .await
                .map_err(|_| OutboundError::Timeout(format!("socks5 connect {addr_str} timed out")))?
                .map_err(|e| OutboundError::ConnectFailed(format!("{addr_str}: {e}")))?;
            let _ = tcp.set_nodelay(true);
            enable_tcp_keepalive(&tcp);

            socks5_handshake(
                &mut tcp,
                &target,
                self.node.username.as_deref(),
                self.node.password.as_deref(),
                deadline,
            )
            .await?;

            if *revoke_rx.borrow() {
                return Err(OutboundError::Revoked);
            }
            Ok(OutboundStream::Revocable(Box::new(RevocableStream::new(
                OutboundStream::Tcp(tcp),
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
                    server_version: "socks5".to_string(),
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
        Box::pin(async move {
            probe_doh_in_tunnel(self, &host, &self.probe_endpoints, timeout).await
        })
    }

    fn on_gate_revoked(&self, _reason: &str) {
        self.revoke_epoch.revoke_all();
    }

    fn last_egress_attestation(&self) -> Option<EgressAttestation> {
        self.last_attestation.read().ok().and_then(|g| g.clone())
    }
}

// ---------------------------------------------------------------------------
// 5c. HTTP/HTTPS CONNECT Proxy Driver (Zero Local DNS, Strict Response Parser)
// ---------------------------------------------------------------------------

/// Pure-Rust HTTP/1.1 `CONNECT` proxy driver supporting both plaintext TCP
/// (`http://`) and TLS (`https://`) transports with optional Basic Auth.
///
/// Security invariants:
/// - Zero local DNS (domain targets sent verbatim in `CONNECT host:port`).
/// - Strict CRLF/CTL rejection on host and auth headers.
/// - Volatile-zeroized Basic Auth credentials on `Drop` and after wire write;
///   redacted `Debug`.
/// - Strict fail-closed response parser rejecting `HTTP 407` without leaking
///   `Proxy-Authenticate` headers, non-200 statuses, bare CR/LF, NUL bytes,
///   or oversized (`>16 KiB`) headers.
/// - Single unified deadline, OS TCP keepalive, real in-tunnel HTTPS DoH +
///   egress IP/CC verification.
pub struct HttpConnectDriver {
    node: HttpProxyNodeConfig,
    tls_connector: Option<TlsConnector>,
    probe_endpoints: TunnelProbeEndpoints,
    last_attestation: RwLock<Option<EgressAttestation>>,
    revoke_epoch: RevokeEpoch,
}

impl fmt::Debug for HttpConnectDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpConnectDriver")
            .field("node", &self.node)
            .finish()
    }
}

impl HttpConnectDriver {
    pub fn new(node: HttpProxyNodeConfig) -> Result<Self, OutboundError> {
        node.validate()
            .map_err(|e| OutboundError::InvalidConfig(e.to_string()))?;
        let tls_connector = if node.tls {
            let sni = node.effective_sni().ok_or_else(|| {
                OutboundError::InvalidConfig("HTTPS CONNECT proxy requires valid SNI".into())
            })?;
            let _ = ServerName::try_from(sni)
                .map_err(|_| OutboundError::InvalidConfig(format!("invalid TLS SNI: {sni}")))?;
            Some(build_standard_tls_connector(node.spki_sha256.as_deref())?)
        } else {
            None
        };
        Ok(Self {
            node,
            tls_connector,
            probe_endpoints: TunnelProbeEndpoints::default(),
            last_attestation: RwLock::new(None),
            revoke_epoch: RevokeEpoch::new(),
        })
    }

    pub fn with_probe_endpoints(mut self, endpoints: TunnelProbeEndpoints) -> Self {
        self.probe_endpoints = endpoints;
        self
    }
}

impl OutboundDriver for HttpConnectDriver {
    fn kind(&self) -> &'static str {
        if self.node.tls {
            "https-connect"
        } else {
            "http-connect"
        }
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
            let deadline = tokio::time::Instant::now() + timeout;
            let addr_str = format_connect_addr(&self.node.server, self.node.port);
            let mut tcp = tokio::time::timeout_at(deadline, TcpStream::connect(&addr_str))
                .await
                .map_err(|_| {
                    OutboundError::Timeout(format!("http-connect TCP {addr_str} timed out"))
                })?
                .map_err(|e| OutboundError::ConnectFailed(format!("{addr_str}: {e}")))?;
            let _ = tcp.set_nodelay(true);
            enable_tcp_keepalive(&tcp);

            let stream = if let Some(ref connector) = self.tls_connector {
                let sni = self.node.effective_sni().ok_or_else(|| {
                    OutboundError::InvalidConfig("HTTPS CONNECT missing SNI".into())
                })?;
                let server_name = ServerName::try_from(sni.to_string()).map_err(|_| {
                    OutboundError::InvalidConfig(format!("invalid TLS SNI: {sni}"))
                })?;
                let mut tls =
                    tokio::time::timeout_at(deadline, connector.connect(server_name, tcp))
                        .await
                        .map_err(|_| {
                            OutboundError::Timeout("https-connect TLS handshake timed out".into())
                        })?
                        .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;
                let leftover = http_connect_handshake(
                    &mut tls,
                    &target,
                    self.node.username.as_deref(),
                    self.node.password.as_deref(),
                    deadline,
                )
                .await?;
                let base = OutboundStream::Tls(Box::new(tls));
                if leftover.is_empty() {
                    base
                } else {
                    OutboundStream::Prefixed(Box::new(PrefixedStream::new(
                        Bytes::from(leftover),
                        base,
                    )))
                }
            } else {
                let leftover = http_connect_handshake(
                    &mut tcp,
                    &target,
                    self.node.username.as_deref(),
                    self.node.password.as_deref(),
                    deadline,
                )
                .await?;
                let base = OutboundStream::Tcp(tcp);
                if leftover.is_empty() {
                    base
                } else {
                    OutboundStream::Prefixed(Box::new(PrefixedStream::new(
                        Bytes::from(leftover),
                        base,
                    )))
                }
            };

            if *revoke_rx.borrow() {
                return Err(OutboundError::Revoked);
            }
            Ok(OutboundStream::Revocable(Box::new(RevocableStream::new(
                stream,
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
        Box::pin(async move {
            probe_doh_in_tunnel(self, &host, &self.probe_endpoints, timeout).await
        })
    }

    fn on_gate_revoked(&self, _reason: &str) {
        self.revoke_epoch.revoke_all();
    }

    fn last_egress_attestation(&self) -> Option<EgressAttestation> {
        self.last_attestation.read().ok().and_then(|g| g.clone())
    }
}

// ---------------------------------------------------------------------------
// 5d. Multi-Hop Chained Outbound Driver (2..=4 Hops, Synchronized Revocation)
// ---------------------------------------------------------------------------

pub use crate::vless::{
    vless_grpc_handshake, vless_h2_handshake, vless_handshake, vless_vision_handshake,
    vless_ws_handshake, VlessNodeConfig, VlessTlsDriver, VlessTransport, WsStream,
};

enum PreparedChainHop {
    Vless {
        server: String,
        port: u16,
        sni: String,
        uuid_bytes: [u8; 16],
        ws_path: Option<String>,
        ws_host: Option<String>,
        grpc_service_name: Option<String>,
        h2_path: Option<String>,
        h2_host: Option<String>,
        reality: Option<RealityConfig>,
        vision: bool,
        tls_connector: Option<TlsConnector>,
    },
    Trojan {
        server: String,
        port: u16,
        sni: String,
        password_hash_hex: String,
        ws_path: Option<String>,
        ws_host: Option<String>,
        grpc_service_name: Option<String>,
        tls_connector: TlsConnector,
    },
    Vmess {
        server: String,
        port: u16,
        sni: String,
        uuid_bytes: [u8; 16],
        cipher: VmessCipher,
        transport: VmessTransport,
        tls_connector: TlsConnector,
    },
    Shadowsocks {
        server: String,
        port: u16,
        cipher: ShadowsocksCipher,
        password: String,
    },
    Socks5 {
        node: Socks5NodeConfig,
        tls_connector: Option<TlsConnector>,
    },
    HttpProxy {
        node: HttpProxyNodeConfig,
        tls_connector: Option<TlsConnector>,
    },
}

impl Drop for PreparedChainHop {
    fn drop(&mut self) {
        match self {
            Self::Vless { uuid_bytes, .. } | Self::Vmess { uuid_bytes, .. } => {
                for b in uuid_bytes {
                    unsafe { std::ptr::write_volatile(b, 0) };
                }
                std::sync::atomic::compiler_fence(Ordering::SeqCst);
            }
            Self::Trojan {
                password_hash_hex, ..
            } => {
                crate::layer2::volatile_zeroize_string(password_hash_hex);
            }
            Self::Shadowsocks { password, .. } => {
                crate::layer2::volatile_zeroize_string(password);
            }
            Self::Socks5 { .. } | Self::HttpProxy { .. } => {}
        }
    }
}

fn build_vless_chain_tls_connector(
    spki_pin: Option<&str>,
    alpn: &[&[u8]],
) -> Result<TlsConnector, OutboundError> {
    build_standard_tls_connector_alpn(spki_pin, alpn)
}

impl PreparedChainHop {
    fn from_config(hop: &ChainHopConfig, hop_idx: usize) -> Result<Self, OutboundError> {
        match hop {
            ChainHopConfig::CmTunnel(_) => Err(OutboundError::InvalidConfig(format!(
                "chain hop[{hop_idx}] uses cm_tunnel, which is only supported as hop 0 (entry relay); nested cm-tunnel hops are rejected fail-closed"
            ))),
            ChainHopConfig::Hysteria2(_) => Err(OutboundError::InvalidConfig(format!(
                "chain hop[{hop_idx}] uses hysteria2 (QUIC/UDP), which is only supported as hop 0 (entry relay); nested hysteria2 hops are rejected fail-closed"
            ))),
            ChainHopConfig::Tuic(_) => Err(OutboundError::InvalidConfig(format!(
                "chain hop[{hop_idx}] uses tuic (QUIC/UDP), which is only supported as hop 0 (entry relay); nested tuic hops are rejected fail-closed"
            ))),
            ChainHopConfig::Vless(v) => {
                v.validate()
                    .map_err(|e| OutboundError::InvalidConfig(e.to_string()))?;
                let uuid_bytes = v
                    .uuid_bytes()
                    .map_err(|e| OutboundError::InvalidConfig(e.to_string()))?;
                let reality = v.reality_public_key.as_ref().map(|pk| RealityConfig {
                    public_key: pk.clone(),
                    short_id: v.reality_short_id.clone().unwrap_or_default(),
                    fingerprint: Some("chrome".to_string()),
                });
                let vision = v.flow.is_some();
                let tls_connector = if reality.is_some() {
                    None
                } else {
                    let alpn: &[&[u8]] =
                        if v.grpc_service_name.is_some() || v.h2_path.is_some() {
                            &[b"h2"]
                        } else if v.ws_path.is_some() {
                            &[b"http/1.1"]
                        } else {
                            &[]
                        };
                    Some(build_vless_chain_tls_connector(
                        v.spki_sha256.as_deref(),
                        alpn,
                    )?)
                };
                Ok(Self::Vless {
                    server: v.server.clone(),
                    port: v.port,
                    sni: v.sni.clone(),
                    uuid_bytes,
                    ws_path: v.ws_path.clone(),
                    ws_host: v.ws_host.clone(),
                    grpc_service_name: v.grpc_service_name.clone(),
                    h2_path: v.h2_path.clone(),
                    h2_host: v.h2_host.clone(),
                    reality,
                    vision,
                    tls_connector,
                })
            }
            ChainHopConfig::Trojan(t) => {
                t.validate()
                    .map_err(|e| OutboundError::InvalidConfig(e.to_string()))?;
                let digest = Sha224::digest(t.password.as_bytes());
                let password_hash_hex = encode_hex_lower(&digest);
                let alpn: &[&[u8]] = if t.grpc_service_name.is_some() {
                    &[b"h2"]
                } else if t.ws_path.is_some() {
                    &[b"http/1.1"]
                } else {
                    &[]
                };
                let tls_connector =
                    build_standard_tls_connector_alpn(t.spki_sha256.as_deref(), alpn)?;
                Ok(Self::Trojan {
                    server: t.server.clone(),
                    port: t.port,
                    sni: t.sni.clone(),
                    password_hash_hex,
                    ws_path: t.ws_path.clone(),
                    ws_host: t.ws_host.clone(),
                    grpc_service_name: t.grpc_service_name.clone(),
                    tls_connector,
                })
            }
            ChainHopConfig::Vmess(vm) => {
                let node = VmessNodeConfig::from_hop_config(vm)
                    .map_err(OutboundError::InvalidConfig)?;
                node.validate().map_err(OutboundError::InvalidConfig)?;
                let uuid_bytes =
                    crate::vless::parse_uuid_bytes(&node.uuid).map_err(OutboundError::InvalidConfig)?;
                let cipher = VmessCipher::parse(&node.cipher).map_err(OutboundError::InvalidConfig)?;
                let tls_connector =
                    build_vmess_tls_connector(node.spki_sha256.as_deref(), &node.transport)?;
                Ok(Self::Vmess {
                    server: node.server.clone(),
                    port: node.port,
                    sni: node.sni.clone(),
                    uuid_bytes,
                    cipher,
                    transport: node.transport.clone(),
                    tls_connector,
                })
            }
            ChainHopConfig::Shadowsocks(ss) => {
                let node = ShadowsocksNodeConfig::from_hop_config(ss)
                    .map_err(OutboundError::InvalidConfig)?;
                node.validate().map_err(OutboundError::InvalidConfig)?;
                let cipher =
                    ShadowsocksCipher::parse(&node.method).map_err(OutboundError::InvalidConfig)?;
                Ok(Self::Shadowsocks {
                    server: node.server.clone(),
                    port: node.port,
                    cipher,
                    password: node.password.clone(),
                })
            }
            ChainHopConfig::Socks5(s) => {
                s.validate()
                    .map_err(|e| OutboundError::InvalidConfig(e.to_string()))?;
                let tls_connector = if s.tls {
                    let sni = s.effective_sni().ok_or_else(|| {
                        OutboundError::InvalidConfig(format!(
                            "chain hop[{hop_idx}] socks5-tls requires valid SNI"
                        ))
                    })?;
                    let _ = ServerName::try_from(sni).map_err(|_| {
                        OutboundError::InvalidConfig(format!("invalid TLS SNI: {sni}"))
                    })?;
                    Some(build_standard_tls_connector(s.spki_sha256.as_deref())?)
                } else {
                    None
                };
                Ok(Self::Socks5 {
                    node: s.clone(),
                    tls_connector,
                })
            }
            ChainHopConfig::HttpProxy(h) => {
                h.validate()
                    .map_err(|e| OutboundError::InvalidConfig(e.to_string()))?;
                let tls_connector = if h.tls {
                    let sni = h.effective_sni().ok_or_else(|| {
                        OutboundError::InvalidConfig(format!(
                            "chain hop[{hop_idx}] https-connect requires valid SNI"
                        ))
                    })?;
                    let _ = ServerName::try_from(sni).map_err(|_| {
                        OutboundError::InvalidConfig(format!("invalid TLS SNI: {sni}"))
                    })?;
                    Some(build_standard_tls_connector(h.spki_sha256.as_deref())?)
                } else {
                    None
                };
                Ok(Self::HttpProxy {
                    node: h.clone(),
                    tls_connector,
                })
            }
        }
    }

    fn server(&self) -> &str {
        match self {
            Self::Vless { server, .. }
            | Self::Trojan { server, .. }
            | Self::Vmess { server, .. }
            | Self::Shadowsocks { server, .. } => server,
            Self::Socks5 { node, .. } => &node.server,
            Self::HttpProxy { node, .. } => &node.server,
        }
    }

    fn port(&self) -> u16 {
        match self {
            Self::Vless { port, .. }
            | Self::Trojan { port, .. }
            | Self::Vmess { port, .. }
            | Self::Shadowsocks { port, .. } => *port,
            Self::Socks5 { node, .. } => node.port,
            Self::HttpProxy { node, .. } => node.port,
        }
    }

    async fn tunnel_over(
        &self,
        mut stream: OutboundStream,
        next_target: &ValidatedTarget,
        deadline: tokio::time::Instant,
    ) -> Result<OutboundStream, OutboundError> {
        match self {
            Self::Vless {
                sni,
                uuid_bytes,
                ws_path,
                ws_host,
                grpc_service_name,
                h2_path,
                h2_host,
                reality,
                vision,
                tls_connector,
                ..
            } => {
                if let Some(ref rc) = reality {
                    let alpn: Vec<String> = if grpc_service_name.is_some() || h2_path.is_some() {
                        vec!["h2".to_string()]
                    } else if ws_path.is_some() {
                        vec!["http/1.1".to_string()]
                    } else {
                        vec!["h2".to_string(), "http/1.1".to_string()]
                    };
                    let rtls = reality_connect(stream, sni, &alpn, rc, deadline)
                        .await
                        .map_err(OutboundError::TlsFailed)?;
                    if let Some(ref svc) = grpc_service_name {
                        let vs = vless_grpc_handshake(rtls, sni, svc, uuid_bytes, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    } else if let Some(ref path) = h2_path {
                        let auth = h2_host.as_deref().unwrap_or(sni.as_str());
                        let vs = vless_h2_handshake(rtls, auth, path, uuid_bytes, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    } else if let Some(ref path) = ws_path {
                        let host = ws_host.as_deref().unwrap_or(sni.as_str());
                        let vs = vless_ws_handshake(rtls, host, path, uuid_bytes, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    } else if *vision {
                        let vs = vless_vision_handshake(rtls, uuid_bytes, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    } else {
                        let vs = vless_handshake(rtls, uuid_bytes, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    }
                } else {
                    let connector = tls_connector.as_ref().ok_or_else(|| {
                        OutboundError::InvalidConfig("chained vless missing TLS connector".into())
                    })?;
                    let server_name = ServerName::try_from(sni.clone())
                        .map_err(|_| OutboundError::InvalidConfig(format!("invalid SNI: {sni}")))?;
                    let tls =
                        tokio::time::timeout_at(deadline, connector.connect(server_name, stream))
                            .await
                            .map_err(|_| {
                                OutboundError::Timeout("chained vless TLS handshake timed out".into())
                            })?
                            .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;
                    if let Some(ref svc) = grpc_service_name {
                        let vs = vless_grpc_handshake(tls, sni, svc, uuid_bytes, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    } else if let Some(ref path) = h2_path {
                        let auth = h2_host.as_deref().unwrap_or(sni.as_str());
                        let vs = vless_h2_handshake(tls, auth, path, uuid_bytes, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    } else if let Some(ref path) = ws_path {
                        let host = ws_host.as_deref().unwrap_or(sni.as_str());
                        let vs = vless_ws_handshake(tls, host, path, uuid_bytes, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    } else if *vision {
                        let vs = vless_vision_handshake(tls, uuid_bytes, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    } else {
                        let vs = vless_handshake(tls, uuid_bytes, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    }
                }
            }
            Self::Trojan {
                sni,
                password_hash_hex,
                ws_path,
                ws_host,
                grpc_service_name,
                tls_connector,
                ..
            } => {
                let server_name = ServerName::try_from(sni.clone())
                    .map_err(|_| OutboundError::InvalidConfig(format!("invalid SNI: {sni}")))?;
                let mut tls =
                    tokio::time::timeout_at(deadline, tls_connector.connect(server_name, stream))
                        .await
                        .map_err(|_| {
                            OutboundError::Timeout("chained trojan TLS handshake timed out".into())
                        })?
                        .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;
                if let Some(ref svc) = grpc_service_name {
                    let mut gs = grpc_gun_handshake(tls, sni, svc, deadline).await?;
                    trojan_handshake(&mut gs, next_target, password_hash_hex, deadline).await?;
                    Ok(OutboundStream::boxed(gs))
                } else if let Some(ref path) = ws_path {
                    let host = ws_host.as_deref().unwrap_or(sni.as_str());
                    let mut ws = WsStream::connect(tls, host, path, deadline).await?;
                    trojan_handshake(&mut ws, next_target, password_hash_hex, deadline).await?;
                    Ok(OutboundStream::boxed(ws))
                } else {
                    trojan_handshake(&mut tls, next_target, password_hash_hex, deadline).await?;
                    Ok(OutboundStream::NestedTls(Box::new(tls)))
                }
            }
            Self::Vmess {
                sni,
                uuid_bytes,
                cipher,
                transport,
                tls_connector,
                ..
            } => {
                let server_name = ServerName::try_from(sni.clone())
                    .map_err(|_| OutboundError::InvalidConfig(format!("invalid SNI: {sni}")))?;
                let tls =
                    tokio::time::timeout_at(deadline, tls_connector.connect(server_name, stream))
                        .await
                        .map_err(|_| {
                            OutboundError::Timeout("chained vmess TLS handshake timed out".into())
                        })?
                        .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;
                match transport {
                    VmessTransport::Tcp => {
                        let vs = vmess_handshake(tls, uuid_bytes, *cipher, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    }
                    VmessTransport::Ws { path, host } => {
                        let eff_host = host.as_deref().unwrap_or(sni.as_str());
                        let ws = WsStream::connect(tls, eff_host, path, deadline).await?;
                        let vs = vmess_handshake(ws, uuid_bytes, *cipher, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    }
                    VmessTransport::Grpc { service_name } => {
                        let gs = grpc_gun_handshake(tls, sni, service_name, deadline).await?;
                        let vs = vmess_handshake(gs, uuid_bytes, *cipher, next_target, deadline).await?;
                        Ok(OutboundStream::boxed(vs))
                    }
                }
            }
            Self::Shadowsocks {
                cipher, password, ..
            } => {
                let ss = shadowsocks_handshake(stream, *cipher, password, next_target, deadline).await?;
                Ok(OutboundStream::boxed(ss))
            }
            Self::Socks5 {
                node,
                tls_connector,
            } => {
                if let Some(ref connector) = tls_connector {
                    let sni = node.effective_sni().ok_or_else(|| {
                        OutboundError::InvalidConfig("chained socks5-tls missing SNI".into())
                    })?;
                    let server_name = ServerName::try_from(sni.to_string()).map_err(|_| {
                        OutboundError::InvalidConfig(format!("invalid SNI: {sni}"))
                    })?;
                    let mut tls =
                        tokio::time::timeout_at(deadline, connector.connect(server_name, stream))
                            .await
                            .map_err(|_| {
                                OutboundError::Timeout(
                                    "chained socks5-tls handshake timed out".into(),
                                )
                            })?
                            .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;
                    socks5_handshake(
                        &mut tls,
                        next_target,
                        node.username.as_deref(),
                        node.password.as_deref(),
                        deadline,
                    )
                    .await?;
                    Ok(OutboundStream::NestedTls(Box::new(tls)))
                } else {
                    socks5_handshake(
                        &mut stream,
                        next_target,
                        node.username.as_deref(),
                        node.password.as_deref(),
                        deadline,
                    )
                    .await?;
                    Ok(stream)
                }
            }
            Self::HttpProxy {
                node,
                tls_connector,
            } => {
                if let Some(ref connector) = tls_connector {
                    let sni = node.effective_sni().ok_or_else(|| {
                        OutboundError::InvalidConfig("chained https-connect missing SNI".into())
                    })?;
                    let server_name = ServerName::try_from(sni.to_string()).map_err(|_| {
                        OutboundError::InvalidConfig(format!("invalid SNI: {sni}"))
                    })?;
                    let mut tls =
                        tokio::time::timeout_at(deadline, connector.connect(server_name, stream))
                            .await
                            .map_err(|_| {
                                OutboundError::Timeout(
                                    "chained https-connect TLS handshake timed out".into(),
                                )
                            })?
                            .map_err(|e| OutboundError::TlsFailed(e.to_string()))?;
                    let leftover = http_connect_handshake(
                        &mut tls,
                        next_target,
                        node.username.as_deref(),
                        node.password.as_deref(),
                        deadline,
                    )
                    .await?;
                    let base = OutboundStream::NestedTls(Box::new(tls));
                    if leftover.is_empty() {
                        Ok(base)
                    } else {
                        Ok(OutboundStream::Prefixed(Box::new(PrefixedStream::new(
                            Bytes::from(leftover),
                            base,
                        ))))
                    }
                } else {
                    let leftover = http_connect_handshake(
                        &mut stream,
                        next_target,
                        node.username.as_deref(),
                        node.password.as_deref(),
                        deadline,
                    )
                    .await?;
                    if leftover.is_empty() {
                        Ok(stream)
                    } else {
                        Ok(OutboundStream::Prefixed(Box::new(PrefixedStream::new(
                            Bytes::from(leftover),
                            stream,
                        ))))
                    }
                }
            }
        }
    }
}

fn build_entry_hop_driver(hop: &ChainHopConfig) -> Result<Arc<dyn OutboundDriver>, OutboundError> {
    match hop {
        ChainHopConfig::CmTunnel(n) => Ok(Arc::new(CmTunnelDriver::new(n.clone())?)),
        ChainHopConfig::Vless(v) => Ok(Arc::new(VlessTlsDriver::from_hop_config(v.clone())?)),
        ChainHopConfig::Hysteria2(h) => Ok(Arc::new(Hysteria2Driver::from_hop_config(h)?)),
        ChainHopConfig::Tuic(t) => Ok(Arc::new(TuicDriver::from_hop_config(t)?)),
        ChainHopConfig::Trojan(t) => Ok(Arc::new(TrojanTlsDriver::new(TrojanNodeConfig {
            name: t.name.clone(),
            server: t.server.clone(),
            port: t.port,
            sni: t.sni.clone(),
            password: t.password.clone(),
            ws_path: t.ws_path.clone(),
            ws_host: t.ws_host.clone(),
            grpc_service_name: t.grpc_service_name.clone(),
            spki_sha256: t.spki_sha256.clone(),
        })?)),
        ChainHopConfig::Vmess(vm) => Ok(Arc::new(VmessDriver::from_hop_config(vm)?)),
        ChainHopConfig::Shadowsocks(ss) => Ok(Arc::new(ShadowsocksDriver::from_hop_config(ss)?)),
        ChainHopConfig::Socks5(s) => {
            if s.tls {
                Ok(Arc::new(Socks5TlsDriver::from_socks5_node(s.clone())?))
            } else {
                Ok(Arc::new(Socks5PlainDriver::new(s.clone())?))
            }
        }
        ChainHopConfig::HttpProxy(h) => Ok(Arc::new(HttpConnectDriver::new(h.clone())?)),
    }
}

/// Generic async multi-hop tunneling driver (`2..=4` hops), e.g.:
/// `CmTunnel (encrypted VPS relay)` -> `SOCKS5 / HTTP CONNECT (static residential exit)`.
///
/// Security invariants:
/// - Zero local DNS for final destination (`ATYP=0x03` / `CONNECT domain:port`).
/// - Single unified deadline enforced across all hops.
/// - `CmTunnel` is supported as hop 0 and explicitly rejected fail-closed at hop > 0.
/// - Synchronized [`OutboundDriver::on_gate_revoked`] immediately revokes `hop_0`
///   (sending `0x05 RevokeSession` to `cm-server` when `hop_0` is `CmTunnel`)
///   and cancels every active chained stream with 0 trailing bytes.
/// - Chain-aware [`Self::probe_egress`], [`Self::probe_node_rtt`], and
///   [`Self::resolve_remote_dns`] run strictly end-to-end through the final exit hop.
pub struct ChainedOutboundDriver {
    route: ChainRouteConfig,
    hop_0: Arc<dyn OutboundDriver>,
    tail_hops: Vec<PreparedChainHop>,
    allow_loopback_hops: bool,
    probe_endpoints: TunnelProbeEndpoints,
    last_attestation: RwLock<Option<EgressAttestation>>,
    revoke_epoch: RevokeEpoch,
}

impl fmt::Debug for ChainedOutboundDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hop_kinds: Vec<&'static str> = self.route.hops.iter().map(ChainHopConfig::kind).collect();
        f.debug_struct("ChainedOutboundDriver")
            .field("id", &self.route.id)
            .field("name", &self.route.name)
            .field("hops", &hop_kinds)
            .finish()
    }
}

impl ChainedOutboundDriver {
    pub fn new(route: ChainRouteConfig) -> Result<Self, OutboundError> {
        route
            .validate()
            .map_err(|e| OutboundError::InvalidConfig(e.to_string()))?;
        let hop_0 = build_entry_hop_driver(&route.hops[0])?;
        let mut tail_hops = Vec::with_capacity(route.hops.len() - 1);
        for (offset, hop) in route.hops[1..].iter().enumerate() {
            tail_hops.push(PreparedChainHop::from_config(hop, offset + 1)?);
        }
        Ok(Self {
            route,
            hop_0,
            tail_hops,
            allow_loopback_hops: false,
            probe_endpoints: TunnelProbeEndpoints::default(),
            last_attestation: RwLock::new(None),
            revoke_epoch: RevokeEpoch::new(),
        })
    }

    pub fn with_probe_endpoints(mut self, endpoints: TunnelProbeEndpoints) -> Self {
        self.probe_endpoints = endpoints;
        self
    }

    /// Allow loopback intermediate hop endpoints for isolated local tests ONLY.
    /// Production instances ALWAYS default to `false` (strict anti-SSRF).
    pub fn with_allow_loopback_hops_for_tests(mut self, allow: bool) -> Self {
        self.allow_loopback_hops = allow;
        self
    }

    pub fn route(&self) -> &ChainRouteConfig {
        &self.route
    }

    pub fn hop_count(&self) -> usize {
        self.route.hops.len()
    }

    /// Execute an end-to-end HTTPS egress probe through the ENTIRE chain so the
    /// verified IP & country reflect the final exit hop (never hop 0's relay IP).
    pub async fn probe_egress(
        &self,
        timeout: Duration,
    ) -> Result<OutboundProbeResult, OutboundError> {
        let res = probe_egress_in_tunnel(self, &self.probe_endpoints, timeout).await?;
        if let Ok(mut slot) = self.last_attestation.write() {
            *slot = Some(EgressAttestation {
                server_version: format!("chain({} hops)", self.route.hops.len()),
                session_id: self.route.id.clone(),
                egress_ip: res.egress_ip.clone(),
                egress_cc: res.egress_cc.clone(),
                updated_at_unix_ms: unix_now_ms(),
            });
        }
        Ok(res)
    }

    /// Measure full multi-hop RTT + final exit egress IP/country.
    pub async fn probe_node_rtt(
        &self,
        timeout: Duration,
    ) -> Result<OutboundProbeResult, OutboundError> {
        self.probe_egress(timeout).await
    }

    /// Resolve a domain strictly via in-tunnel HTTPS DoH through the FULL chain
    /// (zero local DNS; resolution executes from the final exit hop's perspective).
    pub async fn resolve_remote_dns(
        &self,
        host: &str,
        timeout: Duration,
    ) -> Result<RemoteDnsResult, OutboundError> {
        probe_doh_in_tunnel(self, host, &self.probe_endpoints, timeout).await
    }
}

impl OutboundDriver for ChainedOutboundDriver {
    fn kind(&self) -> &'static str {
        "chain"
    }

    fn active_node_name(&self) -> String {
        self.route.name.clone()
    }

    fn dial_tcp(
        &self,
        target: ValidatedTarget,
        timeout: Duration,
    ) -> OutboundFuture<'_, Result<OutboundStream, OutboundError>> {
        Box::pin(async move {
            let mut revoke_rx = self.revoke_epoch.subscribe();
            let deadline = tokio::time::Instant::now() + timeout;

            let first_next = validate_target_with_opts(
                self.tail_hops[0].server(),
                self.tail_hops[0].port(),
                self.allow_loopback_hops,
            )
            .map_err(|e| {
                OutboundError::TargetRejected(format!("chain hop[1] target rejected: {e}"))
            })?;

            let hop0_budget = remaining_until(deadline, "chain hop[0]")?;
            let mut stream = tokio::select! {
                biased;
                _ = revoke_rx.changed() => {
                    return Err(OutboundError::Revoked);
                }
                res = self.hop_0.dial_tcp(first_next, hop0_budget) => {
                    res?
                }
            };
            if *revoke_rx.borrow() {
                stream.cancel_immediately();
                return Err(OutboundError::Revoked);
            }

            let last_idx = self.tail_hops.len() - 1;
            for (idx, hop) in self.tail_hops.iter().enumerate() {
                let next_target = if idx < last_idx {
                    let next_hop = &self.tail_hops[idx + 1];
                    validate_target_with_opts(
                        next_hop.server(),
                        next_hop.port(),
                        self.allow_loopback_hops,
                    )
                    .map_err(|e| {
                        OutboundError::TargetRejected(format!(
                            "chain hop[{}] target rejected: {e}",
                            idx + 2
                        ))
                    })?
                } else {
                    target.clone()
                };

                let _ = remaining_until(deadline, "chain hop")?;
                let tunnel_fut = hop.tunnel_over(stream, &next_target, deadline);
                stream = tokio::select! {
                    biased;
                    _ = revoke_rx.changed() => {
                        return Err(OutboundError::Revoked);
                    }
                    res = tunnel_fut => {
                        res?
                    }
                };
                if *revoke_rx.borrow() {
                    stream.cancel_immediately();
                    return Err(OutboundError::Revoked);
                }
            }

            Ok(OutboundStream::Revocable(Box::new(RevocableStream::new(
                stream,
                revoke_rx,
            ))))
        })
    }

    fn probe_rtt(
        &self,
        timeout: Duration,
    ) -> OutboundFuture<'_, Result<OutboundProbeResult, OutboundError>> {
        Box::pin(async move { self.probe_egress(timeout).await })
    }

    fn probe_remote_dns(
        &self,
        host: &str,
        timeout: Duration,
    ) -> OutboundFuture<'_, Result<RemoteDnsResult, OutboundError>> {
        let host = host.to_string();
        Box::pin(async move { self.resolve_remote_dns(&host, timeout).await })
    }

    fn on_gate_revoked(&self, reason: &str) {
        // Immediately wake & cancel all active chained streams (0 trailing bytes)
        // AND revoke hop_0 (sending `0x05 RevokeSession` to `cm-server` if CmTunnel).
        self.revoke_epoch.revoke_all();
        self.hop_0.on_gate_revoked(reason);
    }

    fn last_egress_attestation(&self) -> Option<EgressAttestation> {
        self.last_attestation.read().ok().and_then(|g| g.clone())
    }
}

// ---------------------------------------------------------------------------
// 6. Unified CoreProfile & CmCoreManager (In-Process Built-in Rust Proxy Core)
// ---------------------------------------------------------------------------

fn volatile_zeroize_vec(buf: &mut Vec<u8>) {
    // SAFETY: every byte in `buf` is valid initialized `u8` memory owned by `buf`.
    unsafe {
        for b in buf.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
    buf.clear();
}

/// Zero-secret summary of one configured outbound node or multi-hop chain,
/// safe for RPC responses, status broadcasts, and UI rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreNodeSummary {
    pub name: String,
    pub protocol: String,
    pub server_hint: String,
    pub host_kind: String,
    pub tls: bool,
    pub hop_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hop_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_exit_country: Option<String>,
    pub has_auth: bool,
}

/// Zero-secret summary snapshot of a [`CoreProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreProfileSummary {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node: Option<String>,
    pub failover_enabled: bool,
    pub digest_v2: String,
    pub nodes: Vec<CoreNodeSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum CoreNodeConfig {
    CmTunnel(CmNodeConfig),
    VlessTls(VlessNodeConfig),
    Hysteria2(Hysteria2NodeConfig),
    Tuic(TuicNodeConfig),
    TrojanTls(TrojanNodeConfig),
    Vmess(VmessNodeConfig),
    Shadowsocks(ShadowsocksNodeConfig),
    Socks5Tls(Socks5TlsNodeConfig),
    Socks5(Socks5NodeConfig),
    HttpProxy(HttpProxyNodeConfig),
    Chain(ChainRouteConfig),
}

impl CoreNodeConfig {
    pub fn name(&self) -> &str {
        match self {
            Self::CmTunnel(n) => &n.name,
            Self::VlessTls(n) => &n.name,
            Self::Hysteria2(n) => &n.name,
            Self::Tuic(n) => &n.name,
            Self::TrojanTls(n) => &n.name,
            Self::Vmess(n) => &n.name,
            Self::Shadowsocks(n) => &n.name,
            Self::Socks5Tls(n) => &n.name,
            Self::Socks5(n) => &n.name,
            Self::HttpProxy(n) => &n.name,
            Self::Chain(c) => &c.name,
        }
    }

    pub fn protocol_label(&self) -> &'static str {
        match self {
            Self::CmTunnel(_) => "cm-tunnel-v1",
            Self::VlessTls(n) => n.protocol_label(),
            Self::Hysteria2(n) => n.protocol_label(),
            Self::Tuic(n) => n.protocol_label(),
            Self::TrojanTls(n) => n.protocol_label(),
            Self::Vmess(n) => n.protocol_label(),
            Self::Shadowsocks(n) => n.protocol_label(),
            Self::Socks5Tls(_) => "socks5-tls",
            Self::Socks5(n) => {
                if n.tls {
                    "socks5-tls"
                } else {
                    "socks5"
                }
            }
            Self::HttpProxy(n) => {
                if n.tls {
                    "https-connect"
                } else {
                    "http-connect"
                }
            }
            Self::Chain(_) => "chain",
        }
    }

    pub fn server_hint(&self) -> String {
        match self {
            Self::CmTunnel(n) => format!("{}:{}", n.server, n.port),
            Self::VlessTls(n) => format!("{}:{}", n.server, n.port),
            Self::Hysteria2(n) => format!("{}:{}", n.server, n.port),
            Self::Tuic(n) => format!("{}:{}", n.server, n.port),
            Self::TrojanTls(n) => format!("{}:{}", n.server, n.port),
            Self::Vmess(n) => format!("{}:{}", n.server, n.port),
            Self::Shadowsocks(n) => format!("{}:{}", n.server, n.port),
            Self::Socks5Tls(n) => format!("{}:{}", n.server, n.port),
            Self::Socks5(n) => format!("{}:{}", n.server, n.port),
            Self::HttpProxy(n) => format!("{}:{}", n.server, n.port),
            Self::Chain(c) => c
                .hops
                .iter()
                .map(|h| format!("{}:{}", h.server(), h.port()))
                .collect::<Vec<_>>()
                .join(" -> "),
        }
    }

    pub fn host_kind(&self) -> &'static str {
        let host = match self {
            Self::CmTunnel(n) => n.server.as_str(),
            Self::VlessTls(n) => n.server.as_str(),
            Self::Hysteria2(n) => n.server.as_str(),
            Self::Tuic(n) => n.server.as_str(),
            Self::TrojanTls(n) => n.server.as_str(),
            Self::Vmess(n) => n.server.as_str(),
            Self::Shadowsocks(n) => n.server.as_str(),
            Self::Socks5Tls(n) => n.server.as_str(),
            Self::Socks5(n) => n.server.as_str(),
            Self::HttpProxy(n) => n.server.as_str(),
            Self::Chain(c) => c.hops.first().map(ChainHopConfig::server).unwrap_or(""),
        };
        if host.parse::<IpAddr>().is_ok() {
            "ip"
        } else {
            "domain"
        }
    }

    pub fn is_tls(&self) -> bool {
        match self {
            Self::CmTunnel(_)
            | Self::VlessTls(_)
            | Self::Hysteria2(_)
            | Self::Tuic(_)
            | Self::TrojanTls(_)
            | Self::Vmess(_)
            | Self::Shadowsocks(_)
            | Self::Socks5Tls(_) => true,
            Self::Socks5(n) => n.tls,
            Self::HttpProxy(n) => n.tls,
            Self::Chain(c) => c.hops.first().is_some_and(ChainHopConfig::is_encrypted),
        }
    }

    pub fn summary(&self) -> CoreNodeSummary {
        let (hop_count, hop_kinds, expected_exit_country, has_auth) = match self {
            Self::CmTunnel(_)
            | Self::VlessTls(_)
            | Self::Hysteria2(_)
            | Self::Tuic(_)
            | Self::TrojanTls(_)
            | Self::Vmess(_)
            | Self::Shadowsocks(_) => (1, Vec::new(), None, true),
            Self::Socks5Tls(n) => (1, Vec::new(), None, n.username.is_some()),
            Self::Socks5(n) => (1, Vec::new(), None, n.username.is_some()),
            Self::HttpProxy(n) => (1, Vec::new(), None, n.username.is_some()),
            Self::Chain(c) => {
                let kinds = c
                    .hops
                    .iter()
                    .map(|h| h.kind().to_string())
                    .collect::<Vec<_>>();
                let auth = c.hops.iter().any(|h| match h {
                    ChainHopConfig::CmTunnel(_)
                    | ChainHopConfig::Vless(_)
                    | ChainHopConfig::Hysteria2(_)
                    | ChainHopConfig::Tuic(_)
                    | ChainHopConfig::Trojan(_)
                    | ChainHopConfig::Vmess(_)
                    | ChainHopConfig::Shadowsocks(_) => true,
                    ChainHopConfig::Socks5(s) => s.username.is_some(),
                    ChainHopConfig::HttpProxy(hp) => hp.username.is_some(),
                });
                (
                    c.hops.len(),
                    kinds,
                    c.expected_exit_country.clone(),
                    auth,
                )
            }
        };
        CoreNodeSummary {
            name: self.name().to_string(),
            protocol: self.protocol_label().to_string(),
            server_hint: self.server_hint(),
            host_kind: self.host_kind().to_string(),
            tls: self.is_tls(),
            hop_count,
            hop_kinds,
            expected_exit_country,
            has_auth,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::CmTunnel(n) => n.validate().map_err(|e| e.to_string()),
            Self::VlessTls(n) => n.validate(),
            Self::Hysteria2(n) => n.validate(),
            Self::Tuic(n) => n.validate(),
            Self::TrojanTls(n) => n.validate(),
            Self::Vmess(n) => n.validate(),
            Self::Shadowsocks(n) => n.validate(),
            Self::Socks5Tls(n) => n.validate(),
            Self::Socks5(n) => n.validate().map_err(|e| e.to_string()),
            Self::HttpProxy(n) => n.validate().map_err(|e| e.to_string()),
            Self::Chain(c) => {
                c.validate().map_err(|e| e.to_string())?;
                for (offset, hop) in c.hops[1..].iter().enumerate() {
                    if matches!(
                        hop,
                        ChainHopConfig::CmTunnel(_)
                            | ChainHopConfig::Hysteria2(_)
                            | ChainHopConfig::Tuic(_)
                    ) {
                        return Err(format!(
                            "chain hop[{}] uses {}, which is only supported as hop 0",
                            offset + 1,
                            hop.kind()
                        ));
                    }
                }
                Ok(())
            }
        }
    }

    pub fn build_driver(&self) -> Result<Arc<dyn OutboundDriver>, OutboundError> {
        match self {
            Self::CmTunnel(n) => Ok(Arc::new(CmTunnelDriver::new(n.clone())?)),
            Self::VlessTls(n) => Ok(Arc::new(VlessTlsDriver::new(n.clone())?)),
            Self::Hysteria2(n) => Ok(Arc::new(Hysteria2Driver::new(n.clone())?)),
            Self::Tuic(n) => Ok(Arc::new(TuicDriver::new(n.clone())?)),
            Self::TrojanTls(n) => Ok(Arc::new(TrojanTlsDriver::new(n.clone())?)),
            Self::Vmess(n) => Ok(Arc::new(VmessDriver::new(n.clone())?)),
            Self::Shadowsocks(n) => Ok(Arc::new(ShadowsocksDriver::new(n.clone())?)),
            Self::Socks5Tls(n) => Ok(Arc::new(Socks5TlsDriver::new(n.clone())?)),
            Self::Socks5(n) => {
                if n.tls {
                    Ok(Arc::new(Socks5TlsDriver::from_socks5_node(n.clone())?))
                } else {
                    Ok(Arc::new(Socks5PlainDriver::new(n.clone())?))
                }
            }
            Self::HttpProxy(n) => Ok(Arc::new(HttpConnectDriver::new(n.clone())?)),
            Self::Chain(c) => Ok(Arc::new(ChainedOutboundDriver::new(c.clone())?)),
        }
    }
}

/// Multi-node profile persisted by [`CmCoreManager`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreProfile {
    pub version: u32,
    pub nodes: Vec<CoreNodeConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node: Option<String>,
    #[serde(default = "default_true")]
    pub failover_enabled: bool,
}

fn default_true() -> bool {
    true
}

impl CoreProfile {
    pub fn from_cm_profile(p: CmProfile) -> Result<Self, String> {
        p.validate().map_err(|e| e.to_string())?;
        Ok(Self {
            version: 1,
            nodes: p.nodes.into_iter().map(CoreNodeConfig::CmTunnel).collect(),
            active_node: p.active_node,
            failover_enabled: p.failover_enabled,
        })
    }

    /// Parse raw import input: supports `CmProfile` JSON (e.g. `client-profile.json`
    /// from `cm-server init`), `CoreProfile` JSON, multi-hop `ChainRouteConfig` JSON,
    /// single `CoreNodeConfig` / `CmNodeConfig` JSON, or one/multiple URIs
    /// (`cm://`, `trojan://`, `socks5://`, `socks5h://`, `socks5s://`, `http://`,
    /// `https://`) separated by newlines.
    ///
    /// Never slices UTF-8 strings by raw byte offset and never echoes credentials
    /// in error messages.
    pub fn parse_import_text(text: &str) -> Result<Self, String> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err("导入内容为空".into());
        }
        if trimmed.starts_with('{') {
            if let Ok(core) = serde_json::from_str::<CoreProfile>(trimmed) {
                core.validate()?;
                return Ok(core);
            }
            if let Ok(cm) = serde_json::from_str::<CmProfile>(trimmed) {
                return Self::from_cm_profile(cm);
            }
            if let Ok(chain) = serde_json::from_str::<ChainRouteConfig>(trimmed) {
                let node = CoreNodeConfig::Chain(chain);
                node.validate()?;
                let active = Some(node.name().to_string());
                return Ok(Self {
                    version: 1,
                    nodes: vec![node],
                    active_node: active,
                    failover_enabled: true,
                });
            }
            if let Ok(node) = serde_json::from_str::<CoreNodeConfig>(trimmed) {
                node.validate()?;
                let active = Some(node.name().to_string());
                return Ok(Self {
                    version: 1,
                    nodes: vec![node],
                    active_node: active,
                    failover_enabled: true,
                });
            }
            if let Ok(node) = serde_json::from_str::<CmNodeConfig>(trimmed) {
                node.validate().map_err(|e| e.to_string())?;
                let active = Some(node.name.clone());
                return Ok(Self {
                    version: 1,
                    nodes: vec![CoreNodeConfig::CmTunnel(node)],
                    active_node: active,
                    failover_enabled: true,
                });
            }
            return Err(
                "无法解析 JSON 节点配置（需符合 cm-server client-profile.json 或多跳链 ChainRouteConfig 格式）"
                    .into(),
            );
        }

        if crate::mihomo_compat::looks_like_mihomo_yaml(trimmed) {
            let report = crate::mihomo_compat::parse_mihomo_yaml_to_core_profile(trimmed.as_bytes())?;
            return Ok(report.profile);
        }

        let mut nodes = Vec::new();
        for raw_line in trimmed.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with("airlock://") || line.starts_with("cm://") {
                let node = CmNodeConfig::from_uri(line).map_err(|e| e.to_string())?;
                nodes.push(CoreNodeConfig::CmTunnel(node));
            } else if line.starts_with("vless://") {
                let node = VlessNodeConfig::from_uri(line)?;
                nodes.push(CoreNodeConfig::VlessTls(node));
            } else if line.starts_with("hysteria2://") || line.starts_with("hy2://") {
                let node = Hysteria2NodeConfig::from_uri(line)?;
                nodes.push(CoreNodeConfig::Hysteria2(node));
            } else if line.starts_with("tuic://") {
                let node = TuicNodeConfig::from_uri(line)?;
                nodes.push(CoreNodeConfig::Tuic(node));
            } else if line.starts_with("trojan://") {
                let node = TrojanNodeConfig::from_uri(line)?;
                nodes.push(CoreNodeConfig::TrojanTls(node));
            } else if line.starts_with("vmess://") {
                let node = VmessNodeConfig::from_uri(line)?;
                nodes.push(CoreNodeConfig::Vmess(node));
            } else if line.starts_with("ss://") {
                let node = ShadowsocksNodeConfig::from_uri(line)?;
                nodes.push(CoreNodeConfig::Shadowsocks(node));
            } else if line.starts_with("socks5://")
                || line.starts_with("socks5h://")
                || line.starts_with("socks5s://")
            {
                let node = Socks5NodeConfig::from_uri(line).map_err(|e| e.to_string())?;
                nodes.push(CoreNodeConfig::Socks5(node));
            } else if line.starts_with("http://") || line.starts_with("https://") {
                let node = HttpProxyNodeConfig::from_uri(line).map_err(|e| e.to_string())?;
                nodes.push(CoreNodeConfig::HttpProxy(node));
            } else {
                // Never byte-slice user input (avoids UTF-8 boundary panic & credential echo!).
                let safe_scheme = line
                    .split_once("://")
                    .map(|(scheme, _)| scheme)
                    .filter(|s| {
                        !s.is_empty()
                            && s.len() <= 16
                            && s.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.'
                            })
                    });
                return match safe_scheme {
                    Some(scheme) => Err(format!(
                        "不支持的节点 URI 协议（支持 airlock://、cm://、vless://、hysteria2://、hy2://、tuic://、trojan://、vmess://、ss://、socks5://、socks5s://、http://、https://）：{scheme}://"
                    )),
                    None => Err(
                        "不支持的节点导入格式（支持 Mihomo/Clash YAML、Airlock JSON、ChainRouteConfig JSON 或 airlock://、cm://、vless://、hysteria2://、hy2://、tuic://、trojan://、vmess://、ss://、socks5://、socks5s://、http://、https:// 链接）"
                            .to_string(),
                    ),
                };
            }
        }
        if nodes.is_empty() {
            return Err("未找到有效节点".into());
        }
        let active = Some(nodes[0].name().to_string());
        let profile = Self {
            version: 1,
            nodes,
            active_node: active,
            failover_enabled: true,
        };
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 || self.nodes.is_empty() || self.nodes.len() > 64 {
            return Err("profile version must be 1 with 1..=64 nodes".into());
        }
        let mut names = HashSet::new();
        for n in &self.nodes {
            n.validate()?;
            if !names.insert(n.name().to_string()) {
                return Err(format!("duplicate node name: {}", n.name()));
            }
        }
        if let Some(ref active) = self.active_node {
            if !names.contains(active) {
                return Err(format!("active_node does not exist in nodes: {active}"));
            }
        }
        Ok(())
    }

    pub fn digest_v2(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"cm-core-profile-digest-v2\0");
        h.update(self.version.to_be_bytes());
        h.update([u8::from(self.failover_enabled)]);
        h.update((self.nodes.len() as u32).to_be_bytes());
        for node in &self.nodes {
            match node {
                CoreNodeConfig::Chain(chain) => {
                    let chain_digest = chain.digest_v2();
                    h.update(b"chain\0");
                    h.update((chain_digest.len() as u32).to_be_bytes());
                    h.update(chain_digest.as_bytes());
                }
                other => {
                    let mut bytes = serde_json::to_vec(other).unwrap_or_default();
                    h.update((bytes.len() as u32).to_be_bytes());
                    h.update(&bytes);
                    volatile_zeroize_vec(&mut bytes);
                }
            }
        }
        encode_hex_lower(&h.finalize())
    }

    /// Return a zero-secret summary snapshot safe for RPC responses & UI broadcasts.
    pub fn summary(&self) -> CoreProfileSummary {
        CoreProfileSummary {
            version: self.version,
            active_node: self.active_node.clone(),
            failover_enabled: self.failover_enabled,
            digest_v2: self.digest_v2(),
            nodes: self.nodes.iter().map(CoreNodeConfig::summary).collect(),
        }
    }

    pub fn selected_node(&self) -> Option<&CoreNodeConfig> {
        if let Some(ref name) = self.active_node {
            if let Some(found) = self.nodes.iter().find(|n| n.name() == name) {
                return Some(found);
            }
        }
        self.nodes.first()
    }
}

struct CoreManagerInner {
    profile: Option<CoreProfile>,
    active_driver: Option<Arc<dyn OutboundDriver>>,
    digest_v2: Option<String>,
    /// Set when `try_failover_next_in_memory` rotates `active_node` without
    /// hitting disk yet; cleared once persisted after verification succeeds.
    dirty_active_node: bool,
}

/// Manages the self-developed pure-Rust proxy core (`cm-core`) inside `cfc-gateway`.
pub struct CmCoreManager {
    profile_path: PathBuf,
    inner: RwLock<CoreManagerInner>,
}

impl fmt::Debug for CmCoreManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active = self.active_node_name();
        f.debug_struct("CmCoreManager")
            .field("profile_path", &self.profile_path)
            .field("active_node", &active)
            .finish()
    }
}

impl CmCoreManager {
    pub fn load_or_empty(support_dir: &Path) -> Self {
        let profile_path = support_dir.join("managed").join(CM_PROFILE_FILE);
        let loaded = load_core_profile(&profile_path);
        let (profile, active_driver, digest_v2) = match loaded {
            Some(p) => {
                let dig = p.digest_v2();
                let drv = p.selected_node().and_then(|n| n.build_driver().ok());
                (Some(p), drv, Some(dig))
            }
            None => (None, None, None),
        };
        Self {
            profile_path,
            inner: RwLock::new(CoreManagerInner {
                profile,
                active_driver,
                digest_v2,
                dirty_active_node: false,
            }),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .active_driver
            .is_some()
    }

    pub fn node_count(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .profile
            .as_ref()
            .map(|p| p.nodes.len())
            .unwrap_or(0)
    }

    pub fn has_node(&self, node_name: &str) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .profile
            .as_ref()
            .is_some_and(|p| p.nodes.iter().any(|n| n.name() == node_name))
    }

    pub fn active_driver(&self) -> Option<Arc<dyn OutboundDriver>> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .active_driver
            .clone()
    }

    pub fn active_node_name(&self) -> Option<String> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .active_driver
            .as_ref()
            .map(|d| d.active_node_name())
    }

    pub fn active_protocol(&self) -> Option<String> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .active_driver
            .as_ref()
            .map(|d| d.kind().to_string())
    }

    pub fn profile(&self) -> Option<CoreProfile> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .profile
            .clone()
    }

    pub fn digest_v2(&self) -> Option<String> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .digest_v2
            .clone()
    }

    /// Persist and hot-load a validated [`CoreProfile`].
    pub fn apply_profile(
        &self,
        profile: CoreProfile,
    ) -> Result<(String, Arc<dyn OutboundDriver>), String> {
        profile.validate()?;
        let selected = profile
            .selected_node()
            .ok_or_else(|| "profile contains no nodes".to_string())?;
        let driver = selected.build_driver().map_err(|e| e.to_string())?;
        let digest = profile.digest_v2();
        save_core_profile_atomic(&self.profile_path, &profile)?;

        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(ref prev) = guard.active_driver {
            prev.on_gate_revoked("profile_reloaded");
        }
        guard.profile = Some(profile);
        guard.active_driver = Some(Arc::clone(&driver));
        guard.digest_v2 = Some(digest.clone());
        guard.dirty_active_node = false;
        Ok((digest, driver))
    }

    /// Clear the entire `cm-core` profile from memory and remove `cm-profile.json`
    /// from disk (revoking the active driver immediately). Returns `Ok(true)` if a
    /// profile existed, `Ok(false)` if already empty.
    pub fn clear_profile(&self) -> Result<bool, String> {
        let prev_driver;
        let existed;
        {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            existed = guard.profile.is_some() || guard.active_driver.is_some();
            prev_driver = guard.active_driver.take();
            guard.profile = None;
            guard.digest_v2 = None;
            guard.dirty_active_node = false;
        }
        if let Some(drv) = prev_driver {
            drv.on_gate_revoked("profile_deleted");
        }
        match fs::symlink_metadata(&self.profile_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err("refusing to remove non-regular cm-profile.json".into());
                }
                fs::remove_file(&self.profile_path)
                    .map_err(|e| format!("remove cm-profile.json failed: {e}"))?;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(existed),
            Err(e) => Err(format!("lstat cm-profile.json failed: {e}")),
        }
    }

    /// Remove a single node by name from the profile. If it was the last node,
    /// clears the entire profile and returns `Ok(None)`.
    pub fn remove_node(
        &self,
        node_name: &str,
    ) -> Result<Option<(String, Arc<dyn OutboundDriver>)>, String> {
        let mut next_profile = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            guard
                .profile
                .clone()
                .ok_or_else(|| "尚未导入自研内核节点配置".to_string())?
        };
        let orig_len = next_profile.nodes.len();
        next_profile.nodes.retain(|n| n.name() != node_name);
        if next_profile.nodes.len() == orig_len {
            return Err(format!("节点不存在：{node_name}"));
        }
        if next_profile.nodes.is_empty() {
            self.clear_profile()?;
            return Ok(None);
        }
        if next_profile.active_node.as_deref() == Some(node_name) {
            next_profile.active_node = Some(next_profile.nodes[0].name().to_string());
        }
        let applied = self.apply_profile(next_profile)?;
        Ok(Some(applied))
    }

    /// Switch the active node by name and return the newly built driver.
    pub fn select_node(&self, node_name: &str) -> Result<Arc<dyn OutboundDriver>, String> {
        let (mut next_profile, driver) = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            let profile = guard
                .profile
                .as_ref()
                .ok_or_else(|| "尚未导入自研内核节点配置".to_string())?;
            let node = profile
                .nodes
                .iter()
                .find(|n| n.name() == node_name)
                .ok_or_else(|| format!("节点不存在：{node_name}"))?;
            let driver = node.build_driver().map_err(|e| e.to_string())?;
            (profile.clone(), driver)
        };
        next_profile.active_node = Some(node_name.to_string());
        save_core_profile_atomic(&self.profile_path, &next_profile)?;

        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(ref prev) = guard.active_driver {
            prev.on_gate_revoked("node_switched");
        }
        guard.profile = Some(next_profile);
        guard.active_driver = Some(Arc::clone(&driver));
        guard.dirty_active_node = false;
        Ok(driver)
    }

    /// Build a driver for probing any configured node by name without switching active traffic.
    pub fn driver_for_node(&self, node_name: &str) -> Result<Arc<dyn OutboundDriver>, String> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(ref active) = guard.active_driver {
            if active.active_node_name() == node_name {
                return Ok(Arc::clone(active));
            }
        }
        let profile = guard
            .profile
            .as_ref()
            .ok_or_else(|| "尚未导入自研内核节点配置".to_string())?;
        let node = profile
            .nodes
            .iter()
            .find(|n| n.name() == node_name)
            .ok_or_else(|| format!("节点不存在：{node_name}"))?;
        node.build_driver().map_err(|e| e.to_string())
    }

    /// Returns whether automatic multi-node failover is enabled and >= 2 nodes exist.
    pub fn can_failover(&self) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .profile
            .as_ref()
            .is_some_and(|p| p.failover_enabled && p.nodes.len() > 1)
    }

    /// Rotate to the next configured backup node IN MEMORY ONLY (zero disk
    /// `fsync` on unverified hops!). Call [`Self::persist_if_dirty`] once the
    /// rotated node passes 5-check VPN verification.
    pub fn try_failover_next_in_memory(
        &self,
        reason: &str,
    ) -> Option<(String, Arc<dyn OutboundDriver>)> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let profile = guard.profile.as_mut()?;
        if !profile.failover_enabled || profile.nodes.len() < 2 {
            return None;
        }
        let cur_idx = profile
            .active_node
            .as_deref()
            .and_then(|cur| profile.nodes.iter().position(|n| n.name() == cur))
            .unwrap_or(0);
        let next_idx = (cur_idx + 1) % profile.nodes.len();
        let next_node = &profile.nodes[next_idx];
        let next_name = next_node.name().to_string();
        let next_driver = next_node.build_driver().ok()?;
        profile.active_node = Some(next_name.clone());
        guard.dirty_active_node = true;
        if let Some(ref prev) = guard.active_driver {
            prev.on_gate_revoked(reason);
        }
        guard.active_driver = Some(Arc::clone(&next_driver));
        Some((next_name, next_driver))
    }

    /// Persist the active node to `cm-profile.json` if a failover hop changed
    /// `active_node` in memory and the node is now verified (call from `spawn_blocking`).
    pub fn persist_if_dirty(&self) -> Result<bool, String> {
        let profile_to_save = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if !guard.dirty_active_node {
                return Ok(false);
            }
            guard.profile.clone()
        };
        if let Some(prof) = profile_to_save {
            save_core_profile_atomic(&self.profile_path, &prof)?;
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            if guard
                .profile
                .as_ref()
                .is_some_and(|cur| cur.active_node == prof.active_node)
            {
                guard.dirty_active_node = false;
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Rotate to the next configured backup node and persist immediately.
    pub fn try_failover_next(&self, reason: &str) -> Option<(String, Arc<dyn OutboundDriver>)> {
        let res = self.try_failover_next_in_memory(reason)?;
        let _ = self.persist_if_dirty();
        Some(res)
    }

    /// Return a zero-secret summary snapshot of the loaded profile (safe for RPC / UI).
    pub fn profile_summary(&self) -> Option<CoreProfileSummary> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .profile
            .as_ref()
            .map(CoreProfile::summary)
    }

    /// Parse raw import text (`cm://`, `trojan://`, `socks5://`, `socks5s://`,
    /// `http://`, `https://`, `CmProfile` JSON, `CoreProfile` JSON, or
    /// `ChainRouteConfig` JSON), persist atomically (`0o600`), and hot-load.
    pub fn import_text(
        &self,
        text: &str,
    ) -> Result<(String, Arc<dyn OutboundDriver>), String> {
        let profile = CoreProfile::parse_import_text(text)?;
        self.apply_profile(profile)
    }

    /// Probe RTT + exit egress IP/country for any configured node or chain by name
    /// without disturbing active traffic.
    pub async fn probe_node_rtt(
        &self,
        node_name: &str,
        timeout: Duration,
    ) -> Result<OutboundProbeResult, OutboundError> {
        let driver = self
            .driver_for_node(node_name)
            .map_err(OutboundError::InvalidConfig)?;
        driver.probe_rtt(timeout).await
    }
}

fn load_core_profile(path: &Path) -> Option<CoreProfile> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.size() > 512 * 1024 {
        return None;
    }
    let mut text = String::new();
    let read_ok = file.take(512 * 1024).read_to_string(&mut text).is_ok();
    let parsed: Option<CoreProfile> = if read_ok {
        serde_json::from_str(&text).ok()
    } else {
        None
    };
    crate::layer2::volatile_zeroize_string(&mut text);
    let parsed = parsed?;
    parsed.validate().ok()?;
    Some(parsed)
}

fn save_core_profile_atomic(path: &Path, profile: &CoreProfile) -> Result<(), String> {
    let mut data =
        serde_json::to_vec_pretty(profile).map_err(|e| format!("serialize profile: {e}"))?;
    let parent = path
        .parent()
        .ok_or_else(|| "cm-profile path has no parent".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("mkdir managed dir failed: {e}"))?;
    let _ = fs::set_permissions(parent, Permissions::from_mode(0o700));
    let seq = CM_PROFILE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{CM_PROFILE_FILE}.tmp.{}.{}.{}",
        std::process::id(),
        unix_now_ms(),
        seq
    ));
    let mut f = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
    {
        Ok(f) => f,
        Err(e) => {
            volatile_zeroize_vec(&mut data);
            return Err(format!("open temp cm-profile failed: {e}"));
        }
    };
    let write_res = std::io::Write::write_all(&mut f, &data)
        .and_then(|_| f.sync_all())
        .and_then(|_| fs::set_permissions(&tmp, Permissions::from_mode(0o600)));
    volatile_zeroize_vec(&mut data);
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write cm-profile failed: {e}"));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename cm-profile failed: {e}"));
    }
    Ok(())
}

/// Convert `gateway-rs`'s `layer2::TargetAddr` into `cm-proto`'s `ValidatedTarget`.
pub fn to_proto_validated_target(
    target: &crate::layer2::TargetAddr,
    allow_loopback: bool,
) -> Result<ValidatedTarget, OutboundError> {
    let host_str = match &target.host {
        crate::layer2::TargetHost::Ipv4(ip) => ip.to_string(),
        crate::layer2::TargetHost::Ipv6(ip) => ip.to_string(),
        crate::layer2::TargetHost::Domain(d) => d.clone(),
    };
    validate_target_with_opts(&host_str, target.port, allow_loopback)
        .map_err(|e| OutboundError::TargetRejected(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_proto::cert::generate_ed25519_cert;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn parse_cm_and_trojan_uris_utf8_safety_and_host_kind() {
        let airlock_uri = format!(
            "airlock://mac02:{}@198.51.100.11:443?sni=edge.example.com&spki={}&prefix=cmsec_12345678#Seoul",
            "c".repeat(64),
            "d".repeat(64)
        );
        let airlock_prof = CoreProfile::parse_import_text(&airlock_uri).unwrap();
        assert_eq!(airlock_prof.nodes.len(), 1);
        assert_eq!(airlock_prof.nodes[0].name(), "Seoul");

        let cm_uri = format!(
            "cm://mac01:{}@198.51.100.10:443?sni=tunnel.example.com&spki={}&prefix=cmsec_abcdef12#Tokyo",
            "a".repeat(64),
            "b".repeat(64)
        );
        let trojan_uri = "trojan://secretpass@198.51.100.20:443?sni=trojan.example.com#Osaka";
        let combined = format!("{cm_uri}\n{trojan_uri}\n");
        let prof = CoreProfile::parse_import_text(&combined).unwrap();
        assert_eq!(prof.nodes.len(), 2);
        assert_eq!(prof.nodes[0].name(), "Tokyo");
        assert_eq!(prof.nodes[0].protocol_label(), "cm-tunnel-v1");
        assert_eq!(prof.nodes[0].host_kind(), "ip");
        assert_eq!(prof.nodes[1].name(), "Osaka");
        assert_eq!(prof.nodes[1].protocol_label(), "trojan-tls");
        assert_eq!(prof.nodes[1].host_kind(), "ip");
        assert_eq!(prof.digest_v2().len(), 64);

        // Multi-byte Chinese UTF-8 > 32 bytes MUST NOT panic and MUST NOT echo secrets!
        let chinese_err =
            CoreProfile::parse_import_text("这是一个超过三十二字节的中文非法导入链接测试内容").unwrap_err();
        assert!(!chinese_err.is_empty());
        let vless_err =
            CoreProfile::parse_import_text("vless://super-secret-uuid-12345@1.2.3.4:443#Node")
                .unwrap_err();
        assert!(!vless_err.contains("super-secret-uuid"));

        let unsupported_err =
            CoreProfile::parse_import_text("ssr://super-secret-pass-12345@1.2.3.4:8388#Node")
                .unwrap_err();
        assert!(!unsupported_err.contains("super-secret-pass"));
        assert!(unsupported_err.contains("ssr://"));
    }

    #[test]
    fn socks5_tls_validation_rejects_bad_sni_spki_and_credential_lengths() {
        assert!(Socks5TlsNodeConfig {
            name: "s5".into(),
            server: "198.51.100.1".into(),
            port: 443,
            sni: "".into(),
            username: None,
            password: None,
            spki_sha256: None,
        }
        .validate()
        .is_err());

        assert!(Socks5TlsNodeConfig {
            name: "s5".into(),
            server: "198.51.100.1".into(),
            port: 443,
            sni: "s5.example.com".into(),
            username: Some("user".into()),
            password: None,
            spki_sha256: None,
        }
        .validate()
        .is_err());

        assert!(Socks5TlsNodeConfig {
            name: "s5".into(),
            server: "198.51.100.1".into(),
            port: 443,
            sni: "s5.example.com".into(),
            username: Some("a".repeat(256)),
            password: Some("pass".into()),
            spki_sha256: None,
        }
        .validate()
        .is_err());

        assert!(Socks5TlsNodeConfig {
            name: "s5".into(),
            server: "198.51.100.1".into(),
            port: 443,
            sni: "s5.example.com".into(),
            username: Some("user".into()),
            password: Some("pass".into()),
            spki_sha256: Some("deadbeef".into()),
        }
        .validate()
        .is_err());
    }

    #[tokio::test]
    async fn trojan_tls_driver_sends_exact_sha224_streams_and_runs_in_tunnel_https_probes() {
        let cert = generate_ed25519_cert("trojan.local", &["trojan.local"], &[], true).unwrap();
        let server_certs = parse_certs_pem(cert.cert_pem.as_bytes()).unwrap();
        let server_key = parse_private_key_pem(cert.key_pem.expose()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_certs, server_key)
            .unwrap();
        let trojan_acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        // Mock in-tunnel HTTPS server serving both DoH JSON and `/cdn-cgi/trace`.
        let inner_cert = generate_ed25519_cert(
            "probe.example.com",
            &["probe.example.com"],
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            true,
        )
        .unwrap();
        let inner_certs = parse_certs_pem(inner_cert.cert_pem.as_bytes()).unwrap();
        let inner_key = parse_private_key_pem(inner_cert.key_pem.expose()).unwrap();
        let inner_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(inner_certs, inner_key)
            .unwrap();
        let inner_acceptor = TlsAcceptor::from(Arc::new(inner_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let expected_hash = encode_hex_lower(&Sha224::digest(b"my-trojan-secret"));
        let server_task = tokio::spawn(async move {
            for idx in 0..3 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = trojan_acceptor.accept(tcp).await.unwrap();
                let mut buf = vec![0u8; 512];
                let n = tls.read(&mut buf).await.unwrap();
                let received = &buf[..n];
                assert!(received.starts_with(expected_hash.as_bytes()));
                assert_eq!(&received[56..58], b"\r\n");
                assert_eq!(received[58], 0x01); // CONNECT
                let atyp = received[59];
                let payload_start = match atyp {
                    0x03 => 60 + 1 + (received[60] as usize) + 2 + 2,
                    0x01 => 60 + 4 + 2 + 2,
                    _ => panic!("unexpected atyp {atyp}"),
                };
                if idx == 0 {
                    // Raw echo test
                    if payload_start < n {
                        tls.write_all(&received[payload_start..]).await.unwrap();
                    } else {
                        let mut msg = [0u8; 64];
                        let m = tls.read(&mut msg).await.unwrap();
                        tls.write_all(&msg[..m]).await.unwrap();
                    }
                    tls.flush().await.unwrap();
                } else {
                    // In-tunnel HTTPS probe test: bridge the remaining Trojan stream into inner TLS!
                    let (mut a, b) = tokio::io::duplex(16 * 1024);
                    let leftover = received[payload_start..].to_vec();
                    let inner_acc = inner_acceptor.clone();
                    let inner_srv = tokio::spawn(async move {
                        let mut inner_tls = inner_acc.accept(b).await.unwrap();
                        let mut req_buf = vec![0u8; 2048];
                        let rn = inner_tls.read(&mut req_buf).await.unwrap();
                        let req_str = String::from_utf8_lossy(&req_buf[..rn]);
                        let resp = if req_str.starts_with("GET /resolve?") {
                            let body = r#"{"Status":0,"Answer":[{"name":"api.anthropic.com","type":1,"data":"160.79.104.10"}]}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        } else {
                            let body = "fl=1\nip=198.51.100.77\nloc=JP\n";
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        };
                        inner_tls.write_all(resp.as_bytes()).await.unwrap();
                        inner_tls.shutdown().await.unwrap();
                    });
                    if !leftover.is_empty() {
                        a.write_all(&leftover).await.unwrap();
                    }
                    let _ = tokio::io::copy_bidirectional(&mut tls, &mut a).await;
                    let _ = inner_srv.await;
                }
            }
        });

        let drv = TrojanTlsDriver::new(TrojanNodeConfig {
            name: "trojan-test".into(),
            server: "127.0.0.1".into(),
            port,
            sni: "trojan.local".into(),
            password: "my-trojan-secret".into(),
            ws_path: None,
            ws_host: None,
            grpc_service_name: None,
            spki_sha256: Some(cert.spki_sha256_hex),
        })
        .unwrap()
        .with_probe_endpoints(TunnelProbeEndpoints {
            doh_endpoints: vec![(
                "probe.example.com".into(),
                443,
                "/resolve?name={host}&type=A".into(),
            )],
            egress_endpoints: vec![("probe.example.com".into(), 443, "/cdn-cgi/trace".into())],
            test_spki_pin: Some(inner_cert.spki_sha256_hex),
            allow_loopback_target: false,
        });

        let target = validate_target_with_opts("api.anthropic.com", 443, false).unwrap();
        let mut stream = drv.dial_tcp(target, Duration::from_secs(3)).await.unwrap();
        stream.write_all(b"hello-trojan").await.unwrap();
        stream.flush().await.unwrap();
        let mut echo = [0u8; 12];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello-trojan");
        drop(stream);

        // Real in-tunnel HTTPS DoH probe returns actual global IP (NOT fake "remote-resolved"!)
        let dns = drv
            .probe_remote_dns("api.anthropic.com", Duration::from_secs(3))
            .await
            .unwrap();
        assert!(dns.ok);
        assert_eq!(dns.ips, vec!["160.79.104.10"]);

        // Real in-tunnel HTTPS egress probe returns verified (egress_ip, egress_cc)!
        let rtt = drv.probe_rtt(Duration::from_secs(3)).await.unwrap();
        assert_eq!(rtt.egress_ip.as_deref(), Some("198.51.100.77"));
        assert_eq!(rtt.egress_cc.as_deref(), Some("JP"));

        server_task.await.unwrap();
    }

    // -----------------------------------------------------------------------
    // Loopback mock helpers for SOCKS5, HTTP CONNECT, Echo, and Inner HTTPS
    // -----------------------------------------------------------------------

    #[derive(Debug, Clone)]
    struct RecordedDial {
        atyp: u8,
        target: String,
    }

    async fn spawn_echo_server() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    async fn spawn_inner_https_probe_server(
        egress_ip: &'static str,
        egress_cc: &'static str,
    ) -> (std::net::SocketAddr, String) {
        let cert = generate_ed25519_cert(
            "probe.example.com",
            &["probe.example.com"],
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            true,
        )
        .unwrap();
        let certs = parse_certs_pem(cert.cert_pem.as_bytes()).unwrap();
        let key = parse_private_key_pem(cert.key_pem.expose()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let spki = cert.spki_sha256_hex.clone();

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut req_buf = vec![0u8; 2048];
                    let Ok(rn) = tls.read(&mut req_buf).await else {
                        return;
                    };
                    let req_str = String::from_utf8_lossy(&req_buf[..rn]);
                    let resp = if req_str.starts_with("GET /resolve?") {
                        let body = r#"{"Status":0,"Answer":[{"name":"api.anthropic.com","type":1,"data":"160.79.104.22"}]}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        let body = format!("fl=1\nip={egress_ip}\nloc={egress_cc}\n");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        (addr, spki)
    }

    async fn spawn_mock_socks5_server(
        expected_auth: Option<(String, String)>,
        route_domain_to: std::net::SocketAddr,
        route_probe_to: Option<std::net::SocketAddr>,
    ) -> (std::net::SocketAddr, Arc<StdMutex<Vec<RecordedDial>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(StdMutex::new(Vec::new()));
        let rec_clone = Arc::clone(&recorded);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let auth = expected_auth.clone();
                let rec = Arc::clone(&rec_clone);
                tokio::spawn(async move {
                    let mut hdr = [0u8; 2];
                    if sock.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                        return;
                    }
                    let mut methods = vec![0u8; hdr[1] as usize];
                    if sock.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if let Some((exp_u, exp_p)) = auth {
                        if !methods.contains(&0x02) {
                            let _ = sock.write_all(&[0x05, 0xFF]).await;
                            return;
                        }
                        if sock.write_all(&[0x05, 0x02]).await.is_err() {
                            return;
                        }
                        let mut av = [0u8; 2];
                        if sock.read_exact(&mut av).await.is_err() || av[0] != 0x01 {
                            return;
                        }
                        let mut ub = vec![0u8; av[1] as usize];
                        if sock.read_exact(&mut ub).await.is_err() {
                            return;
                        }
                        let mut plen = [0u8; 1];
                        if sock.read_exact(&mut plen).await.is_err() {
                            return;
                        }
                        let mut pb = vec![0u8; plen[0] as usize];
                        if sock.read_exact(&mut pb).await.is_err() {
                            return;
                        }
                        if ub != exp_u.as_bytes() || pb != exp_p.as_bytes() {
                            let _ = sock.write_all(&[0x01, 0x01]).await;
                            return;
                        }
                        if sock.write_all(&[0x01, 0x00]).await.is_err() {
                            return;
                        }
                    } else {
                        if !methods.contains(&0x00) {
                            let _ = sock.write_all(&[0x05, 0xFF]).await;
                            return;
                        }
                        if sock.write_all(&[0x05, 0x00]).await.is_err() {
                            return;
                        }
                    }

                    let mut req = [0u8; 4];
                    if sock.read_exact(&mut req).await.is_err() || req[0] != 0x05 || req[1] != 0x01 {
                        return;
                    }
                    let atyp = req[3];
                    let host = match atyp {
                        0x01 => {
                            let mut ip = [0u8; 4];
                            if sock.read_exact(&mut ip).await.is_err() {
                                return;
                            }
                            std::net::Ipv4Addr::from(ip).to_string()
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            if sock.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut dom = vec![0u8; len[0] as usize];
                            if sock.read_exact(&mut dom).await.is_err() {
                                return;
                            }
                            String::from_utf8_lossy(&dom).into_owned()
                        }
                        0x04 => {
                            let mut ip = [0u8; 16];
                            if sock.read_exact(&mut ip).await.is_err() {
                                return;
                            }
                            std::net::Ipv6Addr::from(ip).to_string()
                        }
                        _ => return,
                    };
                    let mut pbuf = [0u8; 2];
                    if sock.read_exact(&mut pbuf).await.is_err() {
                        return;
                    }
                    let port = u16::from_be_bytes(pbuf);
                    let target_str = format!("{host}:{port}");
                    if let Ok(mut guard) = rec.lock() {
                        guard.push(RecordedDial {
                            atyp,
                            target: target_str.clone(),
                        });
                    }

                    // Route loopback IP directly (enables 3-hop chaining), probe domain to probe mock,
                    // other domains to target echo server.
                    let connect_addr = if host == "127.0.0.1" {
                        std::net::SocketAddr::new(
                            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                            port,
                        )
                    } else if host == "probe.example.com" {
                        route_probe_to.unwrap_or(route_domain_to)
                    } else {
                        route_domain_to
                    };

                    let Ok(mut upstream) = TcpStream::connect(connect_addr).await else {
                        let _ = sock.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                        return;
                    };
                    if sock
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
                });
            }
        });
        (addr, recorded)
    }

    async fn spawn_mock_http_connect_server(
        expected_auth: Option<(String, String)>,
        route_domain_to: std::net::SocketAddr,
        route_probe_to: Option<std::net::SocketAddr>,
        tls_acceptor: Option<TlsAcceptor>,
    ) -> (std::net::SocketAddr, Arc<StdMutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(StdMutex::new(Vec::new()));
        let rec_clone = Arc::clone(&recorded);

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let auth = expected_auth.clone();
                let rec = Arc::clone(&rec_clone);
                let acc = tls_acceptor.clone();
                tokio::spawn(async move {
                    if let Some(acc) = acc {
                        let Ok(tls) = acc.accept(tcp).await else {
                            return;
                        };
                        handle_mock_http_connect_stream(
                            tls,
                            auth,
                            route_domain_to,
                            route_probe_to,
                            rec,
                        )
                        .await;
                    } else {
                        handle_mock_http_connect_stream(
                            tcp,
                            auth,
                            route_domain_to,
                            route_probe_to,
                            rec,
                        )
                        .await;
                    }
                });
            }
        });
        (addr, recorded)
    }

    async fn handle_mock_http_connect_stream<S: AsyncRead + AsyncWrite + Unpin>(
        mut stream: S,
        expected_auth: Option<(String, String)>,
        route_domain_to: std::net::SocketAddr,
        route_probe_to: Option<std::net::SocketAddr>,
        recorded: Arc<StdMutex<Vec<String>>>,
    ) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let hdr_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let Ok(n) = stream.read(&mut tmp).await else {
                return;
            };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let req_str = String::from_utf8_lossy(&buf[..hdr_end]);
        let mut lines = req_str.split("\r\n");
        let first_line = lines.next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target_auth = parts.next().unwrap_or("").to_string();
        if method != "CONNECT" {
            let _ = stream
                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                .await;
            return;
        }
        if let Some((u, p)) = expected_auth {
            let expected_b64 = base64::engine::general_purpose::STANDARD
                .encode(format!("{u}:{p}").as_bytes());
            let expected_hdr = format!("Basic {expected_b64}");
            let mut authed = false;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("proxy-authorization") && v.trim() == expected_hdr {
                        authed = true;
                        break;
                    }
                }
            }
            if !authed {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"SUPER-SECRET-REALM-LEAK-TEST\"\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
                return;
            }
        }
        if let Ok(mut guard) = recorded.lock() {
            guard.push(target_auth.clone());
        }
        let host = target_auth
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(&target_auth);
        let port = target_auth
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .unwrap_or(443);
        let connect_addr = if host == "127.0.0.1" {
            std::net::SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port)
        } else if host == "probe.example.com" {
            route_probe_to.unwrap_or(route_domain_to)
        } else {
            route_domain_to
        };
        let Ok(mut upstream) = TcpStream::connect(connect_addr).await else {
            let _ = stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return;
        };
        if stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        if buf.len() > hdr_end {
            let _ = upstream.write_all(&buf[hdr_end..]).await;
        }
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    }

    #[tokio::test]
    async fn socks5_plain_driver_auth_noauth_bad_auth_timeout_atyp03_and_probes() {
        let echo_addr = spawn_echo_server().await;
        let (probe_addr, probe_spki) =
            spawn_inner_https_probe_server("203.0.113.45", "US").await;

        // 1. Plain SOCKS5 without auth + mandatory ATYP=0x03 domain verification.
        let (s5_noauth_addr, rec_noauth) =
            spawn_mock_socks5_server(None, echo_addr, Some(probe_addr)).await;
        let drv_noauth = Socks5PlainDriver::new(Socks5NodeConfig {
            name: "res-noauth".into(),
            server: "127.0.0.1".into(),
            port: s5_noauth_addr.port(),
            tls: false,
            sni: None,
            spki_sha256: None,
            username: None,
            password: None,
            remote_dns: true,
        })
        .unwrap()
        .with_probe_endpoints(TunnelProbeEndpoints {
            doh_endpoints: vec![(
                "probe.example.com".into(),
                443,
                "/resolve?name={host}&type=A".into(),
            )],
            egress_endpoints: vec![("probe.example.com".into(), 443, "/cdn-cgi/trace".into())],
            test_spki_pin: Some(probe_spki.clone()),
            allow_loopback_target: false,
        });

        let target = validate_target_with_opts("api.anthropic.com", 443, false).unwrap();
        let mut s = drv_noauth
            .dial_tcp(target.clone(), Duration::from_secs(3))
            .await
            .unwrap();
        s.write_all(b"socks5-noauth-ping").await.unwrap();
        let mut buf = [0u8; 18];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"socks5-noauth-ping");
        drop(s);

        let seen = rec_noauth.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].atyp, 0x03, "domain targets MUST use ATYP=0x03");
        assert_eq!(seen[0].target, "api.anthropic.com:443");

        // Real in-tunnel HTTPS DoH + egress probes.
        let dns = drv_noauth
            .probe_remote_dns("api.anthropic.com", Duration::from_secs(3))
            .await
            .unwrap();
        assert!(dns.ok);
        assert_eq!(dns.ips, vec!["160.79.104.22"]);
        let probe = drv_noauth.probe_rtt(Duration::from_secs(3)).await.unwrap();
        assert_eq!(probe.egress_ip.as_deref(), Some("203.0.113.45"));
        assert_eq!(probe.egress_cc.as_deref(), Some("US"));

        // 2. Plain SOCKS5 with RFC 1929 auth + redacted Debug.
        let (s5_auth_addr, rec_auth) = spawn_mock_socks5_server(
            Some(("resuser".into(), "super-secret-s5-pass".into())),
            echo_addr,
            None,
        )
        .await;
        let drv_auth = Socks5PlainDriver::new(Socks5NodeConfig {
            name: "res-auth".into(),
            server: "127.0.0.1".into(),
            port: s5_auth_addr.port(),
            tls: false,
            sni: None,
            spki_sha256: None,
            username: Some("resuser".into()),
            password: Some("super-secret-s5-pass".into()),
            remote_dns: true,
        })
        .unwrap();
        let dbg = format!("{drv_auth:?}");
        assert!(!dbg.contains("super-secret-s5-pass"));
        assert!(!dbg.contains("resuser"));

        let mut s2 = drv_auth
            .dial_tcp(target.clone(), Duration::from_secs(3))
            .await
            .unwrap();
        s2.write_all(b"socks5-auth-ok").await.unwrap();
        let mut buf2 = [0u8; 14];
        s2.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"socks5-auth-ok");
        drop(s2);
        assert_eq!(rec_auth.lock().unwrap()[0].atyp, 0x03);

        // 3. Bad auth MUST fail closed with AuthRejected.
        let drv_bad = Socks5PlainDriver::new(Socks5NodeConfig {
            name: "res-bad".into(),
            server: "127.0.0.1".into(),
            port: s5_auth_addr.port(),
            tls: false,
            sni: None,
            spki_sha256: None,
            username: Some("resuser".into()),
            password: Some("wrong-password".into()),
            remote_dns: true,
        })
        .unwrap();
        let err = drv_bad
            .dial_tcp(target.clone(), Duration::from_secs(3))
            .await
            .err()
            .expect("bad auth must fail");
        assert!(matches!(err, OutboundError::AuthRejected(_)), "got {err:?}");

        // 4. Stalled server MUST fail closed with Timeout under single deadline.
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall_listener.local_addr().unwrap().port();
        let _stall_task = tokio::spawn(async move {
            if let Ok((_sock, _)) = stall_listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let drv_timeout = Socks5PlainDriver::new(Socks5NodeConfig {
            name: "res-stall".into(),
            server: "127.0.0.1".into(),
            port: stall_port,
            tls: false,
            sni: None,
            spki_sha256: None,
            username: None,
            password: None,
            remote_dns: true,
        })
        .unwrap();
        let err = drv_timeout
            .dial_tcp(target, Duration::from_millis(120))
            .await
            .err()
            .expect("stalled handshake must time out");
        assert!(matches!(err, OutboundError::Timeout(_)), "got {err:?}");

        // 5. Rejects tls=true cleanly.
        assert!(Socks5PlainDriver::new(Socks5NodeConfig {
            name: "bad-tls".into(),
            server: "127.0.0.1".into(),
            port: 443,
            tls: true,
            sni: Some("s5.example.com".into()),
            spki_sha256: None,
            username: None,
            password: None,
            remote_dns: true,
        })
        .is_err());
    }

    #[tokio::test]
    async fn http_connect_driver_auth_noauth_tls_crlf_407_bad_status_and_probes() {
        let echo_addr = spawn_echo_server().await;
        let (probe_addr, probe_spki) =
            spawn_inner_https_probe_server("203.0.113.55", "GB").await;

        // 1. Plain HTTP CONNECT without auth.
        let (http_noauth_addr, rec_noauth) =
            spawn_mock_http_connect_server(None, echo_addr, Some(probe_addr), None).await;
        let drv_noauth = HttpConnectDriver::new(HttpProxyNodeConfig {
            name: "http-noauth".into(),
            server: "127.0.0.1".into(),
            port: http_noauth_addr.port(),
            tls: false,
            sni: None,
            spki_sha256: None,
            username: None,
            password: None,
        })
        .unwrap()
        .with_probe_endpoints(TunnelProbeEndpoints {
            doh_endpoints: vec![(
                "probe.example.com".into(),
                443,
                "/resolve?name={host}&type=A".into(),
            )],
            egress_endpoints: vec![("probe.example.com".into(), 443, "/cdn-cgi/trace".into())],
            test_spki_pin: Some(probe_spki.clone()),
            allow_loopback_target: false,
        });

        let target = validate_target_with_opts("api.anthropic.com", 443, false).unwrap();
        let mut s = drv_noauth
            .dial_tcp(target.clone(), Duration::from_secs(3))
            .await
            .unwrap();
        s.write_all(b"http-connect-ok").await.unwrap();
        let mut buf = [0u8; 15];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"http-connect-ok");
        drop(s);
        assert_eq!(rec_noauth.lock().unwrap()[0], "api.anthropic.com:443");

        // Real in-tunnel HTTPS DoH + egress probes.
        let dns = drv_noauth
            .probe_remote_dns("api.anthropic.com", Duration::from_secs(3))
            .await
            .unwrap();
        assert!(dns.ok);
        assert_eq!(dns.ips, vec!["160.79.104.22"]);
        let probe = drv_noauth.probe_rtt(Duration::from_secs(3)).await.unwrap();
        assert_eq!(probe.egress_ip.as_deref(), Some("203.0.113.55"));
        assert_eq!(probe.egress_cc.as_deref(), Some("GB"));

        // 2. HTTPS CONNECT with Basic Auth + SPKI pin + redacted Debug.
        let proxy_cert = generate_ed25519_cert(
            "proxy.local",
            &["proxy.local"],
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            true,
        )
        .unwrap();
        let p_certs = parse_certs_pem(proxy_cert.cert_pem.as_bytes()).unwrap();
        let p_key = parse_private_key_pem(proxy_cert.key_pem.expose()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let p_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(p_certs, p_key)
            .unwrap();
        let (https_auth_addr, _) = spawn_mock_http_connect_server(
            Some(("alice".into(), "http-secret-999".into())),
            echo_addr,
            None,
            Some(TlsAcceptor::from(Arc::new(p_cfg))),
        )
        .await;

        let drv_https = HttpConnectDriver::new(HttpProxyNodeConfig {
            name: "https-auth".into(),
            server: "127.0.0.1".into(),
            port: https_auth_addr.port(),
            tls: true,
            sni: Some("proxy.local".into()),
            spki_sha256: Some(proxy_cert.spki_sha256_hex.clone()),
            username: Some("alice".into()),
            password: Some("http-secret-999".into()),
        })
        .unwrap();
        assert_eq!(drv_https.kind(), "https-connect");
        let dbg = format!("{drv_https:?}");
        assert!(!dbg.contains("http-secret-999"));
        assert!(!dbg.contains("alice"));

        let mut s_tls = drv_https
            .dial_tcp(target.clone(), Duration::from_secs(3))
            .await
            .unwrap();
        s_tls.write_all(b"https-basic-auth").await.unwrap();
        let mut buf_tls = [0u8; 16];
        s_tls.read_exact(&mut buf_tls).await.unwrap();
        assert_eq!(&buf_tls, b"https-basic-auth");
        drop(s_tls);

        // 3. HTTP 407 MUST fail closed with AuthRejected AND zero leak of Proxy-Authenticate!
        let drv_407 = HttpConnectDriver::new(HttpProxyNodeConfig {
            name: "https-407".into(),
            server: "127.0.0.1".into(),
            port: https_auth_addr.port(),
            tls: true,
            sni: Some("proxy.local".into()),
            spki_sha256: Some(proxy_cert.spki_sha256_hex),
            username: Some("alice".into()),
            password: Some("wrong-pw".into()),
        })
        .unwrap();
        let err_407 = drv_407
            .dial_tcp(target.clone(), Duration::from_secs(3))
            .await
            .err()
            .expect("407 must fail closed");
        assert!(
            matches!(err_407, OutboundError::AuthRejected(_)),
            "expected AuthRejected, got {err_407:?}"
        );
        let msg_407 = err_407.to_string();
        assert!(!msg_407.contains("SUPER-SECRET-REALM-LEAK-TEST"));
        assert!(!msg_407.contains("wrong-pw"));

        // 4. CRLF/CTL injection in http_connect_handshake MUST fail closed before sending any byte.
        let (mut client_dup, mut server_dup) = tokio::io::duplex(4096);
        let crlf_err = http_connect_handshake(
            &mut client_dup,
            &target,
            Some("user"),
            Some("bad\r\nX-Injected: evil"),
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(matches!(crlf_err, OutboundError::InvalidConfig(_)));
        drop(client_dup);
        let mut leaked = Vec::new();
        server_dup.read_to_end(&mut leaked).await.unwrap();
        assert!(leaked.is_empty(), "zero bytes may be sent on CRLF rejection");

        // 5. Bad HTTP status (500, bare LF, oversized >16 KiB) MUST fail closed.
        for bad_response in [
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 302 Found\r\nLocation: http://evil.example\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\nX-Bare-LF: 1\r\n\r\n".to_vec(),
            format!("HTTP/1.1 200 OK\r\nX-Huge: {}\r\n\r\n", "A".repeat(17 * 1024)).into_bytes(),
        ] {
            let (mut c, mut srv) = tokio::io::duplex(32 * 1024);
            let t_srv = tokio::spawn(async move {
                let mut req = [0u8; 512];
                let _ = srv.read(&mut req).await;
                let _ = srv.write_all(&bad_response).await;
            });
            let res = http_connect_handshake(
                &mut c,
                &target,
                None,
                None,
                tokio::time::Instant::now() + Duration::from_secs(2),
            )
            .await;
            assert!(res.is_err(), "expected bad HTTP response rejected");
            let _ = t_srv.await;
        }

        // 6. Coalesced early payload bytes after `200 Connection Established\r\n\r\n` are preserved.
        let (mut c, mut srv) = tokio::io::duplex(4096);
        let t_srv = tokio::spawn(async move {
            let mut req = [0u8; 512];
            let _ = srv.read(&mut req).await;
            srv.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nEARLY-BANNER")
                .await
                .unwrap();
        });
        let leftover = http_connect_handshake(
            &mut c,
            &target,
            None,
            None,
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(leftover, b"EARLY-BANNER");
        t_srv.await.unwrap();
    }

    async fn spawn_test_cm_server_hop0(
        egress_ip: &str,
        egress_country: &str,
    ) -> (cm_server::CmServerHandle, CmNodeConfig) {
        let server_cert = generate_ed25519_cert(
            "relay-hop0.local",
            &["relay-hop0.local"],
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            true,
        )
        .unwrap();
        let client_cert = generate_ed25519_cert("mac-chain", &[], &[], false).unwrap();
        let secret_prefix = "cm_chain_sec_01234567".to_string();
        let cfg = cm_server::ServerConfig {
            listen: "127.0.0.1:0".into(),
            node_id: "relay-hop0".into(),
            tls_cert_pem: server_cert.cert_pem.clone(),
            tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
            secret_prefix: secret_prefix.clone(),
            allowed_client_spki_sha256: vec![client_cert.spki_sha256_hex.clone()],
            psk_keys: vec![],
            decoy_html: cm_server::DEFAULT_DECOY_HTML.into(),
            decoy_dir: None,
            egress_ip: Some(egress_ip.into()),
            egress_country: Some(egress_country.into()),
            egress_asn: Some("AS64512".into()),
            max_streams_per_conn: 64,
            dial_timeout_ms: 5_000,
            allow_loopback_egress_for_tests: true,
            test_target_override: None,
        };
        let srv = cm_server::start_server(cfg).await.unwrap();
        let node = CmNodeConfig {
            name: "Relay-JP".into(),
            server: "127.0.0.1".into(),
            port: srv.local_addr().port(),
            sni: "relay-hop0.local".into(),
            spki_sha256: server_cert.spki_sha256_hex,
            secret_prefix,
            require_webpki: false,
            transport: cm_proto::uri::CmTransport::H2,
            auth: CmAuthConfig::Mtls {
                client_cert_pem: client_cert.cert_pem,
                client_key_pem: String::from_utf8(client_cert.key_pem.expose().to_vec()).unwrap(),
            },
        };
        (srv, node)
    }

    #[tokio::test]
    async fn chained_2hop_cm_tunnel_to_socks5_and_http_connect_plus_3hop_and_nested_cm_rejection() {
        let echo_addr = spawn_echo_server().await;
        let (probe_addr, probe_spki) =
            spawn_inner_https_probe_server("203.0.113.88", "US").await;
        let (cm_srv, hop0_cm) = spawn_test_cm_server_hop0("198.51.100.10", "JP").await;

        // Hop 1A: Authenticated SOCKS5 residential exit
        let (s5_addr, s5_rec) = spawn_mock_socks5_server(
            Some(("res_s5".into(), "res_s5_secret".into())),
            echo_addr,
            Some(probe_addr),
        )
        .await;
        let hop1_s5 = Socks5NodeConfig {
            name: "US-Res-S5".into(),
            server: "127.0.0.1".into(),
            port: s5_addr.port(),
            tls: false,
            sni: None,
            spki_sha256: None,
            username: Some("res_s5".into()),
            password: Some("res_s5_secret".into()),
            remote_dns: true,
        };

        // Hop 1B: Authenticated HTTP CONNECT residential exit
        let (http_addr, http_rec) = spawn_mock_http_connect_server(
            Some(("res_http".into(), "res_http_secret".into())),
            echo_addr,
            Some(probe_addr),
            None,
        )
        .await;
        let hop1_http = HttpProxyNodeConfig {
            name: "US-Res-HTTP".into(),
            server: "127.0.0.1".into(),
            port: http_addr.port(),
            tls: false,
            sni: None,
            spki_sha256: None,
            username: Some("res_http".into()),
            password: Some("res_http_secret".into()),
        };

        let probe_eps = TunnelProbeEndpoints {
            doh_endpoints: vec![(
                "probe.example.com".into(),
                443,
                "/resolve?name={host}&type=A".into(),
            )],
            egress_endpoints: vec![("probe.example.com".into(), 443, "/cdn-cgi/trace".into())],
            test_spki_pin: Some(probe_spki.clone()),
            allow_loopback_target: false,
        };

        // A. 2-hop: CmTunnel -> SOCKS5(auth)
        let route_s5 = ChainRouteConfig {
            id: "chain-cm-s5".into(),
            name: "JP-Relay -> US-S5".into(),
            hops: vec![
                ChainHopConfig::CmTunnel(hop0_cm.clone()),
                ChainHopConfig::Socks5(hop1_s5.clone()),
            ],
            require_encrypted_entry: true,
            expected_exit_country: Some("US".into()),
        };
        let drv_s5 = ChainedOutboundDriver::new(route_s5)
            .unwrap()
            .with_allow_loopback_hops_for_tests(true)
            .with_probe_endpoints(probe_eps.clone());
        assert_eq!(drv_s5.kind(), "chain");
        assert_eq!(drv_s5.hop_count(), 2);

        let target = validate_target_with_opts("api.anthropic.com", 443, false).unwrap();
        let mut st = drv_s5
            .dial_tcp(target.clone(), Duration::from_secs(5))
            .await
            .unwrap();
        st.write_all(b"two-hop-cm-socks5").await.unwrap();
        let mut reply = [0u8; 17];
        st.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"two-hop-cm-socks5");
        drop(st);

        // Verify hop 1 received domain target with ATYP=0x03 (zero local DNS).
        {
            let guard = s5_rec.lock().unwrap();
            assert_eq!(guard[0].atyp, 0x03);
            assert_eq!(guard[0].target, "api.anthropic.com:443");
        }

        // Chain-aware probe_egress MUST return exit hop's IP/CC (US / 203.0.113.88),
        // NOT hop 0's relay VPS (JP / 198.51.100.10)!
        let eg = drv_s5.probe_egress(Duration::from_secs(5)).await.unwrap();
        assert_eq!(eg.egress_ip.as_deref(), Some("203.0.113.88"));
        assert_eq!(eg.egress_cc.as_deref(), Some("US"));
        let att = drv_s5.last_egress_attestation().unwrap();
        assert_eq!(att.egress_ip.as_deref(), Some("203.0.113.88"));
        assert_eq!(att.egress_cc.as_deref(), Some("US"));

        let dns = drv_s5
            .resolve_remote_dns("api.anthropic.com", Duration::from_secs(5))
            .await
            .unwrap();
        assert!(dns.ok);
        assert_eq!(dns.ips, vec!["160.79.104.22"]);

        // B. 2-hop: CmTunnel -> HTTP CONNECT(auth)
        let route_http = ChainRouteConfig {
            id: "chain-cm-http".into(),
            name: "JP-Relay -> US-HTTP".into(),
            hops: vec![
                ChainHopConfig::CmTunnel(hop0_cm.clone()),
                ChainHopConfig::HttpProxy(hop1_http.clone()),
            ],
            require_encrypted_entry: true,
            expected_exit_country: Some("US".into()),
        };
        let drv_http = ChainedOutboundDriver::new(route_http)
            .unwrap()
            .with_allow_loopback_hops_for_tests(true)
            .with_probe_endpoints(probe_eps.clone());

        let mut st_h = drv_http
            .dial_tcp(target.clone(), Duration::from_secs(5))
            .await
            .unwrap();
        st_h.write_all(b"two-hop-cm-http").await.unwrap();
        let mut reply_h = [0u8; 15];
        st_h.read_exact(&mut reply_h).await.unwrap();
        assert_eq!(&reply_h, b"two-hop-cm-http");
        drop(st_h);
        assert_eq!(http_rec.lock().unwrap()[0], "api.anthropic.com:443");

        let rtt_h = drv_http.probe_node_rtt(Duration::from_secs(5)).await.unwrap();
        assert_eq!(rtt_h.egress_ip.as_deref(), Some("203.0.113.88"));
        assert_eq!(rtt_h.egress_cc.as_deref(), Some("US"));

        // C. 3-hop: CmTunnel -> SOCKS5(auth) -> HTTP CONNECT(auth)
        let route_3hop = ChainRouteConfig {
            id: "chain-3hop".into(),
            name: "JP-Relay -> S5 -> HTTP".into(),
            hops: vec![
                ChainHopConfig::CmTunnel(hop0_cm.clone()),
                ChainHopConfig::Socks5(hop1_s5),
                ChainHopConfig::HttpProxy(hop1_http),
            ],
            require_encrypted_entry: true,
            expected_exit_country: Some("US".into()),
        };
        let drv_3 = ChainedOutboundDriver::new(route_3hop)
            .unwrap()
            .with_allow_loopback_hops_for_tests(true);
        assert_eq!(drv_3.hop_count(), 3);
        let mut st3 = drv_3
            .dial_tcp(target, Duration::from_secs(5))
            .await
            .unwrap();
        st3.write_all(b"three-hop-ok").await.unwrap();
        let mut r3 = [0u8; 12];
        st3.read_exact(&mut r3).await.unwrap();
        assert_eq!(&r3, b"three-hop-ok");
        drop(st3);

        // D. Nested CmTunnel at hop > 0 MUST be rejected fail-closed.
        let mut hop1_cm = hop0_cm.clone();
        hop1_cm.port = hop0_cm.port.saturating_add(1);
        let nested_cm_route = ChainRouteConfig {
            id: "bad-nested-cm".into(),
            name: "Bad-Nested-CM".into(),
            hops: vec![
                ChainHopConfig::CmTunnel(hop0_cm),
                ChainHopConfig::CmTunnel(hop1_cm),
            ],
            require_encrypted_entry: true,
            expected_exit_country: None,
        };
        assert!(matches!(
            ChainedOutboundDriver::new(nested_cm_route),
            Err(OutboundError::InvalidConfig(_))
        ));

        cm_srv.shutdown().await;
    }

    #[tokio::test]
    async fn chained_on_gate_revoked_kills_active_stream_with_zero_trailing_bytes_and_downstream_eof()
    {
        // Target server that records every byte received and signals when EOF arrives.
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let received_bytes = Arc::new(StdMutex::new(Vec::<u8>::new()));
        let rec_bytes_srv = Arc::clone(&received_bytes);
        let (eof_tx, eof_rx) = oneshot::channel::<()>();
        let eof_tx = Arc::new(StdMutex::new(Some(eof_tx)));

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = target_listener.accept().await {
                let rec = Arc::clone(&rec_bytes_srv);
                let eof = Arc::clone(&eof_tx);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => {
                                if let Some(tx) = eof.lock().unwrap().take() {
                                    let _ = tx.send(());
                                }
                                break;
                            }
                            Ok(n) => {
                                rec.lock().unwrap().extend_from_slice(&buf[..n]);
                                let _ = sock.write_all(&buf[..n]).await;
                            }
                        }
                    }
                });
            }
        });

        let (cm_srv, hop0_cm) = spawn_test_cm_server_hop0("198.51.100.10", "JP").await;
        let (s5_addr, _) = spawn_mock_socks5_server(
            Some(("rev_u".into(), "rev_p".into())),
            target_addr,
            None,
        )
        .await;

        let route = ChainRouteConfig {
            id: "chain-revoke-test".into(),
            name: "Revoke-Test-Chain".into(),
            hops: vec![
                ChainHopConfig::CmTunnel(hop0_cm),
                ChainHopConfig::Socks5(Socks5NodeConfig {
                    name: "Exit-S5".into(),
                    server: "127.0.0.1".into(),
                    port: s5_addr.port(),
                    tls: false,
                    sni: None,
                    spki_sha256: None,
                    username: Some("rev_u".into()),
                    password: Some("rev_p".into()),
                    remote_dns: true,
                }),
            ],
            require_encrypted_entry: true,
            expected_exit_country: None,
        };
        let drv = ChainedOutboundDriver::new(route)
            .unwrap()
            .with_allow_loopback_hops_for_tests(true);

        let target = validate_target_with_opts("api.anthropic.com", 443, false).unwrap();
        let mut stream = drv
            .dial_tcp(target.clone(), Duration::from_secs(5))
            .await
            .unwrap();
        stream.write_all(b"LIVE-PING").await.unwrap();
        let mut pong = [0u8; 9];
        stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"LIVE-PING");

        // Trigger synchronous Gate revocation!
        drv.on_gate_revoked("gate_blocked_test");

        // Immediately verify 0 trailing bytes can be written OR read!
        let write_after = stream.write_all(b"TRAILING-MUST-NEVER-ARRIVE").await;
        assert!(write_after.is_err(), "write after revoke MUST fail");
        let mut read_buf = [0u8; 16];
        let read_after = stream.read(&mut read_buf).await;
        assert!(read_after.is_err(), "read after revoke MUST fail");

        // Downstream target MUST observe EOF quickly due to `0x05 RevokeSession` on hop 0!
        tokio::time::timeout(Duration::from_secs(3), eof_rx)
            .await
            .expect("downstream target must receive EOF after revoke")
            .unwrap();
        assert_eq!(
            received_bytes.lock().unwrap().as_slice(),
            b"LIVE-PING",
            "ZERO trailing bytes may reach downstream target after revocation"
        );
        drop(stream);

        // Fresh dial after revocation MUST recover cleanly on a new session & epoch.
        let mut stream2 = drv
            .dial_tcp(target, Duration::from_secs(5))
            .await
            .unwrap();
        stream2.write_all(b"RECOVERED").await.unwrap();
        let mut pong2 = [0u8; 9];
        stream2.read_exact(&mut pong2).await.unwrap();
        assert_eq!(&pong2, b"RECOVERED");

        cm_srv.shutdown().await;
    }

    #[test]
    fn core_profile_and_manager_import_digest_v2_0600_and_zero_secret_summaries() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = CmCoreManager::load_or_empty(dir.path());
        assert!(!mgr.is_configured());
        assert!(mgr.profile_summary().is_none());

        // 1. Import mixed residential URIs (socks5://, socks5s://, http://, https://).
        let uris = [
            "socks5://u_s5:SUPER_SECRET_S5_PW@198.51.100.31:1080#Res-S5",
            "socks5s://u_s5s:SUPER_SECRET_S5S_PW@198.51.100.32:1443?sni=s5s.example.com#Res-S5S",
            "http://u_http:SUPER_SECRET_HTTP_PW@198.51.100.33:8080#Res-HTTP",
            "https://u_https:SUPER_SECRET_HTTPS_PW@198.51.100.34:8443?sni=hp.example.com#Res-HTTPS",
        ]
        .join("\n");
        let (dig1, drv1) = mgr.import_text(&uris).unwrap();
        assert_eq!(dig1.len(), 64);
        assert_eq!(drv1.kind(), "socks5");
        assert_eq!(drv1.active_node_name(), "Res-S5");
        assert_eq!(mgr.node_count(), 4);

        // Verify 0o600 permissions on cm-profile.json.
        let profile_path = dir.path().join("managed").join(CM_PROFILE_FILE);
        let mode = fs::metadata(&profile_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "cm-profile.json MUST be persisted with 0o600");

        // Verify zero secrets in profile_summary() JSON and Debug!
        let summary = mgr.profile_summary().unwrap();
        let summary_json = serde_json::to_string(&summary).unwrap();
        for secret in [
            "SUPER_SECRET_S5_PW",
            "SUPER_SECRET_S5S_PW",
            "SUPER_SECRET_HTTP_PW",
            "SUPER_SECRET_HTTPS_PW",
            "u_s5",
            "u_s5s",
            "u_http",
            "u_https",
        ] {
            assert!(
                !summary_json.contains(secret),
                "summary leaked secret {secret}: {summary_json}"
            );
        }
        assert_eq!(summary.nodes[0].protocol, "socks5");
        assert!(!summary.nodes[0].tls);
        assert!(summary.nodes[0].has_auth);
        assert_eq!(summary.nodes[1].protocol, "socks5-tls");
        assert!(summary.nodes[1].tls);
        assert_eq!(summary.nodes[2].protocol, "http-connect");
        assert!(!summary.nodes[2].tls);
        assert_eq!(summary.nodes[3].protocol, "https-connect");
        assert!(summary.nodes[3].tls);

        // Verify select_node and reload persistence.
        let switched = mgr.select_node("Res-HTTPS").unwrap();
        assert_eq!(switched.kind(), "https-connect");
        let reloaded = CmCoreManager::load_or_empty(dir.path());
        assert_eq!(reloaded.active_node_name().as_deref(), Some("Res-HTTPS"));
        assert_eq!(reloaded.digest_v2().as_deref(), Some(dig1.as_str()));

        // Verify remove_node works.
        mgr.remove_node("Res-HTTP").unwrap();
        assert_eq!(mgr.node_count(), 3);
        assert!(!mgr.has_node("Res-HTTP"));

        // 2. Import ChainRouteConfig JSON + verify Digest V2 sensitivity & zero-secret summary!
        let psk_hex = "a".repeat(64);
        let spki_hex = "b".repeat(64);
        let chain = ChainRouteConfig {
            id: "us-shop-chain".into(),
            name: "US-Shop-Chain".into(),
            hops: vec![
                ChainHopConfig::CmTunnel(CmNodeConfig {
                    name: "Tokyo-Relay".into(),
                    server: "198.51.100.10".into(),
                    port: 443,
                    sni: "relay.example.com".into(),
                    spki_sha256: spki_hex.clone(),
                    secret_prefix: "cmsec_CHAIN_SECRET_PREFIX".into(),
                    require_webpki: false,
                    transport: cm_proto::uri::CmTransport::H2,
                    auth: CmAuthConfig::Psk {
                        key_id: "mac01".into(),
                        psk_hex: psk_hex.clone(),
                    },
                }),
                ChainHopConfig::Socks5(Socks5NodeConfig {
                    name: "US-Static-Res".into(),
                    server: "203.0.113.50".into(),
                    port: 1080,
                    tls: false,
                    sni: None,
                    spki_sha256: None,
                    username: Some("shop_user".into()),
                    password: Some("SHOP_CHAIN_SECRET_PW".into()),
                    remote_dns: true,
                }),
            ],
            require_encrypted_entry: true,
            expected_exit_country: Some("US".into()),
        };
        let chain_json = serde_json::to_string(&chain).unwrap();
        let (chain_dig1, chain_drv) = mgr.import_text(&chain_json).unwrap();
        assert_eq!(chain_drv.kind(), "chain");
        assert_eq!(chain_drv.active_node_name(), "US-Shop-Chain");

        // Zero secrets in chain summary!
        let c_sum = mgr.profile_summary().unwrap();
        let c_sum_json = serde_json::to_string(&c_sum).unwrap();
        for secret in [
            "cmsec_CHAIN_SECRET_PREFIX",
            &psk_hex,
            "shop_user",
            "SHOP_CHAIN_SECRET_PW",
        ] {
            assert!(
                !c_sum_json.contains(secret),
                "chain summary leaked secret {secret}"
            );
        }
        assert_eq!(c_sum.nodes[0].protocol, "chain");
        assert_eq!(c_sum.nodes[0].hop_count, 2);
        assert_eq!(c_sum.nodes[0].hop_kinds, vec!["cm_tunnel", "socks5"]);
        assert_eq!(c_sum.nodes[0].expected_exit_country.as_deref(), Some("US"));
        assert_eq!(
            c_sum.nodes[0].server_hint,
            "198.51.100.10:443 -> 203.0.113.50:1080"
        );

        // Digest V2 MUST flip when hop credential or hop port changes!
        let mut chain_modified = chain.clone();
        if let ChainHopConfig::Socks5(ref mut s5) = chain_modified.hops[1] {
            s5.password = Some("DIFFERENT_PW".into());
        }
        let prof_mod =
            CoreProfile::parse_import_text(&serde_json::to_string(&chain_modified).unwrap())
                .unwrap();
        assert_ne!(
            prof_mod.digest_v2(),
            chain_dig1,
            "Digest V2 MUST change when a chain hop password changes"
        );

        // Clear profile removes file & resets manager.
        assert!(mgr.clear_profile().unwrap());
        assert!(!mgr.is_configured());
        assert!(!profile_path.exists());
    }

    #[tokio::test]
    async fn cm_tunnel_on_gate_revoked_during_inflight_connect_fresh_fails_closed() {
        // Stalled TCP listener simulates a slow TLS/H2 handshake during `connect_fresh()`
        // before `self.revoke_hook` is installed.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (accepted_tx, accepted_rx) = oneshot::channel::<()>();
        let _stall_srv = tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                let _ = accepted_tx.send(());
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let drv = Arc::new(
            CmTunnelDriver::new(CmNodeConfig {
                name: "inflight-revoke".into(),
                server: "127.0.0.1".into(),
                port,
                sni: "inflight.local".into(),
                spki_sha256: "a".repeat(64),
                secret_prefix: "cmsec_inflight_0123".into(),
                require_webpki: false,
                transport: cm_proto::uri::CmTransport::H2,
                auth: CmAuthConfig::Psk {
                    key_id: "mac01".into(),
                    psk_hex: "b".repeat(64),
                },
            })
            .unwrap(),
        );

        let drv_dial = Arc::clone(&drv);
        let dial_handle = tokio::spawn(async move {
            let target = validate_target_with_opts("api.anthropic.com", 443, false).unwrap();
            drv_dial.dial_tcp(target, Duration::from_secs(5)).await
        });

        // Wait until TCP connect succeeded and `connect_fresh` is paused mid-TLS handshake.
        tokio::time::timeout(Duration::from_secs(2), accepted_rx)
            .await
            .expect("listener must accept TCP")
            .unwrap();

        // Fire synchronous Gate revocation while `connect_fresh` is in flight!
        let started_revoke = Instant::now();
        drv.on_gate_revoked("gate_blocked_during_connect_fresh");

        let dial_res = tokio::time::timeout(Duration::from_secs(2), dial_handle)
            .await
            .expect("dial_tcp must wake and abort immediately on revoke")
            .unwrap();
        assert!(
            matches!(dial_res, Err(OutboundError::Revoked)),
            "expected OutboundError::Revoked, got {:?}",
            dial_res.err()
        );
        assert!(
            started_revoke.elapsed() < Duration::from_secs(1),
            "revocation must abort connect_fresh immediately, not wait for 5s timeout"
        );
        assert!(
            drv.session.lock().await.is_none(),
            "revoked in-flight connect_fresh must NEVER cache a pooled session"
        );
        assert!(
            drv.revoke_hook.lock().unwrap().is_none(),
            "revoked in-flight connect_fresh must NEVER leave a stale revoke_hook"
        );

        // Also verify real cm-server recovers cleanly after an in-flight revoke on the next dial.
        let echo_addr = spawn_echo_server().await;
        let (cm_srv, hop0_cm) = spawn_test_cm_server_hop0("198.51.100.10", "JP").await;
        let drv_live = CmTunnelDriver::new(hop0_cm).unwrap();
        drv_live.on_gate_revoked("pre_dial_revoke");
        let target_echo =
            validate_target_with_opts("127.0.0.1", echo_addr.port(), true).unwrap();
        let mut s = drv_live
            .dial_tcp(target_echo, Duration::from_secs(3))
            .await
            .unwrap();
        s.write_all(b"after-revoke-ok").await.unwrap();
        let mut buf = [0u8; 15];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"after-revoke-ok");
        cm_srv.shutdown().await;
    }

    #[test]
    fn p2_hardening_trojan_uri_at_in_password_unknown_param_and_ipv6_connect_addr() {
        // Supports literal '@' in password via rsplit_once('@').
        let cfg = TrojanNodeConfig::from_uri(
            "trojan://my@secret@pass@198.51.100.20:443?sni=trojan.example.com#AtPass",
        )
        .unwrap();
        assert_eq!(cfg.password, "my@secret@pass");
        assert_eq!(cfg.server, "198.51.100.20");
        assert_eq!(cfg.port, 443);

        // Rejects unknown query parameters and malformed server hosts fail-closed.
        assert!(TrojanNodeConfig::from_uri(
            "trojan://pw@198.51.100.20:443?sni=trojan.example.com&evil=1#Bad"
        )
        .is_err());
        assert!(TrojanNodeConfig::from_uri(
            "trojan://pw@evil/host:443?sni=trojan.example.com#Bad"
        )
        .is_err());

        // IPv6 literal bracket formatting for TCP connect.
        assert_eq!(
            format_connect_addr("2606:4700:4700::1111", 443),
            "[2606:4700:4700::1111]:443"
        );
        assert_eq!(format_connect_addr("198.51.100.1", 443), "198.51.100.1:443");
    }

    #[test]
    fn expanded_protocols_import_fail_closed_and_nesting_boundaries() {
        use base64::engine::general_purpose::STANDARD as B64_STD;
        use cm_proto::chain::{
            Hysteria2HopConfig, ShadowsocksHopConfig, TuicHopConfig, VlessHopConfig, VmessHopConfig,
        };

        let uuid = "123e4567-e89b-12d3-a456-426614174000";
        let reality_pk_nonzero = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);

        let vmess_good = B64_STD.encode(
            serde_json::json!({
                "v": "2",
                "ps": "VM-OK",
                "add": "198.51.100.31",
                "port": "443",
                "id": uuid,
                "aid": "0",
                "scy": "aes-128-gcm",
                "net": "ws",
                "host": "cdn.example.com",
                "path": "/vm",
                "tls": "tls",
                "sni": "cdn.example.com"
            })
            .to_string(),
        );
        let ss_good = format!(
            "ss://{}@198.51.100.32:8388#SS-OK",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode("aes-256-gcm:super-strong-ss-pw")
        );
        let imports = [
            format!("tuic://{uuid}:tuic-pw@198.51.100.30:8443?sni=tuic.example.com#TUIC-OK"),
            format!("vmess://{vmess_good}"),
            ss_good,
            "trojan://tr-pw@198.51.100.33:443?sni=tr.example.com&type=ws&path=/tws#TR-WS".into(),
            "trojan://tr-pw@198.51.100.34:443?sni=tr.example.com&type=grpc&serviceName=TrTun#TR-GRPC".into(),
            format!("vless://{uuid}@198.51.100.35:443?security=tls&sni=h2.example.com&type=h2&path=/h2tun#VL-H2"),
        ]
        .join("\n");
        let parsed = CoreProfile::parse_import_text(&imports).unwrap();
        assert_eq!(parsed.nodes.len(), 6);
        assert_eq!(parsed.nodes[0].protocol_label(), "tuic-v5");
        assert_eq!(parsed.nodes[1].protocol_label(), "vmess-aead-ws-tls");
        assert_eq!(parsed.nodes[2].protocol_label(), "shadowsocks-aead");
        assert_eq!(parsed.nodes[3].protocol_label(), "trojan-ws-tls");
        assert_eq!(parsed.nodes[4].protocol_label(), "trojan-grpc-tls");
        assert_eq!(parsed.nodes[5].protocol_label(), "vless-h2-tls");

        // Fail-closed rejections without leaking secrets.
        let vmess_bad_aid = B64_STD.encode(
            serde_json::json!({
                "v": "2", "ps": "VM-BAD", "add": "198.51.100.31", "port": "443",
                "id": uuid, "aid": "64", "net": "tcp", "tls": "tls", "sni": "vm.example.com"
            })
            .to_string(),
        );
        let vmess_plain = B64_STD.encode(
            serde_json::json!({
                "v": "2", "ps": "VM-PLAIN", "add": "198.51.100.31", "port": "80",
                "id": uuid, "aid": "0", "net": "tcp", "tls": ""
            })
            .to_string(),
        );
        let ss_weak = format!(
            "ss://{}@198.51.100.32:8388#SS-WEAK",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("rc4-md5:leak-check-ss-pw")
        );
        for (bad_uri, secret) in [
            ("ssr://leak-check-ssr@198.51.100.1:8388#SSR".to_string(), "leak-check-ssr"),
            (format!("vmess://{vmess_bad_aid}"), uuid),
            (format!("vmess://{vmess_plain}"), uuid),
            (ss_weak, "leak-check-ss-pw"),
            (
                format!("tuic://{uuid}:leak-check-tuic@198.51.100.30:8443?sni=t.example.com&allow_insecure=1#Bad"),
                "leak-check-tuic",
            ),
        ] {
            let err = CoreProfile::parse_import_text(&bad_uri).unwrap_err();
            assert!(!err.contains(secret), "secret leaked in error: {err}");
        }

        // Nested hops accepted at hop 1..3 (TCP/TLS protocols & VLESS-REALITY/H2).
        let entry_s5 = ChainHopConfig::Socks5(Socks5NodeConfig {
            name: "Entry".into(),
            server: "198.51.100.1".into(),
            port: 1080,
            tls: true,
            sni: Some("entry.example.com".into()),
            spki_sha256: None,
            username: None,
            password: None,
            remote_dns: true,
        });
        let accepted_nested_hops = vec![
            ChainHopConfig::Vless(VlessHopConfig {
                name: "VL-R".into(),
                server: "198.51.100.2".into(),
                port: 443,
                uuid: uuid.into(),
                sni: "r.example.com".into(),
                ws_path: None,
                ws_host: None,
                grpc_service_name: None,
                h2_path: None,
                h2_host: None,
                reality_public_key: Some(reality_pk_nonzero),
                reality_short_id: Some("01ab".into()),
                flow: None,
                spki_sha256: None,
                allow_insecure: false,
            }),
            ChainHopConfig::Vless(VlessHopConfig {
                name: "VL-H2".into(),
                server: "198.51.100.3".into(),
                port: 443,
                uuid: uuid.into(),
                sni: "h2.example.com".into(),
                ws_path: None,
                ws_host: None,
                grpc_service_name: None,
                h2_path: Some("/h2".into()),
                h2_host: None,
                reality_public_key: None,
                reality_short_id: None,
                flow: None,
                spki_sha256: None,
                allow_insecure: false,
            }),
            ChainHopConfig::Trojan(TrojanHopConfig {
                name: "TR-WS".into(),
                server: "198.51.100.4".into(),
                port: 443,
                sni: "tws.example.com".into(),
                password: "pw".into(),
                ws_path: Some("/tws".into()),
                ws_host: None,
                grpc_service_name: None,
                spki_sha256: None,
            }),
            ChainHopConfig::Trojan(TrojanHopConfig {
                name: "TR-GRPC".into(),
                server: "198.51.100.5".into(),
                port: 443,
                sni: "tgrpc.example.com".into(),
                password: "pw".into(),
                ws_path: None,
                ws_host: None,
                grpc_service_name: Some("TrTun".into()),
                spki_sha256: None,
            }),
            ChainHopConfig::Vmess(VmessHopConfig {
                name: "VM-TLS".into(),
                server: "198.51.100.6".into(),
                port: 443,
                uuid: uuid.into(),
                sni: "vm.example.com".into(),
                cipher: "aes-128-gcm".into(),
                ws_path: None,
                ws_host: None,
                grpc_service_name: None,
                spki_sha256: None,
                allow_insecure: false,
            }),
            ChainHopConfig::Shadowsocks(ShadowsocksHopConfig {
                name: "SS-AEAD".into(),
                server: "198.51.100.7".into(),
                port: 8388,
                method: "chacha20-ietf-poly1305".into(),
                password: "pw".into(),
            }),
        ];
        for (i, hop) in accepted_nested_hops.into_iter().enumerate() {
            let route = ChainRouteConfig {
                id: format!("ok-{i}"),
                name: format!("OK-{i}"),
                hops: vec![entry_s5.clone(), hop],
                require_encrypted_entry: true,
                expected_exit_country: None,
            };
            CoreNodeConfig::Chain(route.clone()).validate().unwrap();
            assert!(ChainedOutboundDriver::new(route).is_ok());
        }

        // QUIC/UDP & CmTunnel remain strictly hop-0 only.
        let rejected_nested_hops = vec![
            ChainHopConfig::Tuic(TuicHopConfig {
                name: "TUIC".into(),
                server: "198.51.100.8".into(),
                port: 8443,
                uuid: uuid.into(),
                password: "pw".into(),
                sni: "tuic.example.com".into(),
                alpn: vec!["h3".into()],
                spki_sha256: None,
                allow_insecure: false,
            }),
            ChainHopConfig::Hysteria2(Hysteria2HopConfig {
                name: "HY2".into(),
                server: "198.51.100.9".into(),
                port: 443,
                password: "pw".into(),
                sni: "hy2.example.com".into(),
                obfs: None,
                obfs_password: None,
                up_mbps: None,
                down_mbps: None,
                spki_sha256: None,
                allow_insecure: false,
            }),
            ChainHopConfig::CmTunnel(CmNodeConfig {
                name: "CM".into(),
                server: "198.51.100.10".into(),
                port: 443,
                sni: "cm.example.com".into(),
                spki_sha256: "a".repeat(64),
                secret_prefix: "cmsec_TEST_PREFIX".into(),
                require_webpki: false,
                transport: cm_proto::uri::CmTransport::H2,
                auth: CmAuthConfig::Psk {
                    key_id: "mac01".into(),
                    psk_hex: "b".repeat(64),
                },
            }),
        ];
        for (i, hop) in rejected_nested_hops.into_iter().enumerate() {
            let route = ChainRouteConfig {
                id: format!("bad-{i}"),
                name: format!("BAD-{i}"),
                hops: vec![entry_s5.clone(), hop],
                require_encrypted_entry: true,
                expected_exit_country: None,
            };
            assert!(CoreNodeConfig::Chain(route.clone()).validate().is_err());
            assert!(ChainedOutboundDriver::new(route).is_err());
        }
    }
}

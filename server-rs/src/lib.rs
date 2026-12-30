//! `cm-server`: Standalone TLS 1.3 + HTTP/2 tunnel server for Claude Monitor `CM-Tunnel v1`.
//!
//! Security properties:
//! - TLS 1.3 only (`rustls` + `ring`), optional-mTLS (`client_auth_mandatory = false`)
//!   with post-handshake SPKI pin verification so unauthenticated probers (even those
//!   presenting dummy client certs) complete TLS without alerts and receive a real
//!   static decoy website on both HTTP/1.1 and HTTP/2.
//! - Constant-time PSK HMAC-SHA256 authentication with `±30s` timestamp skew
//!   window and bounded anti-replay nonce cache.
//! - Remote-only DNS resolution followed by strict post-DNS anti-SSRF IP check
//!   (defeats DNS Rebinding against loopback, RFC1918, and cloud metadata IPs).
//! - Instant session-wide upstream teardown when `/ctrl` receives `0x05 RevokeSession`
//!   or when the HTTP/2 connection drops / shuts down.

use bytes::Bytes;
use cm_proto::auth::{
    decode_hex, unix_now_secs, verify_psk_header, ReplayCache, SecretBytes, AUTH_HEADER_NAME,
};
use cm_proto::cert::{parse_certs_pem, parse_private_key_pem, OptionalPinnedClientVerifier};
use cm_proto::ssrf::{is_forbidden_egress_ip, normalize_ip, validate_resolved_ips, TargetAddr};
use cm_proto::wire::{
    encode_control_frame, encode_tun_reply, try_decode_tun_open, try_pop_control_frame,
    ControlMessage, ControlPong, ServerHello, MAX_TUN_HEADER_BYTES, TUN_STATUS_CONNECT_REFUSED,
    TUN_STATUS_DNS_FAIL, TUN_STATUS_INTERNAL_ERR, TUN_STATUS_OK, TUN_STATUS_POLICY_DENIED,
    TUN_STATUS_TIMEOUT,
};
use cm_proto::{ProtoError, CM_PROTOCOL_VERSION};
use http::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{compiler_fence, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default global cap on concurrent TCP/TLS connections accepted by `cm-server`.
pub const DEFAULT_MAX_CONNECTIONS: usize = 512;

const MAX_CONCURRENT_DNS_LOOKUPS: usize = 16;
const MAX_DECOY_BYTES: u64 = 2 * 1024 * 1024;
const MAX_HTTP1_REQ_BYTES: usize = 4096;
const MAX_PIPELINED_BYTES: usize = 64 * 1024;
const MAX_DNS_BODY_BYTES: usize = 1024;
const MAX_RESOLVED_ADDRS: usize = 8;
const PER_ADDR_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const H2_CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const CTRL_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(30);
const TUN_IDLE_TIMEOUT_MS: u64 = 300_000;
const TUN_HALF_CLOSE_GRACE: Duration = Duration::from_secs(2);

pub const DEFAULT_DECOY_HTML: &str = "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Welcome</title></head><body><h1>Service Online</h1><p>Static edge node.</p></body></html>\n";
const NOT_FOUND_HTML: &str = "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>\n";
const BAD_REQUEST_HTML: &str = "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>400 Bad Request</title></head><body><h1>400 Bad Request</h1></body></html>\n";

fn volatile_zeroize_string(s: &mut String) {
    // SAFETY: writing 0x00 to every byte in a String's backing Vec<u8> preserves
    // valid UTF-8 (NUL bytes), and we clear() immediately afterward.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
    s.clear();
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PskKeyEntry {
    pub key_id: String,
    pub psk_hex: String,
}

impl Drop for PskKeyEntry {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.psk_hex);
    }
}

impl fmt::Debug for PskKeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PskKeyEntry")
            .field("key_id", &self.key_id)
            .field("psk_hex", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub listen: String,
    pub node_id: String,
    pub tls_cert_pem: String,
    pub tls_key_pem: String,
    pub secret_prefix: String,
    #[serde(default)]
    pub allowed_client_spki_sha256: Vec<String>,
    #[serde(default)]
    pub psk_keys: Vec<PskKeyEntry>,
    #[serde(default = "default_decoy_html")]
    pub decoy_html: String,
    /// Optional local static web root served to unauthenticated probes (strictly sandboxed against traversal).
    #[serde(default)]
    pub decoy_dir: Option<String>,
    #[serde(default)]
    pub egress_ip: Option<String>,
    #[serde(default)]
    pub egress_country: Option<String>,
    #[serde(default)]
    pub egress_asn: Option<String>,
    #[serde(default = "default_max_streams")]
    pub max_streams_per_conn: u32,
    #[serde(default = "default_dial_timeout_ms")]
    pub dial_timeout_ms: u64,
    /// Strictly for isolated loopback integration tests; NEVER enable in production.
    #[serde(default)]
    pub allow_loopback_egress_for_tests: bool,
    /// Strictly for isolated loopback domain integration tests; NEVER serialized.
    #[serde(skip)]
    pub test_target_override: Option<SocketAddr>,
}

impl Drop for ServerConfig {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.tls_key_pem);
        volatile_zeroize_string(&mut self.secret_prefix);
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("listen", &self.listen)
            .field("node_id", &self.node_id)
            .field("tls_cert_pem", &format!("<{} bytes>", self.tls_cert_pem.len()))
            .field("tls_key_pem", &"[REDACTED]")
            .field("secret_prefix", &"[REDACTED]")
            .field(
                "allowed_client_spki_sha256",
                &self.allowed_client_spki_sha256,
            )
            .field("psk_keys", &self.psk_keys)
            .field("decoy_html", &format!("<{} bytes>", self.decoy_html.len()))
            .field("decoy_dir", &self.decoy_dir)
            .field("egress_ip", &self.egress_ip)
            .field("egress_country", &self.egress_country)
            .field("egress_asn", &self.egress_asn)
            .field("max_streams_per_conn", &self.max_streams_per_conn)
            .field("dial_timeout_ms", &self.dial_timeout_ms)
            .field(
                "allow_loopback_egress_for_tests",
                &self.allow_loopback_egress_for_tests,
            )
            .field("test_target_override", &self.test_target_override)
            .finish()
    }
}

/// Optional server-side hardening and extended egress metadata options.
///
/// Kept separate from [`ServerConfig`] to preserve 100% struct-literal backward
/// compatibility while supporting flattened single-file JSON via [`ServerConfigV2`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHardeningOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_isp: Option<String>,
    /// Optional server-side destination port allowlist. Empty allows all valid
    /// ports (`1..=65535`); non-empty restricts `/tun` dials strictly to listed ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_egress_ports: Vec<u16>,
}

/// Backward-compatible flattened config envelope combining [`ServerConfig`] and
/// [`ServerHardeningOptions`] for JSON files (`server-config.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfigV2 {
    #[serde(flatten)]
    pub base: ServerConfig,
    #[serde(flatten)]
    pub hardening: ServerHardeningOptions,
}

fn default_decoy_html() -> String {
    DEFAULT_DECOY_HTML.to_string()
}

fn default_max_streams() -> u32 {
    256
}

fn default_dial_timeout_ms() -> u64 {
    10_000
}

struct PreparedPsk {
    key_id: String,
    psk_bytes: SecretBytes,
}

struct ServerState {
    node_id: String,
    ctrl_path: String,
    tun_path: String,
    dns_path: String,
    client_verifier: Option<Arc<OptionalPinnedClientVerifier>>,
    psks: Vec<PreparedPsk>,
    replay_cache: ReplayCache,
    decoy_html: Bytes,
    decoy_dir: Option<std::path::PathBuf>,
    egress_ip: Option<String>,
    egress_country: Option<String>,
    egress_asn: Option<String>,
    egress_city: Option<String>,
    egress_isp: Option<String>,
    allowed_egress_ports: Option<HashSet<u16>>,
    max_streams_per_conn: u32,
    dial_timeout: Duration,
    allow_loopback: bool,
    test_target_override: Option<SocketAddr>,
    active_streams: AtomicU32,
    conn_semaphore: Arc<Semaphore>,
    dns_semaphore: Arc<Semaphore>,
}

impl Drop for ServerState {
    fn drop(&mut self) {
        volatile_zeroize_string(&mut self.ctrl_path);
        volatile_zeroize_string(&mut self.tun_path);
        volatile_zeroize_string(&mut self.dns_path);
    }
}

impl ServerState {
    fn is_egress_port_allowed(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        match &self.allowed_egress_ports {
            None => true,
            Some(set) => set.contains(&port),
        }
    }

    fn is_authenticated(
        &self,
        client_mtls_authed: bool,
        method: &Method,
        path: &str,
        req: &Request<h2::RecvStream>,
    ) -> bool {
        if self.client_verifier.is_some() && client_mtls_authed {
            return true;
        }
        if !self.psks.is_empty() {
            if let Some(hdr) = req
                .headers()
                .get(AUTH_HEADER_NAME)
                .and_then(|v| v.to_str().ok())
            {
                let now = unix_now_secs();
                for key in &self.psks {
                    if verify_psk_header(
                        hdr,
                        &key.key_id,
                        key.psk_bytes.expose(),
                        method.as_str(),
                        path,
                        now,
                        &self.replay_cache,
                    )
                    .is_ok()
                    {
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// RAII guard that guarantees `revoke_tx` always broadcasts `true` on connection exit or abort.
struct RevokeOnDrop(watch::Sender<bool>);

impl Drop for RevokeOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// Running `cm-server` instance handle.
pub struct CmServerHandle {
    local_addr: SocketAddr,
    state: Arc<ServerState>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl CmServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn active_streams(&self) -> u32 {
        self.state.active_streams.load(Ordering::Acquire)
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.accept_task.abort();
        let _ = self.accept_task.await;

        let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
        while self.state.active_streams.load(Ordering::Acquire) > 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

fn validate_optional_metadata_label(val: &Option<String>, field: &str) -> Result<(), ProtoError> {
    if let Some(ref s) = val {
        if s.trim().is_empty() || s.len() > 128 || s.chars().any(|c| c.is_control()) {
            return Err(ProtoError::InvalidInput(format!(
                "{field} must be 1..=128 printable characters"
            )));
        }
    }
    Ok(())
}

/// Defense-in-depth pre-dial SSRF guard validating every resolved `SocketAddr`,
/// including strict IPv4-mapped-IPv6 (`::ffff:x.x.x.x`) unwrapping.
pub(crate) fn verify_dial_addrs_ssrf(
    addrs: &[SocketAddr],
    allow_loopback: bool,
) -> Result<(), ProtoError> {
    if addrs.is_empty() {
        return Err(ProtoError::InvalidTarget(
            "dial target resolved to zero addresses".into(),
        ));
    }
    let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
    validate_resolved_ips(&ips, allow_loopback)?;
    for &ip in &ips {
        let is_v4_mapped_v6 = matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
        let norm = normalize_ip(ip);
        if is_v4_mapped_v6 && is_forbidden_egress_ip(norm) {
            return Err(ProtoError::SsrfBlocked(format!(
                "IPv4-mapped IPv6 forbidden egress address: {ip}"
            )));
        }
        if !(allow_loopback && norm.is_loopback()) && is_forbidden_egress_ip(norm) {
            return Err(ProtoError::SsrfBlocked(format!(
                "forbidden egress address: {ip}"
            )));
        }
    }
    Ok(())
}

/// Bind and start the TLS 1.3 + HTTP/2 `cm-server` using default hardening options.
pub async fn start_server(cfg: ServerConfig) -> Result<CmServerHandle, ProtoError> {
    start_server_with_options(cfg, ServerHardeningOptions::default()).await
}

/// Bind and start the TLS 1.3 + HTTP/2 `cm-server` from a flattened [`ServerConfigV2`].
pub async fn start_server_v2(cfg: ServerConfigV2) -> Result<CmServerHandle, ProtoError> {
    start_server_with_options(cfg.base, cfg.hardening).await
}

/// Bind and start the TLS 1.3 + HTTP/2 `cm-server` with explicit [`ServerHardeningOptions`].
pub async fn start_server_with_options(
    cfg: ServerConfig,
    opts: ServerHardeningOptions,
) -> Result<CmServerHandle, ProtoError> {
    validate_optional_metadata_label(&opts.egress_city, "egress_city")?;
    validate_optional_metadata_label(&opts.egress_isp, "egress_isp")?;
    if opts.allowed_egress_ports.contains(&0) {
        return Err(ProtoError::InvalidInput(
            "allowed_egress_ports must not contain port 0".into(),
        ));
    }
    let allowed_egress_ports = if opts.allowed_egress_ports.is_empty() {
        None
    } else {
        Some(opts.allowed_egress_ports.into_iter().collect::<HashSet<u16>>())
    };
    if cfg.secret_prefix.len() < 8
        || cfg.secret_prefix.len() > 64
        || !cfg
            .secret_prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ProtoError::InvalidInput(
            "secret_prefix must be 8..=64 safe URL characters".into(),
        ));
    }
    if cfg.allowed_client_spki_sha256.is_empty() && cfg.psk_keys.is_empty() {
        return Err(ProtoError::InvalidInput(
            "server requires at least one mTLS client SPKI pin or PSK key".into(),
        ));
    }

    let decoy_dir = match cfg.decoy_dir.as_deref() {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ProtoError::InvalidInput(
                    "decoy_dir must not be empty when configured".into(),
                ));
            }
            let canon = std::fs::canonicalize(trimmed).map_err(|e| {
                ProtoError::InvalidInput(format!(
                    "decoy_dir {trimmed:?} cannot be canonicalized: {e}"
                ))
            })?;
            let meta = std::fs::metadata(&canon).map_err(|e| {
                ProtoError::InvalidInput(format!("decoy_dir {trimmed:?} stat failed: {e}"))
            })?;
            if !meta.is_dir() {
                return Err(ProtoError::InvalidInput(format!(
                    "decoy_dir {trimmed:?} is not a directory"
                )));
            }
            std::fs::read_dir(&canon).map_err(|e| {
                ProtoError::InvalidInput(format!("decoy_dir {trimmed:?} is not readable: {e}"))
            })?;
            Some(canon)
        }
    };

    let certs = parse_certs_pem(cfg.tls_cert_pem.as_bytes())?;
    let key = parse_private_key_pem(cfg.tls_key_pem.as_bytes())?;

    let mut psks = Vec::with_capacity(cfg.psk_keys.len());
    for entry in &cfg.psk_keys {
        if entry.key_id.is_empty()
            || entry.key_id.len() > 32
            || !entry
                .key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ProtoError::InvalidInput(
                "PSK key_id must be 1..=32 safe characters".into(),
            ));
        }
        let raw = decode_hex(&entry.psk_hex)?;
        if raw.len() < 32 {
            return Err(ProtoError::InvalidInput(
                "PSK key must be at least 256 bits (64 hex chars)".into(),
            ));
        }
        psks.push(PreparedPsk {
            key_id: entry.key_id.clone(),
            psk_bytes: SecretBytes::new(raw),
        });
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ProtoError::CertError(format!("TLS 1.3 config failed: {e}")))?;

    let client_verifier = if !cfg.allowed_client_spki_sha256.is_empty() {
        Some(Arc::new(OptionalPinnedClientVerifier::new(
            &cfg.allowed_client_spki_sha256,
        )?))
    } else {
        None
    };

    let mut tls_cfg = if let Some(ref verifier) = client_verifier {
        tls_builder
            .with_client_cert_verifier(
                Arc::clone(verifier) as Arc<dyn rustls::server::danger::ClientCertVerifier>
            )
            .with_single_cert(certs, key)
            .map_err(|e| ProtoError::CertError(format!("server cert/key mismatch: {e}")))?
    } else {
        tls_builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| ProtoError::CertError(format!("server cert/key mismatch: {e}")))?
    };
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind(&cfg.listen)
        .await
        .map_err(|e| ProtoError::Io(format!("bind {} failed: {e}", cfg.listen)))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| ProtoError::Io(format!("local_addr failed: {e}")))?;

    let state = Arc::new(ServerState {
        node_id: cfg.node_id.clone(),
        ctrl_path: format!("/{}/ctrl", cfg.secret_prefix),
        tun_path: format!("/{}/tun", cfg.secret_prefix),
        dns_path: format!("/{}/dns", cfg.secret_prefix),
        client_verifier,
        psks,
        replay_cache: ReplayCache::new(),
        decoy_html: Bytes::copy_from_slice(cfg.decoy_html.as_bytes()),
        decoy_dir,
        egress_ip: cfg.egress_ip.clone(),
        egress_country: cfg.egress_country.clone(),
        egress_asn: cfg.egress_asn.clone(),
        egress_city: opts.egress_city,
        egress_isp: opts.egress_isp,
        allowed_egress_ports,
        max_streams_per_conn: cfg.max_streams_per_conn.clamp(1, 1024),
        dial_timeout: Duration::from_millis(cfg.dial_timeout_ms.clamp(500, 30_000)),
        allow_loopback: cfg.allow_loopback_egress_for_tests,
        test_target_override: cfg.test_target_override,
        active_streams: AtomicU32::new(0),
        conn_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_CONNECTIONS)),
        dns_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_LOOKUPS)),
    });

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let state_loop = Arc::clone(&state);
    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = listener.accept() => {
                    match res {
                        Ok((tcp, _peer)) => {
                            let Ok(permit) = Arc::clone(&state_loop.conn_semaphore).try_acquire_owned() else {
                                drop(tcp);
                                continue;
                            };
                            let _ = tcp.set_nodelay(true);
                            let acc = acceptor.clone();
                            let st = Arc::clone(&state_loop);
                            let mut conn_shut = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _conn_permit = permit;
                                if *conn_shut.borrow() {
                                    return;
                                }
                                tokio::select! {
                                    biased;
                                    _ = async {
                                        loop {
                                            match conn_shut.changed().await {
                                                Ok(()) if !*conn_shut.borrow() => continue,
                                                _ => break,
                                            }
                                        }
                                    } => {}
                                    _ = handle_tls_connection(tcp, acc, st) => {}
                                }
                            });
                        }
                        Err(e) => match e.kind() {
                            std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::Interrupted => continue,
                            _ => {
                                eprintln!("cm-server accept error (retrying in 50ms): {e}");
                                tokio::select! {
                                    biased;
                                    res = shutdown_rx.changed() => {
                                        if res.is_err() || *shutdown_rx.borrow() {
                                            break;
                                        }
                                    }
                                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                }
                                continue;
                            }
                        },
                    }
                }
            }
        }
    });

    Ok(CmServerHandle {
        local_addr,
        state,
        shutdown_tx,
        accept_task,
    })
}

async fn handle_tls_connection(tcp: TcpStream, acceptor: TlsAcceptor, state: Arc<ServerState>) {
    let Ok(Ok(tls_stream)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await
    else {
        return;
    };

    let (alpn_is_h2, client_mtls_authed) = {
        let (_io, conn) = tls_stream.get_ref();
        let is_h2 = conn.alpn_protocol() == Some(b"h2");
        let mtls_ok = state.client_verifier.as_ref().is_some_and(|verifier| {
            conn.peer_certificates()
                .and_then(|certs| certs.first())
                .is_some_and(|leaf| verifier.is_pinned_cert(leaf))
        });
        (is_h2, mtls_ok)
    };

    if !alpn_is_h2 {
        serve_http1_decoy(tls_stream, state).await;
        return;
    }

    let mut h2_builder = h2::server::Builder::new();
    h2_builder
        .max_concurrent_streams(state.max_streams_per_conn)
        .max_header_list_size(16 * 1024)
        .max_frame_size(16 * 1024)
        .max_send_buffer_size(256 * 1024)
        .initial_window_size(256 * 1024)
        .initial_connection_window_size(1024 * 1024);

    let Ok(Ok(mut conn)) =
        tokio::time::timeout(Duration::from_secs(10), h2_builder.handshake(tls_stream)).await
    else {
        return;
    };

    // Per-connection instant revocation signal triggered by `0x05 RevokeSession`,
    // connection drop, or server shutdown (RAII guarantees `send(true)` on drop).
    let (revoke_tx, mut conn_revoke_rx) = watch::channel(false);
    let _revoke_on_drop = RevokeOnDrop(revoke_tx.clone());
    let conn_active_streams = Arc::new(AtomicU32::new(0));
    let conn_active_ctrl = Arc::new(AtomicU32::new(0));

    let idle_sleep = tokio::time::sleep(H2_CONN_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            biased;
            res = conn_revoke_rx.changed() => {
                if res.is_err() || *conn_revoke_rx.borrow() {
                    conn.graceful_shutdown();
                    let _ = tokio::time::timeout(
                        Duration::from_millis(50),
                        std::future::poll_fn(|cx| conn.poll_closed(cx)),
                    )
                    .await;
                    break;
                }
                continue;
            }
            _ = &mut idle_sleep => {
                if conn_active_streams.load(Ordering::Acquire) == 0
                    && conn_active_ctrl.load(Ordering::Acquire) == 0
                {
                    conn.graceful_shutdown();
                    break;
                }
                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + H2_CONN_IDLE_TIMEOUT);
            }
            next = conn.accept() => {
                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + H2_CONN_IDLE_TIMEOUT);
                match next {
                    Some(Ok((req, respond))) => {
                        let st = Arc::clone(&state);
                        let r_tx = revoke_tx.clone();
                        let r_rx = revoke_tx.subscribe();
                        let c_streams = Arc::clone(&conn_active_streams);
                        let c_ctrl = Arc::clone(&conn_active_ctrl);
                        tokio::spawn(async move {
                            dispatch_h2_request(
                                req,
                                respond,
                                st,
                                client_mtls_authed,
                                r_tx,
                                r_rx,
                                c_streams,
                                c_ctrl,
                            )
                            .await;
                        });
                    }
                    _ => break,
                }
            }
        }
    }
}

async fn resolve_decoy_response(
    method_is_get_or_head: bool,
    raw_path: &str,
    state: &ServerState,
) -> (StatusCode, &'static str, Bytes) {
    if !method_is_get_or_head {
        return (
            StatusCode::NOT_FOUND,
            "text/html; charset=utf-8",
            Bytes::from_static(NOT_FOUND_HTML.as_bytes()),
        );
    }
    let clean_path = raw_path.split('?').next().unwrap_or("/");
    if let Some(ref root) = state.decoy_dir {
        let rel_opt = if clean_path == "/" {
            Some("index.html".to_string())
        } else if let Some(stripped) = clean_path.strip_prefix('/') {
            if let Some(subdir) = stripped.strip_suffix('/') {
                if !subdir.is_empty() {
                    Some(format!("{subdir}/index.html"))
                } else {
                    None
                }
            } else if !stripped.is_empty() {
                Some(stripped.to_string())
            } else {
                None
            }
        } else {
            None
        };

        if let Some(rel) = rel_opt {
            if !rel.contains('\0')
                && !rel.contains('\\')
                && !rel
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            {
                let root_owned = root.clone();
                let loaded = tokio::task::spawn_blocking(move || -> Option<(&'static str, Bytes)> {
                    use std::io::Read;
                    let candidate = root_owned.join(&rel);
                    let canon = std::fs::canonicalize(&candidate).ok()?;
                    if !canon.starts_with(&root_owned) {
                        return None;
                    }
                    // Guard against blocking on FIFOs / non-regular special files before opening.
                    let pre_meta = std::fs::metadata(&canon).ok()?;
                    if !pre_meta.is_file() || pre_meta.len() > MAX_DECOY_BYTES {
                        return None;
                    }
                    let file = std::fs::File::open(&canon).ok()?;
                    // Re-verify metadata on the opened FD to eliminate stat-vs-read TOCTOU.
                    let fd_meta = file.metadata().ok()?;
                    if !fd_meta.is_file() || fd_meta.len() > MAX_DECOY_BYTES {
                        return None;
                    }
                    let cap = (fd_meta.len() as usize).min(MAX_DECOY_BYTES as usize);
                    let mut data = Vec::with_capacity(cap);
                    file.take(MAX_DECOY_BYTES + 1).read_to_end(&mut data).ok()?;
                    if (data.len() as u64) > MAX_DECOY_BYTES {
                        return None;
                    }
                    let ct = match canon
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(str::to_ascii_lowercase)
                        .as_deref()
                    {
                        Some("html" | "htm") => "text/html; charset=utf-8",
                        Some("css") => "text/css; charset=utf-8",
                        Some("js") => "application/javascript; charset=utf-8",
                        Some("json") => "application/json; charset=utf-8",
                        Some("svg") => "image/svg+xml",
                        Some("png") => "image/png",
                        Some("jpg" | "jpeg") => "image/jpeg",
                        Some("webp") => "image/webp",
                        Some("woff2") => "font/woff2",
                        Some("xml") => "application/xml; charset=utf-8",
                        Some("ico") => "image/x-icon",
                        Some("txt") => "text/plain; charset=utf-8",
                        _ => "application/octet-stream",
                    };
                    Some((ct, Bytes::from(data)))
                })
                .await;

                if let Ok(Some((ct, data))) = loaded {
                    return (StatusCode::OK, ct, data);
                }
            }
        }
    }
    if clean_path == "/" {
        (
            StatusCode::OK,
            "text/html; charset=utf-8",
            state.decoy_html.clone(),
        )
    } else {
        (
            StatusCode::NOT_FOUND,
            "text/html; charset=utf-8",
            Bytes::from_static(NOT_FOUND_HTML.as_bytes()),
        )
    }
}

fn parse_http1_request_line(first_line: &str) -> Option<(&str, &str)> {
    let mut parts = first_line.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if method.is_empty()
        || method.len() > 16
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    if target.is_empty()
        || !target.starts_with('/')
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return None;
    }
    Some((method, target))
}

fn parse_http1_request(header_bytes: &[u8]) -> Option<(&str, &str)> {
    let text = std::str::from_utf8(header_bytes).ok()?;
    let mut lines = text.split("\r\n");
    let first_line = lines.next()?;
    let (method, target) = parse_http1_request_line(first_line)?;
    for hdr_line in lines {
        if hdr_line.is_empty() {
            break;
        }
        let Some((name, _val)) = hdr_line.split_once(':') else {
            return None;
        };
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || b == b':')
        {
            return None;
        }
    }
    Some((method, target))
}

async fn serve_http1_decoy(
    mut stream: tokio_rustls::server::TlsStream<TcpStream>,
    state: Arc<ServerState>,
) {
    let mut req_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let mut header_end = None::<usize>;
    let mut early_bad_request = false;

    let read_res = tokio::time::timeout(Duration::from_secs(5), async {
        while req_buf.len() < MAX_HTTP1_REQ_BYTES {
            let to_read = (MAX_HTTP1_REQ_BYTES - req_buf.len()).min(tmp.len());
            let n = stream.read(&mut tmp[..to_read]).await?;
            if n == 0 {
                break;
            }
            req_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos);
                break;
            }
            // If a full first line has arrived and is already invalid HTTP/1.x, reject immediately.
            if let Some(lf_pos) = req_buf.iter().position(|&b| b == b'\n') {
                let first_line_bytes = if lf_pos > 0 && req_buf[lf_pos - 1] == b'\r' {
                    &req_buf[..lf_pos - 1]
                } else {
                    early_bad_request = true;
                    break;
                };
                match std::str::from_utf8(first_line_bytes) {
                    Ok(line) if parse_http1_request_line(line).is_some() => {}
                    _ => {
                        early_bad_request = true;
                        break;
                    }
                }
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    match read_res {
        Ok(Ok(())) => {}
        _ => return,
    }
    if req_buf.is_empty() {
        return;
    }

    let (status, content_type, body, is_head) = if early_bad_request {
        (
            StatusCode::BAD_REQUEST,
            "text/html; charset=utf-8",
            Bytes::from_static(BAD_REQUEST_HTML.as_bytes()),
            false,
        )
    } else if let Some(pos) = header_end {
        if let Some((method, req_path)) = parse_http1_request(&req_buf[..pos]) {
            let is_head = method == "HEAD";
            let (st, ct, b) =
                resolve_decoy_response(method == "GET" || is_head, req_path, &state).await;
            (st, ct, b, is_head)
        } else {
            (
                StatusCode::BAD_REQUEST,
                "text/html; charset=utf-8",
                Bytes::from_static(BAD_REQUEST_HTML.as_bytes()),
                false,
            )
        }
    } else {
        (
            StatusCode::BAD_REQUEST,
            "text/html; charset=utf-8",
            Bytes::from_static(BAD_REQUEST_HTML.as_bytes()),
            false,
        )
    };

    let status_line = match status {
        StatusCode::OK => "HTTP/1.1 200 OK",
        StatusCode::BAD_REQUEST => "HTTP/1.1 400 Bad Request",
        _ => "HTTP/1.1 404 Not Found",
    };
    let header = format!(
        "{status_line}\r\nContent-Type: {content_type}\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        let _ = stream.write_all(header.as_bytes()).await;
        if !is_head {
            let _ = stream.write_all(&body).await;
        }
        let _ = stream.shutdown().await;
    })
    .await;
}

async fn serve_h2_decoy(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    state: Arc<ServerState>,
    mut revoke_rx: watch::Receiver<bool>,
) {
    let is_head = req.method() == Method::HEAD;
    let is_get_head = req.method() == Method::GET || is_head;
    let path = req.uri().path().to_string();
    let (status, content_type, body) = resolve_decoy_response(is_get_head, &path, &state).await;
    let resp = Response::builder()
        .status(status)
        .header("content-type", content_type)
        .header("x-content-type-options", "nosniff")
        .header("content-length", body.len().to_string())
        .body(())
        .unwrap();
    if let Ok(mut send) = respond.send_response(resp, is_head) {
        if !is_head {
            let write_res = tokio::time::timeout(Duration::from_secs(10), async {
                if !body.is_empty() {
                    send_h2_chunk(&mut send, body, &mut revoke_rx).await?;
                }
                send.send_data(Bytes::new(), true).map_err(|_| ())
            })
            .await;
            if !matches!(write_res, Ok(Ok(()))) {
                send.send_reset(h2::Reason::CANCEL);
            }
        }
    }
}

fn build_dns_ips_reply(
    host: &str,
    ips: &[IpAddr],
    allow_loopback: bool,
    started: std::time::Instant,
) -> serde_json::Value {
    match validate_resolved_ips(ips, allow_loopback) {
        Ok(safe_ips) => {
            let ip_strs: Vec<String> = safe_ips.iter().map(ToString::to_string).collect();
            serde_json::json!({
                "ok": true,
                "host": host,
                "ips": ip_strs,
                "elapsed_ms": started.elapsed().as_millis().max(1) as u64,
            })
        }
        Err(_) => serde_json::json!({
            "ok": false,
            "host": host,
            "reason": "DNS resolved to forbidden IP",
        }),
    }
}

async fn send_dns_json_reply(
    mut respond: h2::server::SendResponse<Bytes>,
    reply_json: &serde_json::Value,
    revoke_rx: &mut watch::Receiver<bool>,
) {
    let bytes = Bytes::from(serde_json::to_vec(reply_json).unwrap_or_else(|_| b"{}".to_vec()));
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .header("x-content-type-options", "nosniff")
        .header("content-length", bytes.len().to_string())
        .body(())
        .unwrap();
    if let Ok(mut send) = respond.send_response(resp, false) {
        let write_res = tokio::time::timeout(Duration::from_secs(5), async {
            if !bytes.is_empty() {
                send_h2_chunk(&mut send, bytes, revoke_rx).await?;
            }
            send.send_data(Bytes::new(), true).map_err(|_| ())
        })
        .await;
        if !matches!(write_res, Ok(Ok(()))) {
            send.send_reset(h2::Reason::CANCEL);
        }
    }
}

async fn handle_dns_stream(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    state: Arc<ServerState>,
    mut revoke_rx: watch::Receiver<bool>,
) {
    if *revoke_rx.borrow() {
        respond.send_reset(h2::Reason::CANCEL);
        return;
    }

    let acquire_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let _dns_permit = loop {
        tokio::select! {
            biased;
            res = revoke_rx.changed() => {
                if res.is_err() || *revoke_rx.borrow() {
                    respond.send_reset(h2::Reason::CANCEL);
                    return;
                }
                continue;
            }
            res = tokio::time::timeout_at(
                acquire_deadline,
                Arc::clone(&state.dns_semaphore).acquire_owned(),
            ) => {
                match res {
                    Ok(Ok(permit)) => break permit,
                    _ => {
                        let reply_json = serde_json::json!({
                            "ok": false,
                            "reason": "remote DNS lookup capacity saturated",
                        });
                        send_dns_json_reply(respond, &reply_json, &mut revoke_rx).await;
                        return;
                    }
                }
            }
        }
    };

    let mut recv = req.into_body();
    let mut body = Vec::with_capacity(256);
    let body_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut body_too_large = false;
    let mut body_timed_out = false;
    loop {
        let next = tokio::select! {
            biased;
            res = revoke_rx.changed() => {
                if res.is_err() || *revoke_rx.borrow() {
                    respond.send_reset(h2::Reason::CANCEL);
                    return;
                }
                continue;
            }
            r = tokio::time::timeout_at(body_deadline, recv.data()) => r,
        };
        match next {
            Ok(Some(Ok(chunk))) => {
                let _ = recv.flow_control().release_capacity(chunk.len());
                if body.len().saturating_add(chunk.len()) > MAX_DNS_BODY_BYTES {
                    body_too_large = true;
                    break;
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Ok(Some(Err(_))) => {
                respond.send_reset(h2::Reason::CANCEL);
                return;
            }
            Err(_) => {
                body_timed_out = true;
                break;
            }
        }
    }

    if body_too_large {
        let reply_json = serde_json::json!({
            "ok": false,
            "reason": "DNS query body exceeds 1024 bytes",
        });
        send_dns_json_reply(respond, &reply_json, &mut revoke_rx).await;
        return;
    }
    if body_timed_out {
        let reply_json = serde_json::json!({
            "ok": false,
            "reason": "DNS query body timed out",
        });
        send_dns_json_reply(respond, &reply_json, &mut revoke_rx).await;
        return;
    }

    #[derive(Deserialize)]
    struct DnsReq {
        host: String,
    }
    let reply_json = match serde_json::from_slice::<DnsReq>(&body) {
        Ok(parsed) => match cm_proto::ssrf::validate_domain_name(&parsed.host) {
            Ok(host) => {
                let started = std::time::Instant::now();
                if state.test_target_override.is_some() {
                    let raw_ip = state
                        .egress_ip
                        .as_deref()
                        .unwrap_or("198.51.100.10");
                    match raw_ip.parse::<IpAddr>() {
                        Ok(ip) => build_dns_ips_reply(&host, &[ip], state.allow_loopback, started),
                        Err(_) => serde_json::json!({
                            "ok": false,
                            "host": host,
                            "reason": "remote DNS lookup failed",
                        }),
                    }
                } else {
                    let lookup_deadline = tokio::time::Instant::now() + state.dial_timeout;
                    let lookup_fut = tokio::net::lookup_host((host.as_str(), 443));
                    tokio::pin!(lookup_fut);
                    let lookup_res = loop {
                        tokio::select! {
                            biased;
                            res = revoke_rx.changed() => {
                                if res.is_err() || *revoke_rx.borrow() {
                                    respond.send_reset(h2::Reason::CANCEL);
                                    return;
                                }
                                continue;
                            }
                            r = tokio::time::timeout_at(lookup_deadline, &mut lookup_fut) => break r,
                        }
                    };
                    match lookup_res {
                        Ok(Ok(iter)) => {
                            let ips: Vec<IpAddr> = iter.map(|a| a.ip()).collect();
                            build_dns_ips_reply(&host, &ips, state.allow_loopback, started)
                        }
                        Ok(Err(_)) => serde_json::json!({
                            "ok": false,
                            "host": host,
                            "reason": "remote DNS lookup failed",
                        }),
                        Err(_) => serde_json::json!({
                            "ok": false,
                            "host": host,
                            "reason": "remote DNS lookup timed out",
                        }),
                    }
                }
            }
            Err(_) => serde_json::json!({
                "ok": false,
                "reason": "invalid or forbidden DNS host",
            }),
        },
        Err(_) => serde_json::json!({
            "ok": false,
            "reason": "malformed DNS query JSON",
        }),
    };

    send_dns_json_reply(respond, &reply_json, &mut revoke_rx).await;
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_h2_request(
    req: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    state: Arc<ServerState>,
    client_mtls_authed: bool,
    revoke_tx: watch::Sender<bool>,
    revoke_rx: watch::Receiver<bool>,
    conn_active_streams: Arc<AtomicU32>,
    conn_active_ctrl: Arc<AtomicU32>,
) {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    if method != Method::POST
        || (path != state.ctrl_path && path != state.tun_path && path != state.dns_path)
    {
        serve_h2_decoy(req, respond, state, revoke_rx).await;
        return;
    }

    if !state.is_authenticated(client_mtls_authed, &method, &path, &req) {
        serve_h2_decoy(req, respond, state, revoke_rx).await;
        return;
    }

    if path == state.ctrl_path {
        handle_control_stream(
            req,
            respond,
            state,
            revoke_tx,
            revoke_rx,
            conn_active_streams,
            conn_active_ctrl,
        )
        .await;
    } else if path == state.dns_path {
        handle_dns_stream(req, respond, state, revoke_rx).await;
    } else {
        handle_data_stream(req, respond, state, revoke_rx, conn_active_streams).await;
    }
}

struct CtrlStreamGuard(Arc<AtomicU32>);

impl CtrlStreamGuard {
    fn try_enter(counter: Arc<AtomicU32>) -> Option<Self> {
        counter
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(counter))
    }
}

impl Drop for CtrlStreamGuard {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

async fn handle_control_stream(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    state: Arc<ServerState>,
    revoke_tx: watch::Sender<bool>,
    mut revoke_rx: watch::Receiver<bool>,
    conn_active_streams: Arc<AtomicU32>,
    conn_active_ctrl: Arc<AtomicU32>,
) {
    if *revoke_rx.borrow() {
        respond.send_reset(h2::Reason::CANCEL);
        return;
    }
    let Some(_ctrl_guard) = CtrlStreamGuard::try_enter(conn_active_ctrl) else {
        respond.send_reset(h2::Reason::REFUSED_STREAM);
        return;
    };

    let mut recv = req.into_body();
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/octet-stream")
        .body(())
        .unwrap();
    let Ok(mut send) = respond.send_response(resp, false) else {
        return;
    };

    let mut frame_buf = Vec::with_capacity(1024);
    let mut greeted = false;

    loop {
        let next = tokio::select! {
            biased;
            res = revoke_rx.changed() => {
                if res.is_err() || *revoke_rx.borrow() {
                    break;
                }
                continue;
            }
            r = tokio::time::timeout(CTRL_IDLE_READ_TIMEOUT, recv.data()) => r,
        };
        let chunk = match next {
            Ok(Some(Ok(c))) => c,
            _ => break,
        };
        let _ = recv.flow_control().release_capacity(chunk.len());
        if frame_buf.len().saturating_add(chunk.len()) > 64 * 1024 {
            break;
        }
        frame_buf.extend_from_slice(&chunk);

        loop {
            match try_pop_control_frame(&mut frame_buf) {
                Ok(Some(msg)) => {
                    match msg {
                        ControlMessage::ClientHello(_hello) => {
                            greeted = true;
                            let reply = ControlMessage::ServerHello(ServerHello {
                                protocol: CM_PROTOCOL_VERSION,
                                server_version: SERVER_VERSION.to_string(),
                                node_id: state.node_id.clone(),
                                egress_ip: state.egress_ip.clone(),
                                egress_country: state.egress_country.clone(),
                                egress_asn: state.egress_asn.clone(),
                                egress_city: state.egress_city.clone(),
                                egress_isp: state.egress_isp.clone(),
                                max_streams: state.max_streams_per_conn,
                                heartbeat_interval_ms: 5_000,
                            });
                            if let Ok(encoded) = encode_control_frame(&reply) {
                                let write_ok = tokio::time::timeout(
                                    Duration::from_secs(10),
                                    send_h2_chunk(&mut send, Bytes::from(encoded), &mut revoke_rx),
                                )
                                .await;
                                if !matches!(write_ok, Ok(Ok(()))) {
                                    return;
                                }
                            }
                        }
                        ControlMessage::Ping(ping) if greeted => {
                            let pong = ControlMessage::Pong(ControlPong {
                                seq: ping.seq,
                                egress_ok: true,
                                egress_ip: state.egress_ip.clone(),
                                egress_country: state.egress_country.clone(),
                                egress_city: state.egress_city.clone(),
                                egress_isp: state.egress_isp.clone(),
                                active_streams: conn_active_streams.load(Ordering::Acquire),
                            });
                            if let Ok(encoded) = encode_control_frame(&pong) {
                                let write_ok = tokio::time::timeout(
                                    Duration::from_secs(10),
                                    send_h2_chunk(&mut send, Bytes::from(encoded), &mut revoke_rx),
                                )
                                .await;
                                if !matches!(write_ok, Ok(Ok(()))) {
                                    return;
                                }
                            }
                        }
                        ControlMessage::RevokeSession(_rev) => {
                            // Immediately kill ALL active upstream TCP tunnels on this session!
                            let _ = revoke_tx.send(true);
                            let _ = send.send_data(Bytes::new(), true);
                            return;
                        }
                        _ => {
                            return;
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
}

struct ActiveStreamGuard {
    state: Arc<ServerState>,
    conn_active_streams: Arc<AtomicU32>,
}

impl ActiveStreamGuard {
    fn enter(state: Arc<ServerState>, conn_active_streams: Arc<AtomicU32>) -> Self {
        state.active_streams.fetch_add(1, Ordering::AcqRel);
        conn_active_streams.fetch_add(1, Ordering::AcqRel);
        Self {
            state,
            conn_active_streams,
        }
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.conn_active_streams.fetch_sub(1, Ordering::AcqRel);
        self.state.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn send_tun_error_eof(
    send: &mut h2::SendStream<Bytes>,
    status: u8,
    revoke_rx: &mut watch::Receiver<bool>,
) {
    let reply = Bytes::copy_from_slice(&encode_tun_reply(status));
    let res = tokio::time::timeout(Duration::from_secs(5), async {
        send_h2_chunk(send, reply, revoke_rx).await?;
        send.send_data(Bytes::new(), true).map_err(|_| ())
    })
    .await;
    if !matches!(res, Ok(Ok(()))) {
        send.send_reset(h2::Reason::CANCEL);
    }
}

async fn handle_data_stream(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    state: Arc<ServerState>,
    mut revoke_rx: watch::Receiver<bool>,
    conn_active_streams: Arc<AtomicU32>,
) {
    if *revoke_rx.borrow() {
        respond.send_reset(h2::Reason::CANCEL);
        return;
    }

    let _guard = ActiveStreamGuard::enter(Arc::clone(&state), conn_active_streams);
    let mut recv = req.into_body();
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/octet-stream")
        .body(())
        .unwrap();
    let Ok(mut send) = respond.send_response(resp, false) else {
        return;
    };

    // 1. Read bounded binary TunOpenRequest header (<= MAX_TUN_HEADER_BYTES) with single deadline.
    //    Keep `hdr_buf` strictly capped at MAX_TUN_HEADER_BYTES and bound any pipelined tail bytes.
    let mut hdr_buf = Vec::with_capacity(128);
    let mut pipelined_tail = Vec::new();
    let hdr_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let (open_req, consumed) = loop {
        match try_decode_tun_open(&hdr_buf, state.allow_loopback) {
            Ok(Some(pair)) => break pair,
            Ok(None) => {}
            Err(ProtoError::SsrfBlocked(_)) => {
                send_tun_error_eof(&mut send, TUN_STATUS_POLICY_DENIED, &mut revoke_rx).await;
                return;
            }
            Err(_) => {
                send_tun_error_eof(&mut send, TUN_STATUS_INTERNAL_ERR, &mut revoke_rx).await;
                return;
            }
        }
        if hdr_buf.len() >= MAX_TUN_HEADER_BYTES {
            send_tun_error_eof(&mut send, TUN_STATUS_POLICY_DENIED, &mut revoke_rx).await;
            return;
        }
        let next_chunk = tokio::select! {
            biased;
            res = revoke_rx.changed() => {
                if res.is_err() || *revoke_rx.borrow() {
                    send.send_reset(h2::Reason::CANCEL);
                    return;
                }
                continue;
            }
            _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => return,
            res = tokio::time::timeout_at(hdr_deadline, recv.data()) => res,
        };
        match next_chunk {
            Ok(Some(Ok(chunk))) => {
                let _ = recv.flow_control().release_capacity(chunk.len());
                let space = MAX_TUN_HEADER_BYTES.saturating_sub(hdr_buf.len());
                let take = space.min(chunk.len());
                hdr_buf.extend_from_slice(&chunk[..take]);
                if chunk.len() > take {
                    let extra = &chunk[take..];
                    if pipelined_tail.len().saturating_add(extra.len()) > MAX_PIPELINED_BYTES {
                        send_tun_error_eof(&mut send, TUN_STATUS_POLICY_DENIED, &mut revoke_rx)
                            .await;
                        return;
                    }
                    pipelined_tail.extend_from_slice(extra);
                }
            }
            _ => return,
        }
    };

    let mut pipelined = hdr_buf.split_off(consumed);
    if !pipelined_tail.is_empty() {
        if pipelined.len().saturating_add(pipelined_tail.len()) > MAX_PIPELINED_BYTES {
            send_tun_error_eof(&mut send, TUN_STATUS_POLICY_DENIED, &mut revoke_rx).await;
            return;
        }
        pipelined.extend_from_slice(&pipelined_tail);
    }

    // 2. Enforce optional server-side destination port allowlist BEFORE DNS or dial!
    if !state.is_egress_port_allowed(open_req.target.port) {
        send_tun_error_eof(&mut send, TUN_STATUS_POLICY_DENIED, &mut revoke_rx).await;
        return;
    }

    // 3. Remote DNS resolution + mandatory post-DNS anti-SSRF IP validation!
    let resolved_addrs: Vec<SocketAddr> = if let Some(forced) = state.test_target_override {
        vec![forced]
    } else {
        let addrs = match &open_req.target.addr {
            TargetAddr::Ipv4(v4) => vec![SocketAddr::new(IpAddr::V4(*v4), open_req.target.port)],
            TargetAddr::Ipv6(v6) => vec![SocketAddr::new(IpAddr::V6(*v6), open_req.target.port)],
            TargetAddr::Domain(dom) => {
                let lookup_deadline = tokio::time::Instant::now() + state.dial_timeout;
                let lookup_fut = tokio::net::lookup_host((dom.as_str(), open_req.target.port));
                tokio::pin!(lookup_fut);
                let lookup_res = loop {
                    tokio::select! {
                        biased;
                        res = revoke_rx.changed() => {
                            if res.is_err() || *revoke_rx.borrow() {
                                send.send_reset(h2::Reason::CANCEL);
                                return;
                            }
                            continue;
                        }
                        _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => return,
                        r = tokio::time::timeout_at(lookup_deadline, &mut lookup_fut) => break r,
                    }
                };
                let mut addrs: Vec<SocketAddr> = match lookup_res {
                    Ok(Ok(iter)) => iter.collect(),
                    Ok(Err(_)) => {
                        send_tun_error_eof(&mut send, TUN_STATUS_DNS_FAIL, &mut revoke_rx).await;
                        return;
                    }
                    Err(_) => {
                        send_tun_error_eof(&mut send, TUN_STATUS_TIMEOUT, &mut revoke_rx).await;
                        return;
                    }
                };
                let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
                if validate_resolved_ips(&ips, state.allow_loopback).is_err() {
                    send_tun_error_eof(&mut send, TUN_STATUS_POLICY_DENIED, &mut revoke_rx).await;
                    return;
                }
                addrs.truncate(MAX_RESOLVED_ADDRS);
                addrs
            }
        };
        if verify_dial_addrs_ssrf(&addrs, state.allow_loopback).is_err() {
            send_tun_error_eof(&mut send, TUN_STATUS_POLICY_DENIED, &mut revoke_rx).await;
            return;
        }
        addrs
    };

    // 3. Connect upstream TCP with bounded per-address + total timeout (clean IPv6 -> IPv4 fallback)
    //    and instant revocation / RST_STREAM abort.
    let dial_deadline = tokio::time::Instant::now() + state.dial_timeout;
    let dial_fut = async {
        let mut last_err = None;
        let mut any_timed_out = false;
        for addr in resolved_addrs.iter().take(MAX_RESOLVED_ADDRS) {
            let now = tokio::time::Instant::now();
            if now >= dial_deadline {
                any_timed_out = true;
                break;
            }
            let remaining = dial_deadline.saturating_duration_since(now);
            let per_addr = remaining.min(PER_ADDR_DIAL_TIMEOUT);
            match tokio::time::timeout(per_addr, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => return Ok(s),
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => any_timed_out = true,
            }
        }
        if let Some(e) = last_err {
            Err((false, e))
        } else {
            Err((
                any_timed_out,
                std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream dial timed out"),
            ))
        }
    };
    tokio::pin!(dial_fut);

    let mut upstream = loop {
        tokio::select! {
            biased;
            res = revoke_rx.changed() => {
                if res.is_err() || *revoke_rx.borrow() {
                    send.send_reset(h2::Reason::CANCEL);
                    return;
                }
                continue;
            }
            _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => return,
            r = tokio::time::timeout_at(dial_deadline, &mut dial_fut) => {
                match r {
                    Ok(Ok(s)) => {
                        let _ = s.set_nodelay(true);
                        break s;
                    }
                    Ok(Err((false, _))) => {
                        send_tun_error_eof(&mut send, TUN_STATUS_CONNECT_REFUSED, &mut revoke_rx)
                            .await;
                        return;
                    }
                    Ok(Err((true, _))) | Err(_) => {
                        send_tun_error_eof(&mut send, TUN_STATUS_TIMEOUT, &mut revoke_rx).await;
                        return;
                    }
                }
            }
        }
    };

    if *revoke_rx.borrow() {
        drop(upstream);
        send.send_reset(h2::Reason::CANCEL);
        return;
    }

    // 4. Confirm tunnel open (`[0x01, 0x00]`) using flow-controlled send and flush any pipelined payload.
    let ok_reply = Bytes::copy_from_slice(&encode_tun_reply(TUN_STATUS_OK));
    let reply_res = tokio::time::timeout(
        Duration::from_secs(5),
        send_h2_chunk(&mut send, ok_reply, &mut revoke_rx),
    )
    .await;
    if !matches!(reply_res, Ok(Ok(()))) {
        send.send_reset(h2::Reason::CANCEL);
        return;
    }

    if !pipelined.is_empty() {
        let pipe_deadline = tokio::time::Instant::now() + state.dial_timeout;
        let write_fut = upstream.write_all(&pipelined);
        tokio::pin!(write_fut);
        loop {
            tokio::select! {
                biased;
                res = revoke_rx.changed() => {
                    if res.is_err() || *revoke_rx.borrow() {
                        send.send_reset(h2::Reason::CANCEL);
                        return;
                    }
                    continue;
                }
                _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => return,
                r = tokio::time::timeout_at(pipe_deadline, &mut write_fut) => {
                    match r {
                        Ok(Ok(())) => break,
                        _ => {
                            send.send_reset(h2::Reason::CANCEL);
                            return;
                        }
                    }
                }
            }
        }
    }

    // 5. Full-duplex HTTP/2 <-> TCP streaming with instant cancellation on `RevokeSession`,
    //    `RST_STREAM`, idle timeout (300s), and graceful half-close drain (2s).
    let (mut tcp_read, mut tcp_write) = upstream.into_split();
    let mut rev_up = revoke_rx.clone();
    let mut rev_down = revoke_rx;
    let stream_start = tokio::time::Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let up_activity = Arc::clone(&last_activity_ms);

    let mut up_task = tokio::spawn(async move {
        loop {
            let chunk_opt = tokio::select! {
                biased;
                res = rev_up.changed() => {
                    if res.is_err() || *rev_up.borrow() {
                        break;
                    }
                    continue;
                }
                c = recv.data() => c,
            };
            match chunk_opt {
                Some(Ok(data)) => {
                    let len = data.len();
                    if len > 0 {
                        up_activity.store(
                            stream_start.elapsed().as_millis() as u64,
                            Ordering::Release,
                        );
                        let write_fut = tcp_write.write_all(&data);
                        tokio::pin!(write_fut);
                        let write_ok = loop {
                            tokio::select! {
                                biased;
                                res = rev_up.changed() => {
                                    if res.is_err() || *rev_up.borrow() {
                                        break false;
                                    }
                                    continue;
                                }
                                r = &mut write_fut => break r.is_ok(),
                            }
                        };
                        if !write_ok {
                            break;
                        }
                    }
                    let _ = recv.flow_control().release_capacity(len);
                }
                Some(Err(_)) => break,
                None => {
                    let _ = tcp_write.shutdown().await;
                    break;
                }
            }
        }
    });

    let mut buf = vec![0u8; 32 * 1024];
    let idle_sleep = tokio::time::sleep(Duration::from_millis(TUN_IDLE_TIMEOUT_MS));
    tokio::pin!(idle_sleep);
    let mut up_finished = false;

    loop {
        let read_res = tokio::select! {
            biased;
            res = rev_down.changed() => {
                if res.is_err() || *rev_down.borrow() {
                    send.send_reset(h2::Reason::CANCEL);
                    break;
                }
                continue;
            }
            _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => {
                break;
            }
            _ = &mut idle_sleep => {
                let now_ms = stream_start.elapsed().as_millis() as u64;
                let last_ms = last_activity_ms.load(Ordering::Acquire);
                let idle_ms = now_ms.saturating_sub(last_ms);
                if idle_ms >= TUN_IDLE_TIMEOUT_MS {
                    send.send_reset(h2::Reason::CANCEL);
                    break;
                }
                let next_wait = TUN_IDLE_TIMEOUT_MS.saturating_sub(idle_ms).max(1);
                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + Duration::from_millis(next_wait));
                continue;
            }
            r = tcp_read.read(&mut buf) => r,
        };
        match read_res {
            Ok(0) => {
                let _ = send.send_data(Bytes::new(), true);
                let grace_deadline = tokio::time::Instant::now() + TUN_HALF_CLOSE_GRACE;
                loop {
                    tokio::select! {
                        biased;
                        res = rev_down.changed() => {
                            if res.is_err() || *rev_down.borrow() {
                                break;
                            }
                            continue;
                        }
                        _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => {
                            break;
                        }
                        r = tokio::time::timeout_at(grace_deadline, &mut up_task) => {
                            if r.is_ok() {
                                up_finished = true;
                            }
                            break;
                        }
                    }
                }
                break;
            }
            Ok(n) => {
                last_activity_ms.store(
                    stream_start.elapsed().as_millis() as u64,
                    Ordering::Release,
                );
                if send_h2_chunk(&mut send, Bytes::copy_from_slice(&buf[..n]), &mut rev_down)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(_) => {
                send.send_reset(h2::Reason::CANCEL);
                break;
            }
        }
    }

    if !up_finished {
        up_task.abort();
        let _ = up_task.await;
    }
}

async fn send_h2_chunk(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    revoke_rx: &mut watch::Receiver<bool>,
) -> Result<(), ()> {
    while !data.is_empty() {
        if *revoke_rx.borrow() {
            send.send_reset(h2::Reason::CANCEL);
            return Err(());
        }
        send.reserve_capacity(data.len());
        let cap = tokio::select! {
            biased;
            res = revoke_rx.changed() => {
                if res.is_err() || *revoke_rx.borrow() {
                    send.send_reset(h2::Reason::CANCEL);
                    return Err(());
                }
                continue;
            }
            c = std::future::poll_fn(|cx| send.poll_capacity(cx)) => {
                match c {
                    Some(Ok(n)) if n > 0 => n,
                    _ => return Err(()),
                }
            }
        };
        let chunk = data.split_to(cap.min(data.len()));
        if send.send_data(chunk, false).is_err() {
            return Err(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cm_proto::cert::{generate_ed25519_cert, PinnedSpkiServerVerifier};
    use cm_proto::ssrf::ValidatedTarget;
    use cm_proto::wire::{
        decode_tun_reply, encode_tun_open, ClientHello, ControlPing, TunOpenRequest,
        TUN_ATYP_IPV6, TUN_CMD_TCP_CONNECT, TUN_HEADER_VERSION,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio_rustls::TlsConnector;

    fn test_server_config() -> (ServerConfig, String, cm_proto::cert::GeneratedCert) {
        let srv_cert = generate_ed25519_cert(
            "cm-unit.local",
            &["cm-unit.local"],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            true,
        )
        .unwrap();
        let cli_cert = generate_ed25519_cert("cm-unit-client", &[], &[], false).unwrap();
        let cfg = ServerConfig {
            listen: "127.0.0.1:0".into(),
            node_id: "unit-node-01".into(),
            tls_cert_pem: srv_cert.cert_pem.clone(),
            tls_key_pem: String::from_utf8(srv_cert.key_pem.expose().to_vec()).unwrap(),
            secret_prefix: "cm_unit_secret_12345".into(),
            allowed_client_spki_sha256: vec![cli_cert.spki_sha256_hex.clone()],
            psk_keys: vec![],
            decoy_html: DEFAULT_DECOY_HTML.into(),
            decoy_dir: None,
            egress_ip: Some("198.51.100.88".into()),
            egress_country: Some("US".into()),
            egress_asn: Some("AS64512".into()),
            max_streams_per_conn: 64,
            dial_timeout_ms: 3_000,
            allow_loopback_egress_for_tests: true,
            test_target_override: None,
        };
        (cfg, srv_cert.spki_sha256_hex, cli_cert)
    }

    fn test_client_connector(
        server_spki: &str,
        cli_cert: &cm_proto::cert::GeneratedCert,
    ) -> TlsConnector {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(PinnedSpkiServerVerifier::new(server_spki, false).unwrap());
        let certs = parse_certs_pem(cli_cert.cert_pem.as_bytes()).unwrap();
        let key = parse_private_key_pem(cli_cert.key_pem.expose()).unwrap();
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(certs, key)
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        TlsConnector::from(Arc::new(cfg))
    }

    #[test]
    fn verify_dial_addrs_ssrf_blocks_ipv4_mapped_ipv6_strictly() {
        for bad in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
            "::ffff:0.0.0.0",
            "127.0.0.1",
            "::1",
            "fd00:ec2::254",
        ] {
            let addr = SocketAddr::new(bad.parse().unwrap(), 443);
            assert!(
                verify_dial_addrs_ssrf(&[addr], false).is_err(),
                "expected SSRF block for {bad}"
            );
        }
        // Even with allow_loopback=true, IPv4-mapped loopback ::ffff:127.0.0.1 is blocked!
        let mapped_lo = SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), 443);
        assert!(verify_dial_addrs_ssrf(&[mapped_lo], true).is_err());

        // Public IPv4, public IPv6, and IPv4-mapped public IPv4 pass.
        for good in ["198.51.100.10", "2606:4700:4700::1111", "::ffff:1.1.1.1"] {
            let addr = SocketAddr::new(good.parse().unwrap(), 443);
            assert!(
                verify_dial_addrs_ssrf(&[addr], false).is_ok(),
                "expected allowed dial addr {good}"
            );
        }
    }

    #[test]
    fn server_config_v2_json_backward_compatibility() {
        let (base, _, _) = test_server_config();
        let legacy_json = serde_json::to_string(&base).unwrap();
        let v2: ServerConfigV2 = serde_json::from_str(&legacy_json).unwrap();
        assert_eq!(v2.hardening, ServerHardeningOptions::default());

        let mut val: serde_json::Value = serde_json::from_str(&legacy_json).unwrap();
        val["egress_city"] = serde_json::json!("Los Angeles");
        val["egress_isp"] = serde_json::json!("AT&T Fiber");
        val["allowed_egress_ports"] = serde_json::json!([443, 8443]);
        let v2_ext: ServerConfigV2 = serde_json::from_value(val).unwrap();
        assert_eq!(v2_ext.hardening.egress_city.as_deref(), Some("Los Angeles"));
        assert_eq!(v2_ext.hardening.egress_isp.as_deref(), Some("AT&T Fiber"));
        assert_eq!(v2_ext.hardening.allowed_egress_ports, vec![443, 8443]);
    }

    #[tokio::test]
    async fn server_hardening_options_enforces_port_allowlist_city_isp_and_mapped_ssrf() {
        let (cfg_bad, _, _) = test_server_config();
        assert!(start_server_with_options(
            cfg_bad.clone(),
            ServerHardeningOptions {
                egress_city: None,
                egress_isp: None,
                allowed_egress_ports: vec![443, 0],
            }
        )
        .await
        .is_err());
        assert!(start_server_with_options(
            cfg_bad,
            ServerHardeningOptions {
                egress_city: Some("Tokyo\r\n".into()),
                egress_isp: None,
                allowed_egress_ports: vec![],
            }
        )
        .await
        .is_err());

        // Start a local echo server on an allowed ephemeral port.
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = sock.read(&mut buf).await {
                        let _ = sock.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        // Start a second echo server on a disallowed port to prove port allowlist blocks it.
        let denied_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let denied_port = denied_listener.local_addr().unwrap().port();

        let (cfg, spki, cli_cert) = test_server_config();
        let srv = start_server_with_options(
            cfg,
            ServerHardeningOptions {
                egress_city: Some("San Jose".into()),
                egress_isp: Some("Sonic Residential".into()),
                allowed_egress_ports: vec![echo_port],
            },
        )
        .await
        .unwrap();

        let tcp = TcpStream::connect(srv.local_addr()).await.unwrap();
        let connector = test_client_connector(&spki, &cli_cert);
        let sni = rustls_pki_types::ServerName::try_from("cm-unit.local").unwrap();
        let tls = connector.connect(sni, tcp).await.unwrap();
        let (mut send_req, h2_conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        // 1. Control stream returns egress_city & egress_isp on ServerHello and ControlPong.
        let ctrl_req = Request::builder()
            .method(Method::POST)
            .uri("https://cm-unit.local/cm_unit_secret_12345/ctrl")
            .body(())
            .unwrap();
        let (ctrl_resp_fut, mut ctrl_send) = send_req.send_request(ctrl_req, false).unwrap();
        let hello = ControlMessage::ClientHello(ClientHello {
            protocol: CM_PROTOCOL_VERSION,
            session_id: "unit_session_0001".into(),
            client_version: "0.8.0".into(),
            max_streams: 32,
        });
        ctrl_send
            .send_data(Bytes::from(encode_control_frame(&hello).unwrap()), false)
            .unwrap();
        let mut ctrl_recv = ctrl_resp_fut.await.unwrap().into_body();
        let mut buf = Vec::new();
        let sh = loop {
            if let Some(m) = try_pop_control_frame(&mut buf).unwrap() {
                break m;
            }
            let c = ctrl_recv.data().await.unwrap().unwrap();
            buf.extend_from_slice(&c);
        };
        match sh {
            ControlMessage::ServerHello(h) => {
                assert_eq!(h.egress_city.as_deref(), Some("San Jose"));
                assert_eq!(h.egress_isp.as_deref(), Some("Sonic Residential"));
            }
            other => panic!("expected ServerHello, got {other:?}"),
        }

        let ping = ControlMessage::Ping(ControlPing {
            seq: 9,
            client_mono_ns: 12345,
        });
        ctrl_send
            .send_data(Bytes::from(encode_control_frame(&ping).unwrap()), false)
            .unwrap();
        let pong = loop {
            if let Some(m) = try_pop_control_frame(&mut buf).unwrap() {
                break m;
            }
            let c = ctrl_recv.data().await.unwrap().unwrap();
            buf.extend_from_slice(&c);
        };
        match pong {
            ControlMessage::Pong(p) => {
                assert_eq!(p.seq, 9);
                assert_eq!(p.egress_city.as_deref(), Some("San Jose"));
                assert_eq!(p.egress_isp.as_deref(), Some("Sonic Residential"));
            }
            other => panic!("expected Pong, got {other:?}"),
        }

        // 2. Allowed port succeeds on /tun.
        let ok_req = Request::builder()
            .method(Method::POST)
            .uri("https://cm-unit.local/cm_unit_secret_12345/tun")
            .body(())
            .unwrap();
        let (ok_resp_fut, mut ok_send) = send_req.send_request(ok_req, false).unwrap();
        let open_ok = encode_tun_open(&TunOpenRequest {
            target: ValidatedTarget {
                addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            },
            flags: 0,
        })
        .unwrap();
        ok_send.send_data(Bytes::from(open_ok), false).unwrap();
        ok_send.send_data(Bytes::from_static(b"PING"), true).unwrap();
        let mut ok_recv = ok_resp_fut.await.unwrap().into_body();
        let mut ok_bytes = Vec::new();
        while let Some(Ok(c)) = ok_recv.data().await {
            ok_bytes.extend_from_slice(&c);
        }
        assert_eq!(decode_tun_reply([ok_bytes[0], ok_bytes[1]]).unwrap(), TUN_STATUS_OK);
        assert_eq!(&ok_bytes[2..], b"PING");

        // 3. Disallowed port is rejected fail-closed with TUN_STATUS_POLICY_DENIED.
        let deny_req = Request::builder()
            .method(Method::POST)
            .uri("https://cm-unit.local/cm_unit_secret_12345/tun")
            .body(())
            .unwrap();
        let (deny_resp_fut, mut deny_send) = send_req.send_request(deny_req, false).unwrap();
        let open_deny = encode_tun_open(&TunOpenRequest {
            target: ValidatedTarget {
                addr: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
                port: denied_port,
            },
            flags: 0,
        })
        .unwrap();
        deny_send.send_data(Bytes::from(open_deny), true).unwrap();
        let mut deny_recv = deny_resp_fut.await.unwrap().into_body();
        let mut deny_bytes = Vec::new();
        while let Some(Ok(c)) = deny_recv.data().await {
            deny_bytes.extend_from_slice(&c);
        }
        assert_eq!(
            decode_tun_reply([deny_bytes[0], deny_bytes[1]]).unwrap(),
            TUN_STATUS_POLICY_DENIED
        );

        // 4. Raw binary IPv4-mapped IPv6 ::ffff:127.0.0.1 on allowed port is still blocked by SSRF!
        let mapped_req = Request::builder()
            .method(Method::POST)
            .uri("https://cm-unit.local/cm_unit_secret_12345/tun")
            .body(())
            .unwrap();
        let (mapped_resp_fut, mut mapped_send) = send_req.send_request(mapped_req, false).unwrap();
        let mapped_v6: Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
        let mut raw_hdr = Vec::with_capacity(23);
        raw_hdr.push(TUN_HEADER_VERSION);
        raw_hdr.push(TUN_CMD_TCP_CONNECT);
        raw_hdr.push(TUN_ATYP_IPV6);
        raw_hdr.push(16);
        raw_hdr.extend_from_slice(&mapped_v6.octets());
        raw_hdr.extend_from_slice(&echo_port.to_be_bytes());
        raw_hdr.push(0);
        mapped_send.send_data(Bytes::from(raw_hdr), true).unwrap();
        let mut mapped_recv = mapped_resp_fut.await.unwrap().into_body();
        let mut mapped_bytes = Vec::new();
        while let Some(Ok(c)) = mapped_recv.data().await {
            mapped_bytes.extend_from_slice(&c);
        }
        assert_eq!(
            decode_tun_reply([mapped_bytes[0], mapped_bytes[1]]).unwrap(),
            TUN_STATUS_POLICY_DENIED
        );

        drop(denied_listener);
        srv.shutdown().await;
    }
}

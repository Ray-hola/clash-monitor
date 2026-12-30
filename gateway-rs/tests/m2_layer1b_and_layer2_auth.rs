//! M2 integration tests covering Layer-2 (`layer2.rs`), Listener 1B
//! (`internal_proxy.rs`), and the shared linearizable `Gate` (`gate.rs`).
//!
//! Verifies:
//! - Mock authenticated RFC 1928 / RFC 1929 SOCKS5 and HTTP CONNECT upstreams
//! - Unauthenticated (`0x00`), `0xFF`, and bad-password (`0x01`) upstream rejection
//! - HTTP `CONNECT` and SOCKS5 `0x00` -> RFC 1929 SOCKS5 `0x02` + `ATYP=0x03`
//! - `Proxy-Authorization` stripping on both Layer 2 and Listener 1B
//! - `405 Method Not Allowed` on plaintext HTTP methods
//! - Loopback, unspecified, link-local, RFC 1918, non-443, and IP-literal rejection
//! - Zero `407 Proxy Authentication Required` / `Proxy-Authenticate` leakage from upstream
//! - Listener 1B constant-time Basic Auth and `Updater` / `Resolver` / `Checks` allowlists
//! - 32-pending slot isolation in Listener 1B (saturation never starves Listener 1A)
//! - Shared `Gate` revocation, sleep-advancing expiry, and `AuditPaused` preservation

use base64::Engine as _;
use cfc_gateway::clock::VirtualClock;
use cfc_gateway::gate::{FencePhase, Gate, GateConfig};
use cfc_gateway::internal_proxy::{
    InternalAllowlist, InternalProxyConfig, InternalProxyError, InternalProxyServer,
    InternalScope, InternalScopeTokens, MAX_CONNECT_HEADERS, MAX_INTERNAL_PENDING,
};
use cfc_gateway::ipc::SessionSecret;
use cfc_gateway::layer2::{
    establish_upstream, is_forbidden_proxy_auth_header, parse_connect_authority,
    parse_connect_request, sanitize_upstream_http_status, socks5_connect_authenticated, Layer2Error,
    ParseConnectOutcome, ProxyCredentials, TargetAddr, TargetHost, UpstreamMode,
    HTTP_200_ESTABLISHED, HTTP_405_RESPONSE, MAX_CONNECT_HEADER_BYTES,
    SOCKS5_ATYP_DOMAIN, SOCKS5_ATYP_IPV4, SOCKS5_ATYP_IPV6, SOCKS5_AUTH_NONE,
    SOCKS5_AUTH_NO_ACCEPTABLE, SOCKS5_AUTH_STATUS_OK, SOCKS5_AUTH_USERPASS, SOCKS5_CMD_BIND,
    SOCKS5_CMD_CONNECT, SOCKS5_CMD_UDP_ASSOCIATE, SOCKS5_REP_COMMAND_NOT_SUPPORTED,
    SOCKS5_REP_NOT_ALLOWED, SOCKS5_REP_SUCCEEDED, SOCKS5_USERPASS_VERSION, SOCKS5_VERSION,
};
use cfc_gateway::types::{NS_PER_MS, NS_PER_SEC};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

// ---------------------------------------------------------------------------
// Shared Mock Helpers
// ---------------------------------------------------------------------------

fn test_proxy_creds() -> Arc<ProxyCredentials> {
    let pass = SessionSecret::from_str_checked(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .expect("valid 256-bit hex secret");
    Arc::new(
        ProxyCredentials::new("cm-session-user-0123456789abcdef", pass)
            .expect("valid proxy credentials"),
    )
}

fn test_scope_tokens() -> Arc<InternalScopeTokens> {
    Arc::new(InternalScopeTokens::new(
        SessionSecret::from_str_checked("resolver-secret-aaaaaaaaaaaaaaaaaaaaaaaaaaaa0001")
            .unwrap(),
        SessionSecret::from_str_checked("checks-secret-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb0002")
            .unwrap(),
        SessionSecret::from_str_checked("updater-secret-ccccccccccccccccccccccccccccc0003")
            .unwrap(),
    ))
}

async fn spawn_tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, (server, _)) = tokio::try_join!(TcpStream::connect(addr), listener.accept())
        .expect("loopback tcp pair");
    (client, server)
}

fn find_crlf_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

async fn read_http_response_head(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .expect("timed out reading HTTP response")
            .expect("HTTP response read error");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if find_crlf_header_end(&buf).is_some() {
            break;
        }
    }
    String::from_utf8(buf).expect("HTTP response must be UTF-8")
}

#[derive(Clone)]
struct MockSocks5Config {
    expected_user: String,
    expected_pass: String,
    force_method_reply: Option<u8>,
    force_auth_status: Option<u8>,
    force_connect_rep: u8,
    bound_addr_bytes: Vec<u8>,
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
struct ObservedSocks5Conn {
    bytes_received: usize,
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
) -> (u16, JoinHandle<ObservedSocks5Conn>) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut obs = ObservedSocks5Conn {
            bytes_received: 0,
            offered_methods: Vec::new(),
            auth_user: None,
            auth_pass: None,
            cmd: None,
            atyp: None,
            target_host: None,
            target_port: None,
        };

        let mut hdr = [0u8; 2];
        if sock.read_exact(&mut hdr).await.is_err() {
            return obs;
        }
        obs.bytes_received += 2;
        assert_eq!(hdr[0], SOCKS5_VERSION);
        let mut methods = vec![0u8; hdr[1] as usize];
        if sock.read_exact(&mut methods).await.is_err() {
            return obs;
        }
        obs.bytes_received += methods.len();
        obs.offered_methods = methods.clone();

        let selected = cfg.force_method_reply.unwrap_or_else(|| {
            if methods.contains(&SOCKS5_AUTH_USERPASS) {
                SOCKS5_AUTH_USERPASS
            } else {
                SOCKS5_AUTH_NO_ACCEPTABLE
            }
        });
        let _ = sock.write_all(&[SOCKS5_VERSION, selected]).await;
        let _ = sock.flush().await;
        if selected != SOCKS5_AUTH_USERPASS {
            return obs;
        }

        let mut auth_hdr = [0u8; 2];
        if sock.read_exact(&mut auth_hdr).await.is_err() {
            return obs;
        }
        obs.bytes_received += 2;
        assert_eq!(auth_hdr[0], SOCKS5_USERPASS_VERSION);
        let mut uname = vec![0u8; auth_hdr[1] as usize];
        sock.read_exact(&mut uname).await.unwrap();
        obs.bytes_received += uname.len();

        let mut plen = [0u8; 1];
        sock.read_exact(&mut plen).await.unwrap();
        obs.bytes_received += 1;
        let mut passwd = vec![0u8; plen[0] as usize];
        sock.read_exact(&mut passwd).await.unwrap();
        obs.bytes_received += passwd.len();

        let u_str = String::from_utf8(uname).unwrap();
        let p_str = String::from_utf8(passwd).unwrap();
        let auth_ok = u_str == cfg.expected_user && p_str == cfg.expected_pass;
        obs.auth_user = Some(u_str);
        obs.auth_pass = Some(p_str);

        let status = cfg
            .force_auth_status
            .unwrap_or(if auth_ok { SOCKS5_AUTH_STATUS_OK } else { 0x01 });
        let _ = sock.write_all(&[SOCKS5_USERPASS_VERSION, status]).await;
        let _ = sock.flush().await;
        if status != SOCKS5_AUTH_STATUS_OK {
            return obs;
        }

        let mut req_hdr = [0u8; 4];
        if sock.read_exact(&mut req_hdr).await.is_err() {
            return obs;
        }
        obs.bytes_received += 4;
        assert_eq!(req_hdr[0], SOCKS5_VERSION);
        assert_eq!(req_hdr[2], 0x00);
        obs.cmd = Some(req_hdr[1]);
        obs.atyp = Some(req_hdr[3]);

        let host_str = match req_hdr[3] {
            SOCKS5_ATYP_IPV4 => {
                let mut b = [0u8; 4];
                sock.read_exact(&mut b).await.unwrap();
                obs.bytes_received += 4;
                Ipv4Addr::from(b).to_string()
            }
            SOCKS5_ATYP_IPV6 => {
                let mut b = [0u8; 16];
                sock.read_exact(&mut b).await.unwrap();
                obs.bytes_received += 16;
                Ipv6Addr::from(b).to_string()
            }
            SOCKS5_ATYP_DOMAIN => {
                let mut l = [0u8; 1];
                sock.read_exact(&mut l).await.unwrap();
                let mut d = vec![0u8; l[0] as usize];
                sock.read_exact(&mut d).await.unwrap();
                obs.bytes_received += 1 + d.len();
                String::from_utf8(d).unwrap()
            }
            other => panic!("unexpected ATYP 0x{other:02x}"),
        };

        let mut port_be = [0u8; 2];
        sock.read_exact(&mut port_be).await.unwrap();
        obs.bytes_received += 2;
        obs.target_host = Some(host_str);
        obs.target_port = Some(u16::from_be_bytes(port_be));

        let mut reply = vec![SOCKS5_VERSION, cfg.force_connect_rep, 0x00];
        reply.extend_from_slice(&cfg.bound_addr_bytes);
        let _ = sock.write_all(&reply).await;
        let _ = sock.flush().await;

        if cfg.force_connect_rep == SOCKS5_REP_SUCCEEDED && cfg.echo_after_connect {
            let mut buf = [0u8; 4096];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        obs.bytes_received += n;
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = sock.shutdown().await;
        }
        obs
    });
    (port, handle)
}

async fn spawn_mock_http_upstream(
    response_head: &'static [u8],
) -> (u16, oneshot::Receiver<String>, JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (hdr_tx, hdr_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 512];
        while find_crlf_header_end(&req_buf).is_none() {
            let Ok(n) = sock.read(&mut tmp).await else {
                return;
            };
            if n == 0 {
                return;
            }
            req_buf.extend_from_slice(&tmp[..n]);
        }
        let _ = hdr_tx.send(String::from_utf8_lossy(&req_buf).into_owned());
        if sock.write_all(response_head).await.is_err() {
            return;
        }
        let mut echo = [0u8; 4096];
        loop {
            match sock.read(&mut echo).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sock.write_all(&echo[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = sock.shutdown().await;
    });
    (port, hdr_rx, task)
}

// ---------------------------------------------------------------------------
// 1. Layer-2 CONNECT / SOCKS5 -> RFC 1929 SOCKS5 ATYP=0x03 & Auth Stripping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn layer2_connect_to_rfc1929_socks5_atyp_domain_strips_proxy_auth_via_gate() {
    let creds = test_proxy_creds();
    let mut mock_cfg = MockSocks5Config::accepting(&creds);
    // Use ATYP=0x03 domain bound address to verify bound address draining on Layer 2.
    let mut bnd = vec![SOCKS5_ATYP_DOMAIN, 11];
    bnd.extend_from_slice(b"bnd.example");
    bnd.extend_from_slice(&17893u16.to_be_bytes());
    mock_cfg.bound_addr_bytes = bnd;

    let (socks_port, socks_handle) = spawn_mock_socks5_server(mock_cfg).await;
    let clock = Arc::new(VirtualClock::from_secs(1_000));
    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ManagedAuth {
            port: socks_port,
            creds: Arc::clone(&creds),
        })
        .with_clock(clock.clone()),
    );
    assert!(gate.permit(2_000 * NS_PER_SEC, "m2 layer2 connect test"));

    let listener = Gate::bind_loopback(0).await.unwrap();
    let addr_1a = listener.local_addr().unwrap();
    let gate_srv = Arc::clone(&gate);
    let srv_task = tokio::spawn(async move {
        let _ = gate_srv.serve_listener(listener).await;
    });

    // Verify pure parser strips Proxy-Authorization unconditionally.
    let raw_req = b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\
Host: api.anthropic.com:443\r\n\
Proxy-Authorization: Basic Y2xpZW50LXRva2VuOnNlY3JldC1wYXNz\r\n\
X-Client-Header: keep-me\r\n\
\r\n";
    let ParseConnectOutcome::Complete(parsed) = parse_connect_request(raw_req).unwrap() else {
        panic!("expected Complete parsed CONNECT");
    };
    assert_eq!(parsed.stripped_proxy_auth_count, 1);
    assert_eq!(
        parsed.target,
        TargetAddr {
            host: TargetHost::Domain("api.anthropic.com".to_owned()),
            port: 443,
        }
    );
    assert!(!parsed
        .sanitized_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization")));

    // End-to-end through Listener 1A (`Gate::serve_listener`).
    let mut client = TcpStream::connect(addr_1a).await.unwrap();
    client.write_all(raw_req).await.unwrap();

    let mut resp = vec![0u8; HTTP_200_ESTABLISHED.len()];
    client.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, HTTP_200_ESTABLISHED);

    let payload = b"m2-layer2-tunnel-payload-no-proxy-auth-leak";
    client.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, payload);

    drop(client);
    let obs = tokio::time::timeout(Duration::from_secs(2), socks_handle)
        .await
        .expect("mock socks5 server should exit after client EOF")
        .unwrap();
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

    gate.close("done");
    let _ = srv_task.await;
}

#[tokio::test]
async fn layer2_socks5_noauth_client_bridges_to_rfc1929_and_rejects_bind_udp() {
    let creds = test_proxy_creds();
    let (socks_port, socks_handle) =
        spawn_mock_socks5_server(MockSocks5Config::accepting(&creds)).await;
    let clock = Arc::new(VirtualClock::from_secs(1_000));
    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ManagedAuth {
            port: socks_port,
            creds: Arc::clone(&creds),
        })
        .with_clock(clock),
    );
    assert!(gate.permit(2_000 * NS_PER_SEC, "socks5 bridge test"));

    let listener = Gate::bind_loopback(0).await.unwrap();
    let addr_1a = listener.local_addr().unwrap();
    let gate_srv = Arc::clone(&gate);
    let srv_task = tokio::spawn(async move {
        let _ = gate_srv.serve_listener(listener).await;
    });

    // 1. SOCKS5 0x00 client -> upstream RFC 1929 0x02 CMD=0x01 ATYP=0x03.
    let mut client = TcpStream::connect(addr_1a).await.unwrap();
    client
        .write_all(&[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_NONE])
        .await
        .unwrap();
    let mut method_rep = [0u8; 2];
    client.read_exact(&mut method_rep).await.unwrap();
    assert_eq!(method_rep, [SOCKS5_VERSION, SOCKS5_AUTH_NONE]);

    let mut req = vec![
        SOCKS5_VERSION,
        SOCKS5_CMD_CONNECT,
        0x00,
        SOCKS5_ATYP_DOMAIN,
        9,
    ];
    req.extend_from_slice(b"claude.ai");
    req.extend_from_slice(&443u16.to_be_bytes());
    client.write_all(&req).await.unwrap();

    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[0], SOCKS5_VERSION);
    assert_eq!(rep[1], SOCKS5_REP_SUCCEEDED);

    client.write_all(b"s5-bridge-ok").await.unwrap();
    let mut echoed = [0u8; 12];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"s5-bridge-ok");
    drop(client);

    let obs = socks_handle.await.unwrap();
    assert_eq!(obs.offered_methods, vec![SOCKS5_AUTH_USERPASS]);
    assert_eq!(obs.cmd, Some(SOCKS5_CMD_CONNECT));
    assert_eq!(obs.atyp, Some(SOCKS5_ATYP_DOMAIN));
    assert_eq!(obs.target_host.as_deref(), Some("claude.ai"));
    assert_eq!(obs.target_port, Some(443));

    // 2. Reject BIND (0x02) and UDP ASSOCIATE (0x03) with REP=0x07 via establish_upstream.
    let mode = UpstreamMode::ManagedAuth {
        port: 1,
        creds: Arc::clone(&creds),
    };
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
        let mut r = [0u8; 10];
        c.read_exact(&mut r).await.unwrap();
        assert_eq!(r[0], SOCKS5_VERSION);
        assert_eq!(r[1], SOCKS5_REP_COMMAND_NOT_SUPPORTED);
        assert_eq!(
            t.await.unwrap().unwrap_err(),
            Layer2Error::UnsupportedSocks5Command(bad_cmd)
        );
    }

    gate.close("done");
    let _ = srv_task.await;
}

// ---------------------------------------------------------------------------
// 2. Layer-2 Unauth Upstream Reject, 405 Plaintext, Loopback Reject, No 407 Leak
// ---------------------------------------------------------------------------

#[tokio::test]
async fn layer2_rejects_unauthenticated_upstream_and_never_leaks_407() {
    let creds = test_proxy_creds();
    let target = TargetAddr::parse_authority("api.anthropic.com:443").unwrap();

    // Case A: Upstream replies 0x00 (unauthenticated) when 0x02 required -> fail closed!
    let mut cfg_unauth = MockSocks5Config::accepting(&creds);
    cfg_unauth.force_method_reply = Some(SOCKS5_AUTH_NONE);
    let (p_unauth, h_unauth) = spawn_mock_socks5_server(cfg_unauth).await;
    let err = socks5_connect_authenticated(p_unauth, &creds, &target)
        .await
        .unwrap_err();
    assert_eq!(err, Layer2Error::UpstreamUnauthenticated);
    let obs_unauth = h_unauth.await.unwrap();
    assert_eq!(obs_unauth.offered_methods, vec![SOCKS5_AUTH_USERPASS]);
    assert!(obs_unauth.auth_user.is_none());

    // Case B: Upstream replies 0xFF (no acceptable auth methods) -> fail closed!
    let mut cfg_ff = MockSocks5Config::accepting(&creds);
    cfg_ff.force_method_reply = Some(SOCKS5_AUTH_NO_ACCEPTABLE);
    let (p_ff, h_ff) = spawn_mock_socks5_server(cfg_ff).await;
    let err = socks5_connect_authenticated(p_ff, &creds, &target)
        .await
        .unwrap_err();
    assert_eq!(err, Layer2Error::UpstreamNoAcceptableAuth);
    let _ = h_ff.await.unwrap();

    // Case C: Upstream rejects RFC 1929 password (status 0x01) -> HTTP client gets 502, NEVER 407!
    let mut cfg_bad_pass = MockSocks5Config::accepting(&creds);
    cfg_bad_pass.force_auth_status = Some(0x01);
    let (p_bad, h_bad) = spawn_mock_socks5_server(cfg_bad_pass).await;

    let clock = Arc::new(VirtualClock::from_secs(1_000));
    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ManagedAuth {
            port: p_bad,
            creds: Arc::clone(&creds),
        })
        .with_clock(clock),
    );
    assert!(gate.permit(2_000 * NS_PER_SEC, "bad upstream auth test"));

    let listener = Gate::bind_loopback(0).await.unwrap();
    let addr_1a = listener.local_addr().unwrap();
    let gate_srv = Arc::clone(&gate);
    let srv_task = tokio::spawn(async move {
        let _ = gate_srv.serve_listener(listener).await;
    });

    let mut client = TcpStream::connect(addr_1a).await.unwrap();
    client
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8(resp).unwrap();
    assert!(
        resp_str.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "expected 502 Bad Gateway, got {resp_str}"
    );
    assert!(!resp_str.contains("407"));
    assert!(!resp_str.to_ascii_lowercase().contains("proxy-authenticate"));
    assert!(!resp_str.contains(creds.username()));

    let _ = h_bad.await.unwrap();
    gate.close("done");
    let _ = srv_task.await;

    assert_eq!(sanitize_upstream_http_status(407), 502);
    assert!(is_forbidden_proxy_auth_header("Proxy-Authenticate"));
    assert!(is_forbidden_proxy_auth_header("Proxy-Authorization"));
}

#[tokio::test]
async fn layer2_plaintext_405_and_loopback_localhost_403_reject_without_upstream_traffic() {
    let creds = test_proxy_creds();

    // 1. Direct Layer-2 `establish_upstream`: plaintext HTTP returns exact 405, never dials port 1.
    let mode_unreached = UpstreamMode::ManagedAuth {
        port: 1,
        creds: Arc::clone(&creds),
    };
    for raw in [
        &b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
        &b"POST http://example.com/v1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\n\r\nhi"[..],
        &b"HEAD http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
    ] {
        let (mut client_end, mut gw_side) = spawn_tcp_pair().await;
        let mode = mode_unreached.clone();
        let gw_task = tokio::spawn(async move { establish_upstream(&mut gw_side, &[], &mode).await });
        client_end.write_all(raw).await.unwrap();
        let mut resp = Vec::new();
        client_end.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, HTTP_405_RESPONSE);
        assert!(matches!(
            gw_task.await.unwrap(),
            Err(Layer2Error::MethodNotAllowed(_))
        ));
    }

    // 2. Direct Layer-2 `establish_upstream`: loopback / unspecified / link-local / localhost -> 403.
    let expected_403 = Layer2Error::ForbiddenTarget("test")
        .http_client_response()
        .unwrap();
    for target in [
        "127.0.0.1:7893",
        "127.0.0.2:443",
        "[::1]:17893",
        "[::ffff:127.0.0.1]:443",
        "0.0.0.0:80",
        "169.254.169.254:80",
        "[fe80::1]:443",
        "localhost:443",
        "sub.localhost:443",
        "127.1:443",
        "0x7f000001:443",
    ] {
        assert!(
            matches!(
                parse_connect_authority(target),
                Err(Layer2Error::ForbiddenTarget(_))
            ),
            "parse_connect_authority should reject {target}"
        );

        let (mut client_end, mut gw_side) = spawn_tcp_pair().await;
        let mode = mode_unreached.clone();
        let gw_task = tokio::spawn(async move { establish_upstream(&mut gw_side, &[], &mode).await });
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        client_end.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        client_end.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, expected_403, "expected 403 for {target}");
        assert!(matches!(
            gw_task.await.unwrap(),
            Err(Layer2Error::ForbiddenTarget(_))
        ));
    }

    // 3. Through `Gate::serve_listener` (`ManagedAuth`): verify mock upstream receives 0 bytes on 405 & 403.
    let (socks_port, socks_handle) =
        spawn_mock_socks5_server(MockSocks5Config::accepting(&creds)).await;
    let clock = Arc::new(VirtualClock::from_secs(1_000));
    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ManagedAuth {
            port: socks_port,
            creds: Arc::clone(&creds),
        })
        .with_clock(clock),
    );
    assert!(gate.permit(2_000 * NS_PER_SEC, "gate 405/403 zero-upstream-bytes test"));
    let listener = Gate::bind_loopback(0).await.unwrap();
    let addr_1a = listener.local_addr().unwrap();
    let gate_srv = Arc::clone(&gate);
    let srv_task = tokio::spawn(async move {
        let _ = gate_srv.serve_listener(listener).await;
    });

    let mut c = TcpStream::connect(addr_1a).await.unwrap();
    c.write_all(b"GET http://claude.ai/ HTTP/1.1\r\nHost: claude.ai\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    c.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, HTTP_405_RESPONSE);
    drop(c);

    let obs = socks_handle.await.unwrap();
    assert_eq!(obs.bytes_received, 0);

    // 4. SOCKS5 ATYP=0x03 domain-encoded loopback ("127.0.0.1", "localhost") -> REP=0x02.
    for sneaky in ["127.0.0.1", "localhost", "::1"] {
        let (mut c2, mut g2) = spawn_tcp_pair().await;
        let m2 = mode_unreached.clone();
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
        assert_eq!(rep[1], SOCKS5_REP_NOT_ALLOWED);
        assert!(matches!(
            gw2.await.unwrap(),
            Err(Layer2Error::ForbiddenTarget(_))
        ));
    }

    // 5. Unknown leading byte (e.g. TLS ClientHello 0x16) closes with 0 bytes written.
    let (mut c3, mut g3) = spawn_tcp_pair().await;
    let m3 = mode_unreached;
    let gw3 = tokio::spawn(async move { establish_upstream(&mut g3, &[], &m3).await });
    c3.write_all(&[0x16, 0x03, 0x01, 0x00]).await.unwrap();
    let mut empty = Vec::new();
    c3.read_to_end(&mut empty).await.unwrap();
    assert!(empty.is_empty());
    assert_eq!(
        gw3.await.unwrap().unwrap_err(),
        Layer2Error::UnknownProtocolByte(0x16)
    );

    gate.close("done");
    let _ = srv_task.await;
}

// ---------------------------------------------------------------------------
// 3. Listener 1B Basic Auth & Scope Allowlists (Updater / Resolver / Checks)
// ---------------------------------------------------------------------------

#[test]
fn layer1b_allowlists_and_constant_time_basic_auth() {
    let allowlist = InternalAllowlist::bundled_default();

    // Dynamic file load from `Sources/ChecksWeb/targets.json` matches bundled default.
    let targets_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../Sources/ChecksWeb/targets.json");
    let from_file = InternalAllowlist::from_targets_file(&targets_path)
        .expect("Sources/ChecksWeb/targets.json must load cleanly");
    assert_eq!(from_file.checks_hosts(), allowlist.checks_hosts());
    assert_eq!(allowlist.checks_hosts().len(), 47);

    // Resolver: ONLY single-label subdomains of the exact 4 DNS suffixes.
    for valid in [
        "0123456789abcdef.u.fastly-analytics.com",
        "fedcba9876543210.ipv4.surfsharkdns.com",
        "ab12cd34ef56.dns4.browserleaks.net",
        "zy98xw76vu54.dns6.browserleaks.net",
    ] {
        assert!(allowlist.is_allowed(InternalScope::Resolver, valid));
    }
    for invalid in [
        "u.fastly-analytics.com",
        "a.b.u.fastly-analytics.com",
        "claude.ai",
        "github.com",
        "1.1.1.1",
        "127.0.0.1",
    ] {
        assert!(!allowlist.is_allowed(InternalScope::Resolver, invalid));
    }

    // Checks: claude.ai, claude.com, api.anthropic.com, resolver suffixes, and targets.json domains (never 1.1.1.1).
    for valid in [
        "claude.ai",
        "claude.com",
        "api.anthropic.com",
        "0123456789abcdef.u.fastly-analytics.com",
        "github.com",
        "www.google.com",
        "www.deepseek.com",
    ] {
        assert!(allowlist.is_allowed(InternalScope::Checks, valid));
    }
    for invalid in [
        "1.1.1.1",
        "downloads.claude.ai",
        "api.github.com",
        "release-assets.githubusercontent.com",
        "127.0.0.1",
        "localhost",
        "evil.example.com",
    ] {
        assert!(!allowlist.is_allowed(InternalScope::Checks, invalid));
    }

    // Updater: ONLY exact 5 hosts.
    for valid in [
        "api.anthropic.com",
        "downloads.claude.ai",
        "github.com",
        "api.github.com",
        "release-assets.githubusercontent.com",
    ] {
        assert!(allowlist.is_allowed(InternalScope::Updater, valid));
    }
    for invalid in [
        "claude.ai",
        "claude.com",
        "sub.github.com",
        "raw.githubusercontent.com",
        "0123456789abcdef.u.fastly-analytics.com",
        "1.1.1.1",
    ] {
        assert!(!allowlist.is_allowed(InternalScope::Updater, invalid));
    }

    // Injected Checks allowlist strips IP literals and local domains.
    let mut injected = HashSet::new();
    injected.insert("custom-check.example.org".to_owned());
    injected.insert("1.1.1.1".to_owned());
    injected.insert("127.0.0.1".to_owned());
    injected.insert("localhost".to_owned());
    let custom = InternalAllowlist::with_checks_hosts(injected);
    assert!(custom.is_allowed(InternalScope::Checks, "custom-check.example.org"));
    assert!(!custom.is_allowed(InternalScope::Checks, "1.1.1.1"));
    assert!(!custom.is_allowed(InternalScope::Checks, "127.0.0.1"));
    assert!(!custom.is_allowed(InternalScope::Checks, "localhost"));
    assert!(matches!(
        InternalAllowlist::from_targets_json("invalid"),
        Err(InternalProxyError::InvalidTargetsJson(_))
    ));

    // Constant-time Basic Auth token checks & redaction.
    let tokens = test_scope_tokens();
    let dbg = format!("{tokens:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("resolver-secret"));
    assert!(!dbg.contains("checks-secret"));
    assert!(!dbg.contains("updater-secret"));

    for scope in InternalScope::ALL {
        let hdr = tokens.proxy_authorization_value(scope);
        assert_eq!(tokens.authenticate_header(hdr.as_bytes()), Some(scope));
    }
    let bad_cross = base64::engine::general_purpose::STANDARD
        .encode(b"updater:checks-secret-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb0002");
    assert_eq!(
        tokens.authenticate_header(format!("Basic {bad_cross}").as_bytes()),
        None
    );
}

#[tokio::test]
async fn layer1b_enforces_basic_auth_scopes_405_loopback_strip_and_no_407_leak() {
    let (up_port, hdr_rx, up_task) =
        spawn_mock_http_upstream(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
    let clock = Arc::new(VirtualClock::from_secs(1_000));
    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ExternalPlain { port: up_port }).with_clock(clock),
    );
    assert!(gate.permit(2_000 * NS_PER_SEC, "listener 1b http test"));

    let tokens = test_scope_tokens();
    let handle = InternalProxyServer::bind(
        Arc::clone(&gate),
        Arc::clone(&tokens),
        Arc::new(InternalAllowlist::bundled_default()),
    )
    .await
    .unwrap()
    .spawn();
    let addr = handle.local_addr();

    let resolver_auth = tokens.proxy_authorization_value(InternalScope::Resolver);
    let checks_auth = tokens.proxy_authorization_value(InternalScope::Checks);
    let updater_auth = tokens.proxy_authorization_value(InternalScope::Updater);

    // 1. Plaintext GET -> 405 Method Not Allowed.
    {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"GET http://claude.ai/ HTTP/1.1\r\nHost: claude.ai\r\n\r\n")
            .await
            .unwrap();
        let resp = read_http_response_head(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(resp.contains("Allow: CONNECT\r\n"));
    }

    // 2. Missing, invalid, and duplicate Proxy-Authorization -> 407 without leaking secrets.
    {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
            .await
            .unwrap();
        let resp = read_http_response_head(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"));
    }
    {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let bad = base64::engine::general_purpose::STANDARD.encode(b"updater:wrong-password");
        let req = format!(
            "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\nProxy-Authorization: Basic {bad}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let resp = read_http_response_head(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"));
        assert!(!resp.contains("wrong-password"));
    }
    {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nProxy-Authorization: {checks_auth}\r\nProxy-Authorization: {checks_auth}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let resp = read_http_response_head(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"));
    }

    // 3. Loopback / IP / non-443 / cross-scope -> 403 Forbidden.
    for (auth, target) in [
        (&checks_auth, "127.0.0.1:443"),
        (&checks_auth, "[::1]:443"),
        (&checks_auth, "localhost:443"),
        (&checks_auth, "10.0.0.1:443"),
        (&checks_auth, "1.1.1.1:443"),
        (&checks_auth, "claude.ai:80"),
        (&checks_auth, "downloads.claude.ai:443"),
        (&resolver_auth, "claude.ai:443"),
        (&resolver_auth, "github.com:443"),
        (&updater_auth, "claude.ai:443"),
        (&updater_auth, "0123456789abcdef.u.fastly-analytics.com:443"),
    ] {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let resp = read_http_response_head(&mut c).await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 for {target}, got {resp}"
        );
    }

    // 4. Oversized headers (> 16 KiB / > 64 headers) -> 431.
    {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nProxy-Authorization: {checks_auth}\r\n"
        );
        for i in 0..MAX_CONNECT_HEADERS {
            req.push_str(&format!("X-H-{i}: v\r\n"));
        }
        req.push_str("\r\n");
        let _ = c.write_all(req.as_bytes()).await;
        let resp = read_http_response_head(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"));
    }
    {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let pad = "A".repeat(MAX_CONNECT_HEADER_BYTES);
        let req = format!(
            "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nX-Pad: {pad}\r\n\r\n"
        );
        let _ = c.write_all(req.as_bytes()).await;
        let resp = read_http_response_head(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"));
    }

    // 5. Valid Checks CONNECT strips Proxy-Authorization and extra headers before upstream.
    {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nProxy-Authorization: {checks_auth}\r\nX-Client-Leak: nope\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let resp = read_http_response_head(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 200 Connection Established\r\n"));

        let upstream_seen = hdr_rx.await.unwrap();
        assert_eq!(
            upstream_seen,
            "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"
        );
        assert!(!upstream_seen
            .to_ascii_lowercase()
            .contains("proxy-authorization"));
        assert!(!upstream_seen.contains("checks-secret"));
        assert!(!upstream_seen.contains("X-Client-Leak"));

        let payload = b"listener-1b-external-ok";
        c.write_all(payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        c.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, payload);
    }

    up_task.await.unwrap();

    // 6. Upstream returning 407 is NEVER relayed to Listener 1B clients (maps to 502).
    let (up_407_port, _rx407, up_407_task) = spawn_mock_http_upstream(
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"hidden\"\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    gate.set_upstream(
        UpstreamMode::ExternalPlain { port: up_407_port },
        "switch to 407 mock",
    );
    assert!(gate.permit(2_000 * NS_PER_SEC, "re-permit for 407 test"));

    {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: {updater_auth}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let resp = read_http_response_head(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(!resp.contains("407"));
        assert!(!resp.to_ascii_lowercase().contains("proxy-authenticate"));
        assert!(!resp.contains("hidden"));
    }
    up_407_task.await.unwrap();

    // 7. ManagedAuth SOCKS5 upstream on Listener 1B: uses RFC 1929 (0x02) + ATYP=0x03, rejects 0x00.
    let creds = test_proxy_creds();
    let (socks_port, socks_handle) =
        spawn_mock_socks5_server(MockSocks5Config::accepting(&creds)).await;
    gate.set_upstream(
        UpstreamMode::ManagedAuth {
            port: socks_port,
            creds: Arc::clone(&creds),
        },
        "switch to managed socks5",
    );
    assert!(gate.permit(2_000 * NS_PER_SEC, "re-permit for managed socks5"));

    {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "CONNECT downloads.claude.ai:443 HTTP/1.1\r\nHost: downloads.claude.ai:443\r\nProxy-Authorization: {updater_auth}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let resp = read_http_response_head(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 200 Connection Established\r\n"));

        c.write_all(b"1b-socks5-tunnel").await.unwrap();
        let mut echoed = [0u8; 16];
        c.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"1b-socks5-tunnel");
    }
    let obs = socks_handle.await.unwrap();
    assert_eq!(obs.offered_methods, vec![SOCKS5_AUTH_USERPASS]);
    assert_eq!(obs.auth_user.as_deref(), Some(creds.username()));
    assert_eq!(
        obs.auth_pass.as_deref(),
        Some(std::str::from_utf8(creds.password().expose_bytes()).unwrap())
    );
    assert_eq!(obs.cmd, Some(SOCKS5_CMD_CONNECT));
    assert_eq!(obs.atyp, Some(SOCKS5_ATYP_DOMAIN));
    assert_eq!(obs.target_host.as_deref(), Some("downloads.claude.ai"));
    assert_eq!(obs.target_port, Some(443));

    // Unauthenticated SOCKS5 upstream (0x00) -> Listener 1B fails closed with 502 (never 407).
    let mut cfg_unauth = MockSocks5Config::accepting(&creds);
    cfg_unauth.force_method_reply = Some(SOCKS5_AUTH_NONE);
    let (bad_socks_port, bad_socks_handle) = spawn_mock_socks5_server(cfg_unauth).await;
    gate.set_upstream(
        UpstreamMode::ManagedAuth {
            port: bad_socks_port,
            creds,
        },
        "switch to unauth socks5",
    );
    assert!(gate.permit(2_000 * NS_PER_SEC, "re-permit for unauth socks5"));

    {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "CONNECT downloads.claude.ai:443 HTTP/1.1\r\nHost: downloads.claude.ai:443\r\nProxy-Authorization: {updater_auth}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let resp = read_http_response_head(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(!resp.contains("407"));
    }
    let _ = bad_socks_handle.await.unwrap();

    handle.shutdown().await;
}

// ---------------------------------------------------------------------------
// 4. 32-Pending Isolation from Listener 1A & Shared Gate Revocation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn layer1b_32_pending_saturation_never_starves_listener_1a() {
    let upstream_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let up_port = upstream_listener.local_addr().unwrap().port();
    let up_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = upstream_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut first = [0u8; 1024];
                let Ok(n) = sock.read(&mut first).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                if first[..n].starts_with(b"CONNECT ") {
                    let _ = sock.write_all(HTTP_200_ESTABLISHED).await;
                } else {
                    let _ = sock.write_all(&first[..n]).await;
                }
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(m) => {
                            if sock.write_all(&buf[..m]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let clock = Arc::new(VirtualClock::from_secs(1_000));
    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ExternalPlain { port: up_port }).with_clock(clock),
    );
    assert!(gate.permit(2_000 * NS_PER_SEC, "32-pending isolation test"));

    let listener_1a = Gate::bind_loopback(0).await.unwrap();
    let addr_1a = listener_1a.local_addr().unwrap();
    let gate_1a = Arc::clone(&gate);
    let task_1a = tokio::spawn(async move {
        let _ = gate_1a.serve_listener(listener_1a).await;
    });

    let tokens = test_scope_tokens();
    let server_1b = InternalProxyServer::bind_with_config(
        Arc::clone(&gate),
        Arc::clone(&tokens),
        Arc::new(InternalAllowlist::bundled_default()),
        InternalProxyConfig {
            max_pending: MAX_INTERNAL_PENDING,
            connect_header_timeout: Duration::from_secs(10),
            forbidden_app_port: Some(addr_1a.port()),
            ..InternalProxyConfig::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(MAX_INTERNAL_PENDING, 32);
    assert_ne!(server_1b.local_port(), addr_1a.port());
    let handle_1b = server_1b.spawn();

    // Saturate all 32 pending permits in Listener 1B with incomplete CONNECT requests.
    let mut stalled = Vec::with_capacity(MAX_INTERNAL_PENDING);
    for _ in 0..MAX_INTERNAL_PENDING {
        let mut c = TcpStream::connect(handle_1b.local_addr()).await.unwrap();
        c.write_all(b"CONNECT claude.ai:443 HTTP/1.1\r\n")
            .await
            .unwrap();
        stalled.push(c);
    }

    tokio::time::timeout(Duration::from_secs(2), async {
        while handle_1b.pending_semaphore().available_permits() != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("all 32 Listener 1B permits should be held");

    // 33rd Listener 1B connection must immediately fail closed (EOF).
    {
        let mut overflow = TcpStream::connect(handle_1b.local_addr()).await.unwrap();
        let mut buf = [0u8; 32];
        let res = tokio::time::timeout(Duration::from_secs(1), overflow.read(&mut buf))
            .await
            .expect("33rd connection must close promptly");
        assert!(matches!(res, Ok(0) | Err(_)));
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        while handle_1b.stats().rejected_pending_limit == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("rejected_pending_limit should increment");

    // Listener 1A's Gate pending queue MUST remain completely untouched and responsive!
    assert_eq!(gate.pending_connections(), 0);
    {
        let mut c1a = TcpStream::connect(addr_1a).await.unwrap();
        let msg = b"1a-not-starved-by-1b-saturation";
        c1a.write_all(msg).await.unwrap();
        let mut echoed = vec![0u8; msg.len()];
        tokio::time::timeout(Duration::from_secs(1), c1a.read_exact(&mut echoed))
            .await
            .expect("Listener 1A must respond immediately")
            .unwrap();
        assert_eq!(echoed, msg);
    }

    // Releasing 1 stalled Listener 1B slot lets a fresh Listener 1B CONNECT succeed.
    drop(stalled.pop());
    tokio::time::timeout(Duration::from_secs(2), async {
        while handle_1b.pending_semaphore().available_permits() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("dropping 1 stalled connection frees 1 Listener 1B slot");

    {
        let mut valid = TcpStream::connect(handle_1b.local_addr()).await.unwrap();
        let auth = tokens.proxy_authorization_value(InternalScope::Checks);
        let req = format!(
            "CONNECT claude.com:443 HTTP/1.1\r\nHost: claude.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        valid.write_all(req.as_bytes()).await.unwrap();
        let resp = read_http_response_head(&mut valid).await;
        assert!(resp.starts_with("HTTP/1.1 200 Connection Established\r\n"));
    }

    drop(stalled);
    gate.close("done");
    let _ = task_1a.await;
    handle_1b.shutdown().await;
    up_task.abort();
}

#[tokio::test]
async fn shared_gate_revocation_sleep_expiry_and_audit_pause_enforce_fail_closed() {
    let upstream_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let up_port = upstream_listener.local_addr().unwrap().port();
    let upstream_accepts = Arc::new(AtomicU64::new(0));
    let upstream_accepts_clone = Arc::clone(&upstream_accepts);

    let up_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = upstream_listener.accept().await else {
                break;
            };
            upstream_accepts_clone.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut first = [0u8; 1024];
                let Ok(n) = s.read(&mut first).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                if first[..n].starts_with(b"CONNECT ") {
                    let _ = s.write_all(HTTP_200_ESTABLISHED).await;
                } else {
                    let _ = s.write_all(&first[..n]).await;
                }
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(m) => {
                            if s.write_all(&buf[..m]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let clock = Arc::new(VirtualClock::from_secs(1_000));
    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ExternalPlain { port: up_port }).with_clock(clock.clone()),
    );
    let listener_1a = Gate::bind_loopback(0).await.unwrap();
    let addr_1a = listener_1a.local_addr().unwrap();
    let gate_1a = Arc::clone(&gate);
    let task_1a = tokio::spawn(async move {
        let _ = gate_1a.serve_listener(listener_1a).await;
    });

    let tokens = test_scope_tokens();
    let handle_1b = InternalProxyServer::bind(
        Arc::clone(&gate),
        Arc::clone(&tokens),
        Arc::new(InternalAllowlist::bundled_default()),
    )
    .await
    .unwrap()
    .spawn();

    let resolver_auth = tokens.proxy_authorization_value(InternalScope::Resolver);
    let req_1b = format!(
        "CONNECT 0123456789abcdef.u.fastly-analytics.com:443 HTTP/1.1\r\nHost: 0123456789abcdef.u.fastly-analytics.com:443\r\nProxy-Authorization: {resolver_auth}\r\n\r\n"
    );

    // 1. Default Blocked Gate -> Listener 1B fails closed with 503 and 0 upstream dials.
    {
        let mut c = TcpStream::connect(handle_1b.local_addr()).await.unwrap();
        c.write_all(req_1b.as_bytes()).await.unwrap();
        let resp = read_http_response_head(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert_eq!(upstream_accepts.load(Ordering::SeqCst), 0);
    }

    // 2. Permit short lease, then simulate sleep jump across deadline -> 503 & Blocked.
    assert!(gate.permit(1_000 * NS_PER_SEC + 2_500 * NS_PER_MS, "short lease"));
    clock.advance_ms(2_500);
    {
        let mut c = TcpStream::connect(handle_1b.local_addr()).await.unwrap();
        c.write_all(req_1b.as_bytes()).await.unwrap();
        let resp = read_http_response_head(&mut c).await;
        assert!(resp.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert_eq!(gate.phase(), FencePhase::Blocked);
        assert_eq!(upstream_accepts.load(Ordering::SeqCst), 0);
    }

    // 3. Permit, open active tunnels on BOTH Listener 1A and Listener 1B, exercise AuditPaused
    //    (preserving in-flight bytes), then revoke Gate and assert immediate close & 0 post-revoke writes.
    assert!(gate.permit(clock.now_ns() + 10 * NS_PER_SEC, "active lease"));

    let mut c1a = TcpStream::connect(addr_1a).await.unwrap();
    let mut c1b = TcpStream::connect(handle_1b.local_addr()).await.unwrap();
    c1b.write_all(req_1b.as_bytes()).await.unwrap();
    let resp = read_http_response_head(&mut c1b).await;
    assert!(resp.starts_with("HTTP/1.1 200 Connection Established\r\n"));

    // Enter AuditPaused, write payloads on both tunnels, resume, verify SHA-256 byte integrity.
    let pause_dl = clock.now_ns() + 200 * NS_PER_MS;
    assert!(gate.enter_audit_pause(pause_dl, "ps audit pause").is_some());

    let payload_1a: Vec<u8> = (0u8..=255).cycle().take(8_192).collect();
    let payload_1b: Vec<u8> = (128u8..=255).cycle().take(8_192).collect();
    c1a.write_all(&payload_1a).await.unwrap();
    c1b.write_all(&payload_1b).await.unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    assert!(gate.resume_audit_pause(None));

    let mut echo_1a = vec![0u8; payload_1a.len()];
    let mut echo_1b = vec![0u8; payload_1b.len()];
    tokio::time::timeout(Duration::from_secs(2), c1a.read_exact(&mut echo_1a))
        .await
        .expect("1A echo after audit_pause resume")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), c1b.read_exact(&mut echo_1b))
        .await
        .expect("1B echo after audit_pause resume")
        .unwrap();
    assert_eq!(Sha256::digest(&echo_1a), Sha256::digest(&payload_1a));
    assert_eq!(Sha256::digest(&echo_1b), Sha256::digest(&payload_1b));

    // Hard revoke Gate: BOTH Listener 1A and Listener 1B tunnels close immediately with 0 post-revoke writes.
    let gen_before = gate.generation();
    gate.block("hard revoke mid-tunnel");
    assert_eq!(gate.phase(), FencePhase::Blocked);
    assert!(gate.generation() > gen_before);

    let upload_frozen = gate.upload_bytes();
    let download_frozen = gate.download_bytes();
    let _ = c1a.write_all(b"post-revoke-1a").await;
    let _ = c1b.write_all(b"post-revoke-1b").await;

    let mut probe = [0u8; 64];
    let r1a = tokio::time::timeout(Duration::from_secs(2), c1a.read(&mut probe))
        .await
        .expect("Listener 1A must close on Gate revocation");
    let r1b = tokio::time::timeout(Duration::from_secs(2), c1b.read(&mut probe))
        .await
        .expect("Listener 1B must close on Gate revocation");
    assert!(matches!(r1a, Ok(0) | Err(_)));
    assert!(matches!(r1b, Ok(0) | Err(_)));
    assert_eq!(gate.upload_bytes(), upload_frozen);
    assert_eq!(gate.download_bytes(), download_frozen);

    gate.close("done");
    let _ = task_1a.await;
    handle_1b.shutdown().await;
    up_task.abort();
}

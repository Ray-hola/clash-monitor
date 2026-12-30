//! End-to-end TLS 1.3 + HTTP/2 tests for `cm-server`:
//! - Active prober decoy fallback (HTTP/1.1 & HTTP/2 unauthenticated -> decoy HTML, zero 401/403/407)
//! - mTLS + SPKI pin verification & wrong-SPKI rejection
//! - PSK HMAC-SHA256 anti-replay protection
//! - Control Stream (`ClientHello` -> `ServerHello`, `Ping` -> `Pong`)
//! - Data Stream TCP forwarding & anti-SSRF blocking (`169.254.169.254`, `127.0.0.1`)
//! - `0x05 RevokeSession` instant upstream teardown

use bytes::Bytes;
use cm_proto::auth::{sign_psk_header, unix_now_secs, AUTH_HEADER_NAME};
use cm_proto::cert::{
    generate_ed25519_cert, parse_certs_pem, parse_private_key_pem, PinnedSpkiServerVerifier,
};
use cm_proto::ssrf::validate_target_with_opts;
use cm_proto::wire::{
    decode_tun_reply, encode_control_frame, encode_tun_open, try_pop_control_frame, ClientHello,
    ControlMessage, ControlPing, RevokeSession, TunOpenRequest, TUN_STATUS_OK,
    TUN_STATUS_POLICY_DENIED,
};
use cm_server::{start_server, PskKeyEntry, ServerConfig, DEFAULT_DECOY_HTML};
use http::{Method, Request, StatusCode};
use rustls_pki_types::ServerName;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

fn build_client_tls_connector(
    spki_hex: &str,
    client_cert_pem: Option<&str>,
    client_key_pem: Option<&str>,
    alpn: Vec<Vec<u8>>,
) -> TlsConnector {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedSpkiServerVerifier::new(spki_hex, false).unwrap());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = match (client_cert_pem, client_key_pem) {
        (Some(c), Some(k)) => builder
            .with_client_auth_cert(
                parse_certs_pem(c.as_bytes()).unwrap(),
                parse_private_key_pem(k.as_bytes()).unwrap(),
            )
            .unwrap(),
        _ => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn;
    TlsConnector::from(Arc::new(cfg))
}

#[tokio::test]
async fn e2e_mtls_decoy_ctrl_data_ssrf_and_instant_revoke() {
    let server_cert = generate_ed25519_cert(
        "tunnel.test.local",
        &["tunnel.test.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let client_cert = generate_ed25519_cert("mac-client-1", &[], &[], false).unwrap();

    // Start local TCP echo server to serve as upstream target in loopback test.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "tokyo-test-01".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_secret_prefix_01".into(),
        allowed_client_spki_sha256: vec![client_cert.spki_sha256_hex.clone()],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        egress_ip: Some("198.51.100.42".into()),
        egress_country: Some("JP".into()),
        egress_asn: Some("AS64512".into()),
        max_streams_per_conn: 64,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: true,
        test_target_override: None,
    })
    .await
    .expect("start cm-server");
    let srv_addr = srv.local_addr();

    // 1. Active prober (HTTP/1.1 without client cert) completes TLS & gets 200 OK decoy HTML!
    {
        let prober_tls = build_client_tls_connector(
            &server_cert.spki_sha256_hex,
            None,
            None,
            vec![b"http/1.1".to_vec()],
        );
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls = prober_tls
            .connect(ServerName::try_from("tunnel.test.local").unwrap(), tcp)
            .await
            .expect("prober TLS must succeed for decoy fallback");
        tls.write_all(b"GET / HTTP/1.1\r\nHost: tunnel.test.local\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"), "{resp_str}");
        assert!(resp_str.contains("Service Online"), "{resp_str}");
    }

    // 2. Unauthenticated HTTP/2 prober hitting secret /ctrl path gets 404 decoy (NOT 401/403)!
    {
        let prober_h2 = build_client_tls_connector(
            &server_cert.spki_sha256_hex,
            None,
            None,
            vec![b"h2".to_vec()],
        );
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let tls = prober_h2
            .connect(ServerName::try_from("tunnel.test.local").unwrap(), tcp)
            .await
            .unwrap();
        let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://tunnel.test.local/cm_secret_prefix_01/ctrl")
            .body(())
            .unwrap();
        let (resp_fut, _) = send_req.send_request(req, true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // 3. Wrong SPKI pin is rejected at TLS handshake before sending any bytes!
    {
        let bad_pin_tls = build_client_tls_connector(
            &"0".repeat(64),
            Some(&client_cert.cert_pem),
            Some(std::str::from_utf8(client_cert.key_pem.expose()).unwrap()),
            vec![b"h2".to_vec()],
        );
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        assert!(bad_pin_tls
            .connect(ServerName::try_from("tunnel.test.local").unwrap(), tcp)
            .await
            .is_err());
    }

    // 4. Authenticated mTLS HTTP/2 client: Control Stream + Data Stream echo + SSRF block + RevokeSession!
    let client_tls = build_client_tls_connector(
        &server_cert.spki_sha256_hex,
        Some(&client_cert.cert_pem),
        Some(std::str::from_utf8(client_cert.key_pem.expose()).unwrap()),
        vec![b"h2".to_vec()],
    );
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let tls = client_tls
        .connect(ServerName::try_from("tunnel.test.local").unwrap(), tcp)
        .await
        .expect("mTLS connect");
    let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 4a. Open Control Stream -> ClientHello -> ServerHello -> Ping -> Pong
    let ctrl_req = Request::builder()
        .method(Method::POST)
        .uri("https://tunnel.test.local/cm_secret_prefix_01/ctrl")
        .body(())
        .unwrap();
    let (ctrl_resp_fut, mut ctrl_send) = send_req.send_request(ctrl_req, false).unwrap();
    let hello_bytes = encode_control_frame(&ControlMessage::ClientHello(ClientHello {
        protocol: 1,
        session_id: "0123456789abcdef0123456789abcdef".into(),
        client_version: "0.7.0".into(),
        max_streams: 64,
    }))
    .unwrap();
    ctrl_send.send_data(Bytes::from(hello_bytes), false).unwrap();
    let ctrl_resp = ctrl_resp_fut.await.unwrap();
    assert_eq!(ctrl_resp.status(), StatusCode::OK);
    let mut ctrl_recv = ctrl_resp.into_body();
    let mut ctrl_buf = Vec::new();
    let srv_hello = loop {
        let chunk = ctrl_recv.data().await.unwrap().unwrap();
        let _ = ctrl_recv.flow_control().release_capacity(chunk.len());
        ctrl_buf.extend_from_slice(&chunk);
        if let Some(m) = try_pop_control_frame(&mut ctrl_buf).unwrap() {
            break m;
        }
    };
    match srv_hello {
        ControlMessage::ServerHello(sh) => {
            assert_eq!(sh.node_id, "tokyo-test-01");
            assert_eq!(sh.egress_country.as_deref(), Some("JP"));
        }
        other => panic!("expected ServerHello, got {other:?}"),
    }

    // 4b. Open Data Stream to loopback echo server & verify bidirectional payload!
    let tun_req = Request::builder()
        .method(Method::POST)
        .uri("https://tunnel.test.local/cm_secret_prefix_01/tun")
        .body(())
        .unwrap();
    let (tun_resp_fut, mut tun_send) = send_req.send_request(tun_req, false).unwrap();
    let open_hdr = encode_tun_open(&TunOpenRequest {
        target: validate_target_with_opts("127.0.0.1", echo_port, true).unwrap(),
        flags: 0,
    })
    .unwrap();
    let mut first_pkt = open_hdr;
    first_pkt.extend_from_slice(b"hello-cm-tunnel");
    tun_send.send_data(Bytes::from(first_pkt), false).unwrap();

    let tun_resp = tun_resp_fut.await.unwrap();
    assert_eq!(tun_resp.status(), StatusCode::OK);
    let mut tun_recv = tun_resp.into_body();
    let mut received = Vec::new();
    while received.len() < 2 + b"hello-cm-tunnel".len() {
        let chunk = tun_recv.data().await.unwrap().unwrap();
        let _ = tun_recv.flow_control().release_capacity(chunk.len());
        received.extend_from_slice(&chunk);
    }
    assert_eq!(decode_tun_reply([received[0], received[1]]).unwrap(), TUN_STATUS_OK);
    assert_eq!(&received[2..], b"hello-cm-tunnel");

    // 4c. Control Ping confirms active_streams == 1!
    let ping_bytes = encode_control_frame(&ControlMessage::Ping(ControlPing {
        seq: 1,
        client_mono_ns: 12345,
    }))
    .unwrap();
    ctrl_send.send_data(Bytes::from(ping_bytes), false).unwrap();
    let pong = loop {
        let chunk = ctrl_recv.data().await.unwrap().unwrap();
        let _ = ctrl_recv.flow_control().release_capacity(chunk.len());
        ctrl_buf.extend_from_slice(&chunk);
        if let Some(m) = try_pop_control_frame(&mut ctrl_buf).unwrap() {
            break m;
        }
    };
    match pong {
        ControlMessage::Pong(p) => {
            assert_eq!(p.seq, 1);
            assert!(p.egress_ok);
            assert_eq!(p.active_streams, 1);
        }
        other => panic!("expected Pong, got {other:?}"),
    }

    // 4d. Send `0x05 RevokeSession` -> active data stream MUST terminate immediately (< 200ms)!
    let rev_bytes = encode_control_frame(&ControlMessage::RevokeSession(RevokeSession {
        reason: "manual_block".into(),
    }))
    .unwrap();
    ctrl_send.send_data(Bytes::from(rev_bytes), true).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    while srv.active_streams() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        srv.active_streams(),
        0,
        "RevokeSession must immediately drop all active upstream tunnels on cm-server"
    );

    echo_task.abort();
    srv.shutdown().await;
}

#[tokio::test]
async fn e2e_psk_anti_replay_and_production_ssrf_blocking() {
    let server_cert = generate_ed25519_cert(
        "psk.test.local",
        &["psk.test.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let psk_hex = "ab".repeat(32);
    let psk_raw = vec![0xabu8; 32];

    let srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "sg-psk-01".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_psk_prefix_99".into(),
        allowed_client_spki_sha256: vec![],
        psk_keys: vec![PskKeyEntry {
            key_id: "mac01".into(),
            psk_hex,
        }],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        egress_ip: Some("198.51.100.99".into()),
        egress_country: Some("SG".into()),
        egress_asn: None,
        max_streams_per_conn: 64,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: false, // STRICT PRODUCTION ANTI-SSRF!
        test_target_override: None,
    })
    .await
    .unwrap();
    let srv_addr = srv.local_addr();

    let client_tls = build_client_tls_connector(
        &server_cert.spki_sha256_hex,
        None,
        None,
        vec![b"h2".to_vec()],
    );
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let tls = client_tls
        .connect(ServerName::try_from("psk.test.local").unwrap(), tcp)
        .await
        .unwrap();
    let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. Valid PSK request targeting cloud metadata IP `169.254.169.254:80` MUST be blocked with TUN_STATUS_POLICY_DENIED!
    let path = "/cm_psk_prefix_99/tun";
    let auth_hdr = sign_psk_header("mac01", &psk_raw, "POST", path, unix_now_secs()).unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://psk.test.local{path}"))
        .header(AUTH_HEADER_NAME, &auth_hdr)
        .body(())
        .unwrap();
    let (resp_fut, mut tun_send) = send_req.send_request(req, false).unwrap();
    // Craft raw wire header for 169.254.169.254:80 (bypasses client check to test server-side enforcement!)
    let bad_hdr: Vec<u8> = vec![
        0x01, 0x01, 0x01, 0x04, 169, 254, 169, 254, 0x00, 0x50, 0x00,
    ];
    tun_send.send_data(Bytes::from(bad_hdr), true).unwrap();
    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let chunk = body.data().await.unwrap().unwrap();
    assert_eq!(
        decode_tun_reply([chunk[0], chunk[1]]).unwrap(),
        TUN_STATUS_POLICY_DENIED,
        "cm-server MUST block 169.254.169.254 metadata IP with TUN_STATUS_POLICY_DENIED"
    );

    // 2. Replaying the exact same `x-cm-auth` header MUST be rejected (returns 404 decoy)!
    let replay_req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://psk.test.local{path}"))
        .header(AUTH_HEADER_NAME, &auth_hdr)
        .body(())
        .unwrap();
    let (replay_fut, _) = send_req.send_request(replay_req, true).unwrap();
    let replay_resp = replay_fut.await.unwrap();
    assert_eq!(
        replay_resp.status(),
        StatusCode::NOT_FOUND,
        "replayed PSK token must fall back silently to 404 decoy"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn e2e_static_decoy_dir_anti_traversal_and_remote_dns_endpoint() {
    let decoy_tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        decoy_tmp.path().join("index.html"),
        "<!doctype html><html><body>Custom Decoy Home</body></html>",
    )
    .unwrap();
    std::fs::write(decoy_tmp.path().join("app.css"), "body{color:#222;}").unwrap();

    let server_cert = generate_ed25519_cert(
        "decoy.test.local",
        &["decoy.test.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let client_cert = generate_ed25519_cert("dns-client", &[], &[], false).unwrap();

    let srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "decoy-dns-01".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_dns_secret_7777".into(),
        allowed_client_spki_sha256: vec![client_cert.spki_sha256_hex.clone()],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: Some(decoy_tmp.path().display().to_string()),
        egress_ip: Some("198.51.100.88".into()),
        egress_country: Some("US".into()),
        egress_asn: None,
        max_streams_per_conn: 32,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: false,
        test_target_override: Some("127.0.0.1:9".parse().unwrap()),
    })
    .await
    .unwrap();
    let srv_addr = srv.local_addr();

    for (req_path, expect_status, expect_substr) in [
        ("/", "HTTP/1.1 200 OK", "Custom Decoy Home"),
        ("/app.css", "HTTP/1.1 200 OK", "body{color:#222;}"),
        ("/../../etc/passwd", "HTTP/1.1 404 Not Found", "404 Not Found"),
    ] {
        let prober_tls = build_client_tls_connector(
            &server_cert.spki_sha256_hex,
            None,
            None,
            vec![b"http/1.1".to_vec()],
        );
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls = prober_tls
            .connect(ServerName::try_from("decoy.test.local").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(
            format!("GET {req_path} HTTP/1.1\r\nHost: decoy.test.local\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with(expect_status), "path {req_path}: {text}");
        assert!(text.contains(expect_substr), "path {req_path}: {text}");
    }

    // Unauthenticated POST /<prefix>/dns gets 404 decoy.
    {
        let prober_tls = build_client_tls_connector(
            &server_cert.spki_sha256_hex,
            None,
            None,
            vec![b"h2".to_vec()],
        );
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let tls = prober_tls
            .connect(ServerName::try_from("decoy.test.local").unwrap(), tcp)
            .await
            .unwrap();
        let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://decoy.test.local/cm_dns_secret_7777/dns")
            .body(())
            .unwrap();
        let (resp_fut, mut body_send) = send_req.send_request(req, false).unwrap();
        body_send
            .send_data(Bytes::from_static(br#"{"host":"api.anthropic.com"}"#), true)
            .unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // Authenticated mTLS POST /<prefix>/dns resolves public host and blocks localhost!
    {
        let client_tls = build_client_tls_connector(
            &server_cert.spki_sha256_hex,
            Some(&client_cert.cert_pem),
            Some(&String::from_utf8(client_cert.key_pem.expose().to_vec()).unwrap()),
            vec![b"h2".to_vec()],
        );
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let tls = client_tls
            .connect(ServerName::try_from("decoy.test.local").unwrap(), tcp)
            .await
            .unwrap();
        let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri("https://decoy.test.local/cm_dns_secret_7777/dns")
            .body(())
            .unwrap();
        let (resp_fut, mut body_send) = send_req.send_request(req, false).unwrap();
        body_send
            .send_data(Bytes::from_static(br#"{"host":"api.anthropic.com"}"#), true)
            .unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut r = resp.into_body();
        let mut out = Vec::new();
        while let Some(Ok(c)) = r.data().await {
            out.extend_from_slice(&c);
        }
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["ips"][0], "198.51.100.88");

        let req2 = Request::builder()
            .method(Method::POST)
            .uri("https://decoy.test.local/cm_dns_secret_7777/dns")
            .body(())
            .unwrap();
        let (resp_fut2, mut body_send2) = send_req.send_request(req2, false).unwrap();
        body_send2
            .send_data(Bytes::from_static(br#"{"host":"localhost"}"#), true)
            .unwrap();
        let resp2 = resp_fut2.await.unwrap();
        let mut r2 = resp2.into_body();
        let mut out2 = Vec::new();
        while let Some(Ok(c)) = r2.data().await {
            out2.extend_from_slice(&c);
        }
        let v2: serde_json::Value = serde_json::from_slice(&out2).unwrap();
        assert_eq!(v2["ok"], false);
    }

    srv.shutdown().await;
}

#[tokio::test]
async fn e2e_unpinned_dummy_client_cert_gets_decoy_without_tls_alert() {
    let server_cert = generate_ed25519_cert(
        "mtls-decoy.test.local",
        &["mtls-decoy.test.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let pinned_client_cert = generate_ed25519_cert("real-client", &[], &[], false).unwrap();
    let dummy_prober_cert = generate_ed25519_cert("active-prober-dummy", &[], &[], false).unwrap();

    let srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "mtls-anti-probe-01".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_antiprobe_secret_01".into(),
        allowed_client_spki_sha256: vec![pinned_client_cert.spki_sha256_hex.clone()],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        egress_ip: Some("198.51.100.51".into()),
        egress_country: Some("JP".into()),
        egress_asn: None,
        max_streams_per_conn: 32,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: false,
        test_target_override: None,
    })
    .await
    .unwrap();
    let srv_addr = srv.local_addr();

    // 1. Active prober presenting an unpinned dummy client cert over HTTP/1.1 MUST complete TLS
    //    with ZERO alert and receive the 200 OK decoy page.
    {
        let dummy_tls = build_client_tls_connector(
            &server_cert.spki_sha256_hex,
            Some(&dummy_prober_cert.cert_pem),
            Some(std::str::from_utf8(dummy_prober_cert.key_pem.expose()).unwrap()),
            vec![b"http/1.1".to_vec()],
        );
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls = dummy_tls
            .connect(ServerName::try_from("mtls-decoy.test.local").unwrap(), tcp)
            .await
            .expect("unpinned dummy client cert must NOT trigger a TLS alert");
        tls.write_all(b"GET / HTTP/1.1\r\nHost: mtls-decoy.test.local\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"), "{resp_str}");
        assert!(resp_str.contains("X-Content-Type-Options: nosniff"), "{resp_str}");
        assert!(resp_str.contains("Service Online"), "{resp_str}");
    }

    // 2. Active prober presenting an unpinned dummy client cert over HTTP/2 gets 200 decoy on GET /
    //    and 404 decoy (never 401/403, never TLS alert) on POST /<prefix>/ctrl!
    {
        let dummy_h2 = build_client_tls_connector(
            &server_cert.spki_sha256_hex,
            Some(&dummy_prober_cert.cert_pem),
            Some(std::str::from_utf8(dummy_prober_cert.key_pem.expose()).unwrap()),
            vec![b"h2".to_vec()],
        );
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let tls = dummy_h2
            .connect(ServerName::try_from("mtls-decoy.test.local").unwrap(), tcp)
            .await
            .expect("unpinned dummy client cert over H2 must NOT trigger a TLS alert");
        let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let get_req = Request::builder()
            .method(Method::GET)
            .uri("https://mtls-decoy.test.local/")
            .body(())
            .unwrap();
        let (get_fut, _) = send_req.send_request(get_req, true).unwrap();
        let get_resp = get_fut.await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        assert_eq!(
            get_resp
                .headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );

        let ctrl_req = Request::builder()
            .method(Method::POST)
            .uri("https://mtls-decoy.test.local/cm_antiprobe_secret_01/ctrl")
            .body(())
            .unwrap();
        let (ctrl_fut, _) = send_req.send_request(ctrl_req, true).unwrap();
        let ctrl_resp = ctrl_fut.await.unwrap();
        assert_eq!(ctrl_resp.status(), StatusCode::NOT_FOUND);
    }

    srv.shutdown().await;
}

#[tokio::test]
async fn e2e_shutdown_with_active_tun_stream_terminates_cleanly_under_500ms() {
    let server_cert = generate_ed25519_cert(
        "shutdown.test.local",
        &["shutdown.test.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let client_cert = generate_ed25519_cert("shutdown-client", &[], &[], false).unwrap();

    // Upstream holds the connection open until peer closes, notifying us on EOF.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = upstream_listener.accept().await {
            let mut buf = [0u8; 256];
            if let Ok(n) = s.read(&mut buf).await {
                if n > 0 {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
            // Wait until cm-server drops the upstream socket cleanly on shutdown.
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
            let _ = eof_tx.send(());
        }
    });

    let srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "shutdown-node-01".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_shutdown_secret_01".into(),
        allowed_client_spki_sha256: vec![client_cert.spki_sha256_hex.clone()],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        egress_ip: Some("198.51.100.52".into()),
        egress_country: Some("US".into()),
        egress_asn: None,
        max_streams_per_conn: 32,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: true,
        test_target_override: None,
    })
    .await
    .unwrap();
    let srv_addr = srv.local_addr();

    let client_tls = build_client_tls_connector(
        &server_cert.spki_sha256_hex,
        Some(&client_cert.cert_pem),
        Some(std::str::from_utf8(client_cert.key_pem.expose()).unwrap()),
        vec![b"h2".to_vec()],
    );
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let tls = client_tls
        .connect(ServerName::try_from("shutdown.test.local").unwrap(), tcp)
        .await
        .unwrap();
    let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
    let _conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let tun_req = Request::builder()
        .method(Method::POST)
        .uri("https://shutdown.test.local/cm_shutdown_secret_01/tun")
        .body(())
        .unwrap();
    let (tun_resp_fut, mut tun_send) = send_req.send_request(tun_req, false).unwrap();
    let mut first_pkt = encode_tun_open(&TunOpenRequest {
        target: validate_target_with_opts("127.0.0.1", upstream_port, true).unwrap(),
        flags: 0,
    })
    .unwrap();
    first_pkt.extend_from_slice(b"stay-open");
    tun_send.send_data(Bytes::from(first_pkt), false).unwrap();

    let tun_resp = tun_resp_fut.await.unwrap();
    assert_eq!(tun_resp.status(), StatusCode::OK);
    let mut tun_recv = tun_resp.into_body();
    let mut got = Vec::new();
    while got.len() < 2 + b"stay-open".len() {
        let c = tun_recv.data().await.unwrap().unwrap();
        let _ = tun_recv.flow_control().release_capacity(c.len());
        got.extend_from_slice(&c);
    }
    assert_eq!(decode_tun_reply([got[0], got[1]]).unwrap(), TUN_STATUS_OK);
    assert_eq!(&got[2..], b"stay-open");
    assert_eq!(srv.active_streams(), 1);

    // Shutdown while the /tun stream is still active: must terminate cleanly in < 500ms
    // and close the upstream TCP socket without entering a 100% CPU busy-loop!
    let started = std::time::Instant::now();
    srv.shutdown().await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "shutdown with active /tun stream took too long: {elapsed:?}"
    );
    tokio::time::timeout(Duration::from_millis(500), eof_rx)
        .await
        .expect("upstream socket must observe EOF immediately on server shutdown")
        .expect("eof channel");
    let _ = upstream_task.await;
}

#[tokio::test]
async fn e2e_dns_forbidden_ip_does_not_leak_internal_ip_and_rejects_oversized_body() {
    let server_cert = generate_ed25519_cert(
        "dns-leak.test.local",
        &["dns-leak.test.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let client_cert = generate_ed25519_cert("dns-leak-client", &[], &[], false).unwrap();

    let srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "dns-leak-node-01".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_dns_noleak_0001".into(),
        allowed_client_spki_sha256: vec![client_cert.spki_sha256_hex.clone()],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        // Simulated internal IP returned for DNS resolution under test_target_override.
        egress_ip: Some("10.23.45.67".into()),
        egress_country: Some("US".into()),
        egress_asn: None,
        max_streams_per_conn: 32,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: false,
        test_target_override: Some("127.0.0.1:9".parse().unwrap()),
    })
    .await
    .unwrap();
    let srv_addr = srv.local_addr();

    let client_tls = build_client_tls_connector(
        &server_cert.spki_sha256_hex,
        Some(&client_cert.cert_pem),
        Some(std::str::from_utf8(client_cert.key_pem.expose()).unwrap()),
        vec![b"h2".to_vec()],
    );
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let tls = client_tls
        .connect(ServerName::try_from("dns-leak.test.local").unwrap(), tcp)
        .await
        .unwrap();
    let (mut send_req, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. Forbidden resolved IP returns generic message and NEVER leaks "10.23.45.67".
    {
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://dns-leak.test.local/cm_dns_noleak_0001/dns")
            .body(())
            .unwrap();
        let (resp_fut, mut body_send) = send_req.send_request(req, false).unwrap();
        body_send
            .send_data(Bytes::from_static(br#"{"host":"rebind.example.com"}"#), true)
            .unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut r = resp.into_body();
        let mut out = Vec::new();
        while let Some(Ok(c)) = r.data().await {
            out.extend_from_slice(&c);
        }
        let raw_text = String::from_utf8_lossy(&out);
        assert!(
            !raw_text.contains("10.23.45.67"),
            "DNS error response leaked internal IP: {raw_text}"
        );
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["reason"], "DNS resolved to forbidden IP");
    }

    // 2. Oversized body (> 1024 bytes) is explicitly rejected.
    {
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://dns-leak.test.local/cm_dns_noleak_0001/dns")
            .body(())
            .unwrap();
        let (resp_fut, mut body_send) = send_req.send_request(req, false).unwrap();
        let big = format!(r#"{{"host":"{}.example.com"}}"#, "a".repeat(1200));
        body_send.send_data(Bytes::from(big), true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut r = resp.into_body();
        let mut out = Vec::new();
        while let Some(Ok(c)) = r.data().await {
            out.extend_from_slice(&c);
        }
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["ok"], false);
        assert!(
            v["reason"].as_str().unwrap_or("").contains("1024"),
            "expected explicit >1024 rejection, got: {v}"
        );
    }

    srv.shutdown().await;
}

#[tokio::test]
async fn e2e_http1_garbage_gets_400_and_decoy_subdir_and_bad_decoy_dir() {
    let server_cert = generate_ed25519_cert(
        "http1.test.local",
        &["http1.test.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let client_cert = generate_ed25519_cert("http1-client", &[], &[], false).unwrap();

    // Misconfigured nonexistent decoy_dir MUST fail start_server with Err (never silently ignored).
    let bad_start = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "bad-decoy-node".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_bad_decoy_prefix_1".into(),
        allowed_client_spki_sha256: vec![client_cert.spki_sha256_hex.clone()],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: Some("/nonexistent/cm-server-decoy-dir-should-fail".into()),
        egress_ip: None,
        egress_country: None,
        egress_asn: None,
        max_streams_per_conn: 16,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: false,
        test_target_override: None,
    })
    .await;
    assert!(
        bad_start.is_err(),
        "start_server must reject unreadable/nonexistent decoy_dir"
    );

    let decoy_tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(decoy_tmp.path().join("sub")).unwrap();
    std::fs::write(
        decoy_tmp.path().join("sub/index.html"),
        "<html><body>Subdir Home</body></html>",
    )
    .unwrap();
    std::fs::write(decoy_tmp.path().join("feed.xml"), "<rss/>").unwrap();
    std::fs::write(decoy_tmp.path().join("photo.webp"), b"RIFFWEBP").unwrap();

    let srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "http1-node-01".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_http1_secret_0001".into(),
        allowed_client_spki_sha256: vec![client_cert.spki_sha256_hex.clone()],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: Some(decoy_tmp.path().display().to_string()),
        egress_ip: None,
        egress_country: None,
        egress_asn: None,
        max_streams_per_conn: 16,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: false,
        test_target_override: None,
    })
    .await
    .unwrap();
    let srv_addr = srv.local_addr();

    // 1. HTTP/1.1 non-HTTP garbage gets 400 Bad Request!
    {
        let prober_tls = build_client_tls_connector(
            &server_cert.spki_sha256_hex,
            None,
            None,
            vec![b"http/1.1".to_vec()],
        );
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls = prober_tls
            .connect(ServerName::try_from("http1.test.local").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(b"NOT_HTTP_GARBAGE_PAYLOAD\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 400 Bad Request"), "{text}");
        assert!(text.contains("X-Content-Type-Options: nosniff"), "{text}");
    }

    // 2. Fragmented valid HTTP/1.1 request to /sub/ resolves sub/index.html, and .xml/.webp MIME types work.
    for (req_parts, expect_ct, expect_body) in [
        (
            vec!["GET /sub/ HTTP/1.1\r\n", "Host: http1.test.local\r\n\r\n"],
            "Content-Type: text/html; charset=utf-8",
            "Subdir Home",
        ),
        (
            vec!["GET /feed.xml HTTP/1.1\r\nHost: http1.test.local\r\n\r\n"],
            "Content-Type: application/xml; charset=utf-8",
            "<rss/>",
        ),
        (
            vec!["GET /photo.webp HTTP/1.1\r\nHost: http1.test.local\r\n\r\n"],
            "Content-Type: image/webp",
            "RIFFWEBP",
        ),
    ] {
        let prober_tls = build_client_tls_connector(
            &server_cert.spki_sha256_hex,
            None,
            None,
            vec![b"http/1.1".to_vec()],
        );
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls = prober_tls
            .connect(ServerName::try_from("http1.test.local").unwrap(), tcp)
            .await
            .unwrap();
        for part in req_parts {
            tls.write_all(part.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains(expect_ct), "{text}");
        assert!(text.contains("X-Content-Type-Options: nosniff"), "{text}");
        assert!(text.contains(expect_body), "{text}");
    }

    srv.shutdown().await;
}

#[tokio::test]
async fn e2e_ctrl_active_streams_is_per_connection_and_rst_stream_closes_upstream() {
    let server_cert = generate_ed25519_cert(
        "iso.test.local",
        &["iso.test.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let client_a_cert = generate_ed25519_cert("client-a", &[], &[], false).unwrap();
    let client_b_cert = generate_ed25519_cert("client-b", &[], &[], false).unwrap();

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = upstream_listener.accept().await {
            let mut buf = [0u8; 256];
            if let Ok(n) = s.read(&mut buf).await {
                if n > 0 {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
            let _ = eof_tx.send(());
        }
    });

    let srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "iso-node-01".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_iso_secret_00001".into(),
        allowed_client_spki_sha256: vec![
            client_a_cert.spki_sha256_hex.clone(),
            client_b_cert.spki_sha256_hex.clone(),
        ],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        egress_ip: Some("198.51.100.60".into()),
        egress_country: Some("SG".into()),
        egress_asn: None,
        max_streams_per_conn: 32,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: true,
        test_target_override: None,
    })
    .await
    .unwrap();
    let srv_addr = srv.local_addr();

    // Connect Client A and open /ctrl + 1 active /tun stream.
    let tls_a = build_client_tls_connector(
        &server_cert.spki_sha256_hex,
        Some(&client_a_cert.cert_pem),
        Some(std::str::from_utf8(client_a_cert.key_pem.expose()).unwrap()),
        vec![b"h2".to_vec()],
    )
    .connect(
        ServerName::try_from("iso.test.local").unwrap(),
        TcpStream::connect(srv_addr).await.unwrap(),
    )
    .await
    .unwrap();
    let (mut send_a, conn_a) = h2::client::handshake(tls_a).await.unwrap();
    tokio::spawn(async move {
        let _ = conn_a.await;
    });

    let ctrl_req_a = Request::builder()
        .method(Method::POST)
        .uri("https://iso.test.local/cm_iso_secret_00001/ctrl")
        .body(())
        .unwrap();
    let (ctrl_fut_a, mut ctrl_send_a) = send_a.send_request(ctrl_req_a, false).unwrap();
    ctrl_send_a
        .send_data(
            Bytes::from(
                encode_control_frame(&ControlMessage::ClientHello(ClientHello {
                    protocol: 1,
                    session_id: "aaaa1111bbbb2222cccc3333dddd4444".into(),
                    client_version: "0.7.0".into(),
                    max_streams: 32,
                }))
                .unwrap(),
            ),
            false,
        )
        .unwrap();
    let mut ctrl_recv_a = ctrl_fut_a.await.unwrap().into_body();
    let mut buf_a = Vec::new();
    loop {
        let c = ctrl_recv_a.data().await.unwrap().unwrap();
        let _ = ctrl_recv_a.flow_control().release_capacity(c.len());
        buf_a.extend_from_slice(&c);
        if try_pop_control_frame(&mut buf_a).unwrap().is_some() {
            break;
        }
    }

    let tun_req_a = Request::builder()
        .method(Method::POST)
        .uri("https://iso.test.local/cm_iso_secret_00001/tun")
        .body(())
        .unwrap();
    let (tun_fut_a, mut tun_send_a) = send_a.send_request(tun_req_a, false).unwrap();
    let mut pkt = encode_tun_open(&TunOpenRequest {
        target: validate_target_with_opts("127.0.0.1", upstream_port, true).unwrap(),
        flags: 0,
    })
    .unwrap();
    pkt.extend_from_slice(b"ping-a");
    tun_send_a.send_data(Bytes::from(pkt), false).unwrap();
    let mut tun_recv_a = tun_fut_a.await.unwrap().into_body();
    let mut got_a = Vec::new();
    while got_a.len() < 2 + b"ping-a".len() {
        let c = tun_recv_a.data().await.unwrap().unwrap();
        let _ = tun_recv_a.flow_control().release_capacity(c.len());
        got_a.extend_from_slice(&c);
    }
    assert_eq!(decode_tun_reply([got_a[0], got_a[1]]).unwrap(), TUN_STATUS_OK);

    // Connect Client B and open /ctrl (0 /tun streams on Client B).
    let tls_b = build_client_tls_connector(
        &server_cert.spki_sha256_hex,
        Some(&client_b_cert.cert_pem),
        Some(std::str::from_utf8(client_b_cert.key_pem.expose()).unwrap()),
        vec![b"h2".to_vec()],
    )
    .connect(
        ServerName::try_from("iso.test.local").unwrap(),
        TcpStream::connect(srv_addr).await.unwrap(),
    )
    .await
    .unwrap();
    let (mut send_b, conn_b) = h2::client::handshake(tls_b).await.unwrap();
    tokio::spawn(async move {
        let _ = conn_b.await;
    });

    let ctrl_req_b = Request::builder()
        .method(Method::POST)
        .uri("https://iso.test.local/cm_iso_secret_00001/ctrl")
        .body(())
        .unwrap();
    let (ctrl_fut_b, mut ctrl_send_b) = send_b.send_request(ctrl_req_b, false).unwrap();
    ctrl_send_b
        .send_data(
            Bytes::from(
                encode_control_frame(&ControlMessage::ClientHello(ClientHello {
                    protocol: 1,
                    session_id: "bbbb1111cccc2222dddd3333eeee4444".into(),
                    client_version: "0.7.0".into(),
                    max_streams: 32,
                }))
                .unwrap(),
            ),
            false,
        )
        .unwrap();
    let mut ctrl_recv_b = ctrl_fut_b.await.unwrap().into_body();
    let mut buf_b = Vec::new();
    loop {
        let c = ctrl_recv_b.data().await.unwrap().unwrap();
        let _ = ctrl_recv_b.flow_control().release_capacity(c.len());
        buf_b.extend_from_slice(&c);
        if try_pop_control_frame(&mut buf_b).unwrap().is_some() {
            break;
        }
    }

    // Client A Ping -> Pong.active_streams == 1.
    ctrl_send_a
        .send_data(
            Bytes::from(
                encode_control_frame(&ControlMessage::Ping(ControlPing {
                    seq: 10,
                    client_mono_ns: 1,
                }))
                .unwrap(),
            ),
            false,
        )
        .unwrap();
    let pong_a = loop {
        let c = ctrl_recv_a.data().await.unwrap().unwrap();
        let _ = ctrl_recv_a.flow_control().release_capacity(c.len());
        buf_a.extend_from_slice(&c);
        if let Some(m) = try_pop_control_frame(&mut buf_a).unwrap() {
            break m;
        }
    };
    match pong_a {
        ControlMessage::Pong(p) => assert_eq!(p.active_streams, 1),
        other => panic!("expected Pong for Client A, got {other:?}"),
    }

    // Client B Ping -> Pong.active_streams == 0 (MUST NOT see Client A's active stream!).
    ctrl_send_b
        .send_data(
            Bytes::from(
                encode_control_frame(&ControlMessage::Ping(ControlPing {
                    seq: 20,
                    client_mono_ns: 2,
                }))
                .unwrap(),
            ),
            false,
        )
        .unwrap();
    let pong_b = loop {
        let c = ctrl_recv_b.data().await.unwrap().unwrap();
        let _ = ctrl_recv_b.flow_control().release_capacity(c.len());
        buf_b.extend_from_slice(&c);
        if let Some(m) = try_pop_control_frame(&mut buf_b).unwrap() {
            break m;
        }
    };
    match pong_b {
        ControlMessage::Pong(p) => assert_eq!(
            p.active_streams, 0,
            "Client B must NOT observe Client A's active_streams count"
        ),
        other => panic!("expected Pong for Client B, got {other:?}"),
    }

    // Opening a second concurrent /ctrl stream on Client B's H2 connection is refused.
    let second_ctrl_req = Request::builder()
        .method(Method::POST)
        .uri("https://iso.test.local/cm_iso_secret_00001/ctrl")
        .body(())
        .unwrap();
    let (second_ctrl_fut, _) = send_b.send_request(second_ctrl_req, false).unwrap();
    let second_ctrl_res = second_ctrl_fut.await;
    assert!(
        second_ctrl_res.is_err(),
        "second concurrent /ctrl stream on same connection must be reset"
    );

    // Sending RST_STREAM on Client A's /tun stream immediately closes the upstream TCP socket!
    tun_send_a.send_reset(h2::Reason::CANCEL);
    drop(tun_recv_a);
    tokio::time::timeout(Duration::from_millis(500), eof_rx)
        .await
        .expect("upstream socket must close promptly upon H2 RST_STREAM")
        .expect("eof channel");
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    while srv.active_streams() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(srv.active_streams(), 0);

    let _ = upstream_task.await;
    srv.shutdown().await;
}

#[test]
fn debug_redacts_server_secrets_and_cli_lifecycle_hardening() {
    let psk = PskKeyEntry {
        key_id: "k1".into(),
        psk_hex: "deadbeef".repeat(8),
    };
    let psk_dbg = format!("{psk:?}");
    assert!(psk_dbg.contains("[REDACTED]"));
    assert!(!psk_dbg.contains("deadbeef"));

    let cfg = ServerConfig {
        listen: "127.0.0.1:443".into(),
        node_id: "n1".into(),
        tls_cert_pem: "CERT".into(),
        tls_key_pem: "SUPER_SECRET_PRIVATE_KEY_MATERIAL".into(),
        secret_prefix: "cm_top_secret_prefix_123456".into(),
        allowed_client_spki_sha256: vec![],
        psk_keys: vec![psk],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        egress_ip: None,
        egress_country: None,
        egress_asn: None,
        max_streams_per_conn: 64,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: false,
        test_target_override: None,
    };
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains("SUPER_SECRET_PRIVATE_KEY_MATERIAL"));
    assert!(!cfg_dbg.contains("cm_top_secret_prefix_123456"));
    assert!(!cfg_dbg.contains("deadbeef"));

    // CLI hardening regression checks via real `cm-server` binary.
    let bin = env!("CARGO_BIN_EXE_cm-server");
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("etc");

    // 1. init succeeds, generates 192-bit prefix (51 chars), LoadCredential systemd unit,
    //    and refuses overwrite without --force.
    let init_out = std::process::Command::new(bin)
        .args([
            "init",
            "--domain",
            "tunnel.example.com",
            "--listen",
            "127.0.0.1:8443",
            "--port",
            "443",
            "--out-dir",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let cfg_file = out_dir.join("server-config.json");
    let parsed_cfg: ServerConfig =
        serde_json::from_slice(&std::fs::read(&cfg_file).unwrap()).unwrap();
    assert_eq!(parsed_cfg.secret_prefix.len(), 51);
    assert!(parsed_cfg.secret_prefix.starts_with("cm_"));

    let unit = std::fs::read_to_string(out_dir.join("cm-server.service")).unwrap();
    assert!(unit.contains("DynamicUser=yes"), "{unit}");
    assert!(unit.contains("LoadCredential=server-config.json:"), "{unit}");
    assert!(
        unit.contains("ExecStart=/usr/local/bin/cm-server serve --config ${CREDENTIALS_DIRECTORY}/server-config.json"),
        "{unit}"
    );
    assert!(unit.contains("PrivateDevices=yes"), "{unit}");
    assert!(unit.contains("MemoryMax=256M"), "{unit}");

    let init_overwrite = std::process::Command::new(bin)
        .args([
            "init",
            "--domain",
            "tunnel.example.com",
            "--out-dir",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !init_overwrite.status.success(),
        "init without --force must refuse overwriting existing server-config.json"
    );

    // 2. doctor passes on fresh config.
    let doc_ok = std::process::Command::new(bin)
        .args(["doctor", "--config", cfg_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        doc_ok.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doc_ok.stdout)
    );

    // 3. revoke-client refuses revoking the last client without --force.
    let first_spki = parsed_cfg.allowed_client_spki_sha256[0].clone();
    let rev_last = std::process::Command::new(bin)
        .args([
            "revoke-client",
            "--config",
            cfg_file.to_str().unwrap(),
            "--id",
            &first_spki,
        ])
        .output()
        .unwrap();
    assert!(
        !rev_last.status.success(),
        "revoke-client must refuse revoking the last remaining client without --force"
    );

    // 4. add-client rejects punctuation-only --name, succeeds for valid name with restart_required: true,
    //    and refuses overwriting existing profile without --force.
    let clients_dir = tmp.path().join("clients");
    let bad_name = std::process::Command::new(bin)
        .args([
            "add-client",
            "--config",
            cfg_file.to_str().unwrap(),
            "--domain",
            "tunnel.example.com",
            "--name",
            "...",
            "--out-dir",
            clients_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_name.status.success());

    let add_ok = std::process::Command::new(bin)
        .args([
            "add-client",
            "--config",
            cfg_file.to_str().unwrap(),
            "--domain",
            "tunnel.example.com",
            "--name",
            "macbook-pro",
            "--auth",
            "psk",
            "--out-dir",
            clients_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        add_ok.status.success(),
        "add-client failed: {}",
        String::from_utf8_lossy(&add_ok.stderr)
    );
    let add_json: serde_json::Value = serde_json::from_slice(&add_ok.stdout).unwrap();
    assert_eq!(add_json["restart_required"], true);

    let add_dup = std::process::Command::new(bin)
        .args([
            "add-client",
            "--config",
            cfg_file.to_str().unwrap(),
            "--domain",
            "tunnel.example.com",
            "--name",
            "macbook-pro",
            "--auth",
            "psk",
            "--out-dir",
            clients_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !add_dup.status.success(),
        "add-client must refuse overwriting existing profile without --force"
    );

    // Now revoking first_spki succeeds (1 PSK client remains) and sets restart_required: true.
    let rev_ok = std::process::Command::new(bin)
        .args([
            "revoke-client",
            "--config",
            cfg_file.to_str().unwrap(),
            "--id",
            &first_spki,
        ])
        .output()
        .unwrap();
    assert!(
        rev_ok.status.success(),
        "revoke-client failed: {}",
        String::from_utf8_lossy(&rev_ok.stderr)
    );
    let rev_json: serde_json::Value = serde_json::from_slice(&rev_ok.stdout).unwrap();
    assert_eq!(rev_json["restart_required"], true);

    // 5. doctor fails when cert & key do not match!
    let other_cert = generate_ed25519_cert("other.example.com", &["other.example.com"], &[], true).unwrap();
    let mut bad_cfg: ServerConfig =
        serde_json::from_slice(&std::fs::read(&cfg_file).unwrap()).unwrap();
    bad_cfg.tls_key_pem = String::from_utf8(other_cert.key_pem.expose().to_vec()).unwrap();
    let bad_cfg_path = tmp.path().join("bad-server-config.json");
    std::fs::write(&bad_cfg_path, serde_json::to_vec_pretty(&bad_cfg).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad_cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let doc_bad = std::process::Command::new(bin)
        .args(["doctor", "--config", bad_cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!doc_bad.status.success());
    let doc_bad_json: serde_json::Value = serde_json::from_slice(&doc_bad.stdout).unwrap();
    assert_eq!(doc_bad_json["cert_key_match_ok"], false);

    // 6. doctor fails when allow_loopback_egress_for_tests is true!
    let mut loopback_cfg: ServerConfig =
        serde_json::from_slice(&std::fs::read(&cfg_file).unwrap()).unwrap();
    loopback_cfg.allow_loopback_egress_for_tests = true;
    let loopback_cfg_path = tmp.path().join("loopback-server-config.json");
    std::fs::write(
        &loopback_cfg_path,
        serde_json::to_vec_pretty(&loopback_cfg).unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&loopback_cfg_path, std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let doc_loopback = std::process::Command::new(bin)
        .args(["doctor", "--config", loopback_cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!doc_loopback.status.success());
    let doc_loopback_json: serde_json::Value =
        serde_json::from_slice(&doc_loopback.stdout).unwrap();
    assert_eq!(doc_loopback_json["anti_ssrf_production"], false);
}

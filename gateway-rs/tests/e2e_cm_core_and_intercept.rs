//! Full-stack end-to-end integration test for Claude Monitor 0.7's self-developed
//! pure-Rust security proxy core (`cm-core`), custom `CM-Tunnel v1` protocol
//! (`cm-server` <-> `CmTunnelDriver`), and kernel/SNI traffic interception engine
//! (`intercept.rs` + `traffic.*` / `proxy.cm_import` Console v2 RPCs).

use cfc_gateway::clock::{Clock, SystemMonotonicClock};
use cfc_gateway::console::ConsoleBackend;
use cfc_gateway::intercept::{RuleAction, TrafficPolicyConfig, TrafficPolicyMode, TrafficRule};
use cfc_gateway::service::{GatewayService, HelperHeartbeat, ServiceConfig};
use cfc_gateway::types::{Event, APP_SCOPE};
use cm_proto::cert::generate_ed25519_cert;
use cm_proto::uri::{CmAuthConfig, CmNodeConfig, CmProfile, CmTransport};
use cm_server::{start_server, ServerConfig, DEFAULT_DECOY_HTML};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};

fn build_synthetic_tls_client_hello(sni: &str) -> Vec<u8> {
    let nb = sni.as_bytes();
    let list_len = 1 + 2 + nb.len();
    let mut ext = Vec::new();
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
    ext.extend_from_slice(&(list_len as u16).to_be_bytes());
    ext.push(0x00); // host_name
    ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
    ext.extend_from_slice(nb);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x55; 32]);
    body.push(0x00);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(0x01);
    body.push(0x00);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs = Vec::new();
    hs.push(0x01);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

struct TestConsoleClient {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
    next_id: u64,
    session_id: String,
}

impl TestConsoleClient {
    async fn connect(path: &std::path::Path) -> Self {
        let stream = UnixStream::connect(path).await.expect("connect console-v2.sock");
        let (r, w) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(r),
            writer: w,
            next_id: 1,
            session_id: String::new(),
        };
        let hello = json!({
            "v": 2,
            "id": client.next_id,
            "action": "hello",
            "console_version": "0.7.0",
            "capabilities": ["proxy-v1", "traffic-v1"]
        });
        client.next_id += 1;
        client.write_json(&hello).await;
        loop {
            let ev = client.read_json().await;
            if ev.get("event").and_then(Value::as_str) == Some("attached") {
                client.session_id = ev["session_id"].as_str().unwrap().to_string();
                break;
            }
        }
        client
    }

    async fn write_json(&mut self, v: &Value) {
        let mut line = serde_json::to_vec(v).unwrap();
        line.push(b'\n');
        self.writer.write_all(&line).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn read_json(&mut self) -> Value {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), self.reader.read_line(&mut line))
            .await
            .expect("console read timeout")
            .expect("console read io");
        serde_json::from_str(line.trim()).expect("valid json line")
    }

    async fn rpc(&mut self, action: &str, mut extra: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let obj = extra.as_object_mut().expect("extra object");
        obj.insert("v".into(), json!(2));
        obj.insert("id".into(), json!(id));
        obj.insert("action".into(), json!(action));
        obj.insert("session_id".into(), json!(self.session_id));
        self.write_json(&extra).await;
        loop {
            let ev = self.read_json().await;
            if ev.get("event").and_then(Value::as_str) == Some("reply")
                && ev.get("id").and_then(Value::as_u64) == Some(id)
            {
                return ev;
            }
        }
    }
}

async fn connect_http_connect(gw_port: u16, target: &str) -> (TcpStream, String) {
    let mut s = TcpStream::connect(("127.0.0.1", gw_port))
        .await
        .expect("connect gateway");
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let mut resp = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut b))
            .await
            .expect("read connect reply timeout")
            .unwrap();
        if n == 0 {
            break;
        }
        resp.push(b[0]);
        if resp.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    (s, String::from_utf8_lossy(&resp).into_owned())
}

#[tokio::test]
async fn e2e_cm_core_tunnel_sni_allowlist_kill_and_dual_revoke() {
    // 1. Start a local TCP echo target server counting every accepted connection.
    let echo_hits = Arc::new(AtomicUsize::new(0));
    let echo_hits_srv = Arc::clone(&echo_hits);
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            echo_hits_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 2. Start a real TLS 1.3 + HTTP/2 mTLS `cm-server` routing validated public domains
    //    to our local echo target (`test_target_override`) without disabling SSRF rules!
    let server_cert = generate_ed25519_cert(
        "cm-e2e.local",
        &["cm-e2e.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let client_cert = generate_ed25519_cert("mac-e2e", &[], &[], false).unwrap();

    let cm_srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "tokyo-e2e-01".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_e2e_secret_987654".into(),
        allowed_client_spki_sha256: vec![client_cert.spki_sha256_hex.clone()],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        egress_ip: Some("198.51.100.77".into()),
        egress_country: Some("JP".into()),
        egress_asn: Some("AS64512".into()),
        max_streams_per_conn: 64,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: false,
        test_target_override: Some(echo_addr),
    })
    .await
    .expect("start cm-server");
    let srv_port = cm_srv.local_addr().port();

    // 3. Start real `GatewayService` in an isolated temp directory (0700).
    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(SystemMonotonicClock::new());
    let mut cfg = ServiceConfig::for_tests(tmp.path()).expect("ServiceConfig::for_tests");
    cfg.clock = clock.clone();
    cfg.experimental_builtin_allowed = true;

    let svc = GatewayService::start(cfg).await.expect("start GatewayService");
    let gw_port = svc.app_port();
    let mut console = TestConsoleClient::connect(svc.console_socket_path()).await;

    // 4. Import real `CmProfile` via `proxy.cm_import` RPC!
    let profile = CmProfile {
        version: 1,
        nodes: vec![CmNodeConfig {
            name: "Tokyo E2E".into(),
            server: "127.0.0.1".into(),
            port: srv_port,
            sni: "cm-e2e.local".into(),
            spki_sha256: server_cert.spki_sha256_hex.clone(),
            secret_prefix: "cm_e2e_secret_987654".into(),
            require_webpki: false,
            transport: CmTransport::H2,
            auth: CmAuthConfig::Mtls {
                client_cert_pem: client_cert.cert_pem.clone(),
                client_key_pem: String::from_utf8(client_cert.key_pem.expose().to_vec()).unwrap(),
            },
        }],
        active_node: Some("Tokyo E2E".into()),
        failover_enabled: true,
    };
    let import_reply = console
        .rpc(
            "proxy.cm_import",
            json!({ "content": serde_json::to_string(&profile).unwrap() }),
        )
        .await;
    assert_eq!(import_reply["ok"], json!(true), "proxy.cm_import failed: {import_reply}");
    assert_eq!(import_reply["data"]["active_node"], json!("Tokyo E2E"));
    assert_eq!(import_reply["data"]["active_protocol"], json!("cm-tunnel-v1"));
    let gen_after_import = import_reply["data"]["generation"].as_u64().unwrap();

    // 5. Switch to BuiltinAppOnly (`cm-core`), verify `proxy.list` and live `/ctrl` `proxy.probe_delay`!
    let mode_reply = console
        .rpc(
            "proxy.set_mode",
            json!({
                "expected_generation": gen_after_import,
                "mode": "builtin_app_only",
                "acknowledge_experimental": true
            }),
        )
        .await;
    assert_eq!(mode_reply["ok"], json!(true), "proxy.set_mode failed: {mode_reply}");

    let list_reply = console.rpc("proxy.list", json!({})).await;
    assert_eq!(list_reply["ok"], json!(true));
    assert_eq!(list_reply["data"]["entry_group"], json!("cm-core"));
    assert_eq!(list_reply["data"]["groups"][0]["members"][0]["name"], json!("Tokyo E2E"));

    let probe_reply = console
        .rpc("proxy.probe_delay", json!({ "node": "Tokyo E2E" }))
        .await;
    assert_eq!(probe_reply["ok"], json!(true), "live cm-server RTT probe failed: {probe_reply}");
    assert!(probe_reply["data"]["delay_ms"].as_u64().unwrap() >= 1);

    // 6. Admit the gateway via valid PolicyEngine leases (helper heartbeat without Mihomo -> cm-core epoch + VPN + 2x proxy health).
    let now_ns = clock.now_ns();
    svc.backend().ingest_helper_heartbeat(HelperHeartbeat {
        seq: 1,
        checked_monotonic_ns: now_ns,
        ok: true,
        reason: None,
        pf_ok: true,
        process_count: 1,
        recheck_ps: false,
        santa: None,
        updates: None,
        mihomo: None,
    });
    let digest = svc.cm_core().digest_v2().unwrap();
    let cm_epoch = format!("cm-core:Tokyo E2E:{digest}");
    let cur_gen = svc.backend().step_policy_event(Event::Tick).generation;
    svc.backend().step_policy_event(Event::VpnReport {
        ok: true,
        retryable: false,
        exit_unavailable: false,
        transport_failure: false,
        device: Some(APP_SCOPE.to_string()),
        route_key: Some(cm_epoch.clone()),
        managed_epoch: Some(cm_epoch.clone()),
        generation: Some(cur_gen),
        exit_ip: Some("198.51.100.77".into()),
        exit_country: Some("JP".into()),
        reason: "VPN 必检通过".into(),
    });
    for _ in 0..2 {
        svc.backend().step_policy_event(Event::ProxyProbeStart {
            generation: Some(cur_gen),
            route_key: Some(cm_epoch.clone()),
            retry: false,
        });
        svc.backend().step_policy_event(Event::ProxyProbeResult {
            ok: true,
            generation: Some(cur_gen),
            route_key: Some(cm_epoch.clone()),
            error_kind: None,
            timed_out: false,
            http_status: Some(200),
            elapsed_ms: Some(12),
            is_retry: false,
            cycle_timed_out: false,
            detail: None,
        });
    }
    assert!(svc.gate().is_permitted_now(), "Gate must be permitted after full checks");

    // 7. Test A: Matching TLS ClientHello SNI (`api.anthropic.com`) flows cleanly through cm-server!
    {
        let (mut stream, resp) = connect_http_connect(gw_port, "api.anthropic.com:443").await;
        assert!(resp.starts_with("HTTP/1.1 200"), "expected 200, got: {resp}");
        let hello = build_synthetic_tls_client_hello("api.anthropic.com");
        stream.write_all(&hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, hello, "real CM-Tunnel v1 stream must echo exact TLS ClientHello");
    }
    assert_eq!(echo_hits.load(Ordering::SeqCst), 1);

    // 8. Test B: Zero-MITM Domain Fronting SNI Mismatch (`CONNECT api.anthropic.com` + SNI `evil.fronting.example`)
    //    MUST be dropped with ZERO upstream connections to echo server!
    {
        let (mut stream, resp) = connect_http_connect(gw_port, "api.anthropic.com:443").await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        let evil_hello = build_synthetic_tls_client_hello("evil.fronting.example");
        stream.write_all(&evil_hello).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("SNI mismatch must close immediately")
            .unwrap_or(0);
        assert_eq!(n, 0, "SNI mismatch must close with 0 bytes echoed");
    }
    assert_eq!(
        echo_hits.load(Ordering::SeqCst),
        1,
        "SNI mismatch MUST NOT dial cm-server or echo target"
    );

    // 9. Test C: Switch TrafficPolicy to strict `AllowList` via `traffic.set_policy` RPC!
    let mut strict_policy = TrafficPolicyConfig::default();
    strict_policy.mode = TrafficPolicyMode::AllowList;
    strict_policy.rules.push(TrafficRule {
        id: "deny-statsig".into(),
        pattern: "statsig.anthropic.com".into(),
        action: RuleAction::Deny,
        app_scope: None,
        builtin: false,
        note: Some("Block telemetry".into()),
    });
    let pol_reply = console
        .rpc(
            "traffic.set_policy",
            json!({ "policy": strict_policy, "kill_matching_deny": true }),
        )
        .await;
    assert_eq!(pol_reply["ok"], json!(true), "traffic.set_policy failed: {pol_reply}");

    // Unauthorized domain returns 403 Forbidden with ZERO upstream hits!
    {
        let (_s, resp) = connect_http_connect(gw_port, "unauthorized.example.com:443").await;
        assert!(resp.starts_with("HTTP/1.1 403"), "AllowList must return 403, got: {resp}");
    }
    // Explicit Deny overrides wildcard Allow (`statsig.anthropic.com` vs `*.anthropic.com`)!
    {
        let (_s, resp) = connect_http_connect(gw_port, "statsig.anthropic.com:443").await;
        assert!(resp.starts_with("HTTP/1.1 403"), "Deny must override Allow, got: {resp}");
    }
    assert_eq!(echo_hits.load(Ordering::SeqCst), 1, "blocked domains must hit upstream 0 times");

    // 10. Test D: Active flow live kill via `traffic.kill_flow` RPC!
    {
        let (mut stream, resp) = connect_http_connect(gw_port, "api.anthropic.com:443").await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        let hello = build_synthetic_tls_client_hello("api.anthropic.com");
        stream.write_all(&hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        stream.read_exact(&mut echoed).await.unwrap();

        let snap = console.rpc("traffic.snapshot", json!({ "limit": 20 })).await;
        assert_eq!(snap["ok"], json!(true));
        let flows = snap["data"]["flows"].as_array().unwrap();
        let active = flows
            .iter()
            .find(|f| f["verdict"] == "active")
            .expect("must have active flow");
        let flow_id = active["flow_id"].as_u64().unwrap();

        let kill_reply = console
            .rpc("traffic.kill_flow", json!({ "flow_id": flow_id }))
            .await;
        assert_eq!(kill_reply["ok"], json!(true));
        assert_eq!(kill_reply["data"]["killed"], json!(true));

        let mut probe = [0u8; 16];
        let r = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut probe))
            .await
            .expect("killed flow must terminate promptly");
        assert!(matches!(r, Ok(0) | Err(_)), "killed flow must close");
    }

    // 11. Test E: Manual `block` triggers Gate revocation + `0x05 RevokeSession` to `cm-server`!
    {
        let (mut stream, resp) = connect_http_connect(gw_port, "api.anthropic.com:443").await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        let hello = build_synthetic_tls_client_hello("api.anthropic.com");
        stream.write_all(&hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert!(cm_srv.active_streams() >= 1);

        let block_reply = console.rpc("block", json!({})).await;
        assert_eq!(block_reply["ok"], json!(true));

        let mut probe = [0u8; 16];
        let r = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut probe))
            .await
            .expect("revoked stream must terminate immediately");
        assert!(matches!(r, Ok(0) | Err(_)));

        // Wait briefly for server-side `0x05 RevokeSession` teardown to bring `active_streams` to 0!
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while cm_srv.active_streams() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            cm_srv.active_streams(),
            0,
            "cm-server must immediately tear down all active streams on 0x05 RevokeSession"
        );
    }

    // Verify final `traffic.snapshot` recorded SNI mismatch, policy blocks, and kill!
    let final_snap = console.rpc("traffic.snapshot", json!({ "limit": 50 })).await;
    let flows = final_snap["data"]["flows"].as_array().unwrap();
    assert!(flows.iter().any(|f| f["verdict"] == "blocked_sni_mismatch"));
    assert!(flows.iter().any(|f| f["verdict"] == "blocked_policy"));
    assert!(flows.iter().any(|f| f["verdict"] == "killed_by_user"));

    svc.request_shutdown();
    let _ = svc.run_until_shutdown().await;
    cm_srv.shutdown().await;
}

/// Real production-supervisor E2E test (`enable_background_supervisors = true`):
/// - Verifies `authorize` in `cm-core` mode launches `cm-helper prepare --mode external`
///   (3-rule PF anchor, ZERO Mihomo binary!).
/// - Verifies real background `run_vpn_probe_supervisor` (all 5 checks including live `/dns`)
///   + `run_health_probe_supervisor` automatically open `Gate` with ZERO manual policy injection.
/// - Verifies real multi-node automatic failover when `Tokyo Primary` dies -> `Osaka Backup`
///   is automatically selected, re-verified end-to-end, and resumes traffic.
/// - Verifies unsafe domestic egress (`CN`) fails closed (`Gate` remains `Blocked`).
#[tokio::test]
async fn e2e_cm_core_full_supervisors_authorize_failover_and_unsafe_egress() {
    use cfc_gateway::privileged::PrivilegedLauncher;
    use cfc_gateway::service::{
        encode_helper_frame, read_helper_frame_async, write_helper_frame_async, HelperHello,
        HelperHelloAck, HelperModeWire, HELPER_IPC_PROTOCOL, HELPER_SOCKET_NAME,
        RENDEZVOUS_DIR_PREFIX, TAG_HEARTBEAT, TAG_HELLO, TAG_HELLO_ACK,
    };
    use std::path::Path;
    use std::pin::Pin;
    use std::sync::Mutex;

    // 1. Start local TCP echo target server.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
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

    // 2. Start THREE real `cm-server` instances: Tokyo Primary (JP), Osaka Backup (JP), Beijing Unsafe (CN).
    let client_cert = generate_ed25519_cert("mac-sup", &[], &[], false).unwrap();
    let make_srv = |name: &str, ip: &str, cc: &str| {
        let client_spki = client_cert.spki_sha256_hex.clone();
        let client_cert_pem = client_cert.cert_pem.clone();
        let client_key_pem = String::from_utf8(client_cert.key_pem.expose().to_vec()).unwrap();
        let name = name.to_string();
        let ip = ip.to_string();
        let cc = cc.to_string();
        async move {
            let sni = format!("{name}.cm.local");
            let scert = generate_ed25519_cert(
                &sni,
                &[sni.as_str()],
                &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                true,
            )
            .unwrap();
            let prefix = format!("cm_sup_{name}_123456");
            let srv = start_server(ServerConfig {
                listen: "127.0.0.1:0".into(),
                node_id: name.clone(),
                tls_cert_pem: scert.cert_pem.clone(),
                tls_key_pem: String::from_utf8(scert.key_pem.expose().to_vec()).unwrap(),
                secret_prefix: prefix.clone(),
                allowed_client_spki_sha256: vec![client_spki],
                psk_keys: vec![],
                decoy_html: DEFAULT_DECOY_HTML.into(),
                decoy_dir: None,
                egress_ip: Some(ip),
                egress_country: Some(cc),
                egress_asn: Some("AS64512".into()),
                max_streams_per_conn: 64,
                dial_timeout_ms: 5_000,
                allow_loopback_egress_for_tests: false,
                test_target_override: Some(echo_addr),
            })
            .await
            .unwrap();
            let node = CmNodeConfig {
                name,
                server: "127.0.0.1".into(),
                port: srv.local_addr().port(),
                sni,
                spki_sha256: scert.spki_sha256_hex,
                secret_prefix: prefix,
                require_webpki: false,
                transport: CmTransport::H2,
                auth: CmAuthConfig::Mtls {
                    client_cert_pem,
                    client_key_pem,
                },
            };
            (srv, node)
        }
    };

    let (primary_srv, primary_node) = make_srv("tokyo-primary", "198.51.100.11", "JP").await;
    let (backup_srv, backup_node) = make_srv("osaka-backup", "198.51.100.22", "JP").await;
    let (unsafe_srv, unsafe_node) = make_srv("beijing-unsafe", "203.0.113.88", "CN").await;

    // 3. Injectable mock `PrivilegedLauncher` that records exact CLI args, connects to
    //    `HelperRendezvous`, completes Hello/HelloAck (`HelperModeWire::External`), and
    //    emits real `HelperHeartbeat { mihomo: None, pf_ok: true, ok: true }` every 250ms.
    struct MockCmCoreHelperLauncher {
        rendezvous_root: std::path::PathBuf,
        clock: Arc<SystemMonotonicClock>,
        captured_args: Arc<Mutex<Vec<Vec<String>>>>,
        stop_tx: Arc<tokio::sync::watch::Sender<bool>>,
    }

    impl PrivilegedLauncher for MockCmCoreHelperLauncher {
        fn run_helper(
            &self,
            _helper_bin: &Path,
            args: Vec<String>,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<Value, String>> + Send + '_>> {
            let root = self.rendezvous_root.clone();
            let clock = Arc::clone(&self.clock);
            let captured = Arc::clone(&self.captured_args);
            let mut stop_rx = self.stop_tx.subscribe();
            Box::pin(async move {
                captured.lock().unwrap().push(args.clone());
                if args.first().map(String::as_str) == Some("launch") {
                    return Ok(json!({ "ok": true, "pid": std::process::id() }));
                }
                let token = args
                    .windows(2)
                    .find(|w| w[0] == "--session-token")
                    .map(|w| w[1].clone())
                    .ok_or("missing --session-token")?;
                let sock_path = root
                    .join(format!("{RENDEZVOUS_DIR_PREFIX}{token}"))
                    .join(HELPER_SOCKET_NAME);
                let mut stream = UnixStream::connect(&sock_path)
                    .await
                    .map_err(|e| format!("connect helper rendezvous: {e}"))?;

                let hello = HelperHello {
                    protocol: HELPER_IPC_PROTOCOL,
                    helper_pid: std::process::id(),
                    mode: HelperModeWire::External,
                    pf_baseline: ["a".repeat(64), "b".repeat(64)],
                    mihomo_sha256: None,
                };
                let hello_frame =
                    encode_helper_frame(TAG_HELLO, &serde_json::to_vec(&hello).unwrap()).unwrap();
                write_helper_frame_async(&mut stream, &hello_frame, Duration::from_secs(2))
                    .await
                    .map_err(|e| e.to_string())?;
                let (ack_tag, ack_payload) =
                    read_helper_frame_async(&mut stream, Some(Duration::from_secs(2)))
                        .await
                        .map_err(|e| e.to_string())?;
                assert_eq!(ack_tag, TAG_HELLO_ACK);
                let ack: HelperHelloAck =
                    serde_json::from_slice(&ack_payload).expect("deserialize HelperHelloAck");
                assert_eq!(
                    ack.mode,
                    HelperModeWire::External,
                    "P0-1 regression: HelloAck.mode MUST match HelperModeWire::External in cm-core mode!"
                );

                // Spawn continuous heartbeat loop (mihomo: None -> exercises pure cm-core path!).
                tokio::spawn(async move {
                    let mut seq = 1u64;
                    loop {
                        let hb = HelperHeartbeat {
                            seq,
                            checked_monotonic_ns: clock.now_ns(),
                            ok: true,
                            reason: None,
                            pf_ok: true,
                            process_count: 1,
                            recheck_ps: false,
                            santa: None,
                            updates: None,
                            mihomo: None,
                        };
                        seq += 1;
                        let frame = encode_helper_frame(
                            TAG_HEARTBEAT,
                            &serde_json::to_vec(&hb).unwrap(),
                        )
                        .unwrap();
                        if write_helper_frame_async(&mut stream, &frame, Duration::from_secs(1))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        tokio::select! {
                            _ = stop_rx.changed() => if *stop_rx.borrow() { break; },
                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                        }
                    }
                });

                Ok(json!({ "ok": true, "mode": "external" }))
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let rdv_tmp = tempfile::Builder::new()
        .prefix("cmr")
        .tempdir_in("/tmp")
        .unwrap();
    let clock = Arc::new(SystemMonotonicClock::new());
    let captured_args = Arc::new(Mutex::new(Vec::new()));
    let (helper_stop_tx, _helper_stop_rx) = tokio::sync::watch::channel(false);
    let mut cfg = ServiceConfig::for_tests(tmp.path()).expect("ServiceConfig::for_tests");
    cfg.rendezvous_root = rdv_tmp.path().to_path_buf();
    let helper_dummy = tmp.path().join("cm-helper-dummy");
    std::fs::write(&helper_dummy, b"#!/bin/sh\nexit 0\n").unwrap();
    cfg.helper_binary = Some(helper_dummy);
    cfg.clock = clock.clone();
    cfg.experimental_builtin_allowed = true;
    cfg.enable_background_supervisors = true; // REAL VPN + HEALTH SUPERVISORS!
    cfg.check_host_running_targets = false;
    cfg.check_target_app_installed = false;
    cfg.allow_unprivileged_pid_liveness = true;
    cfg.launch_settle_ms = 0;
    cfg.privileged_launcher = Arc::new(MockCmCoreHelperLauncher {
        rendezvous_root: cfg.rendezvous_root.clone(),
        clock: Arc::clone(&clock),
        captured_args: Arc::clone(&captured_args),
        stop_tx: Arc::new(helper_stop_tx.clone()),
    });

    let svc = GatewayService::start(cfg).await.expect("start GatewayService");
    let gw_port = svc.app_port();
    let mut console = TestConsoleClient::connect(svc.console_socket_path()).await;

    // 4. Import 2-node profile (Tokyo Primary + Osaka Backup, failover_enabled=true) & switch mode.
    let profile = CmProfile {
        version: 1,
        nodes: vec![primary_node, backup_node],
        active_node: Some("tokyo-primary".into()),
        failover_enabled: true,
    };
    let imp = console
        .rpc(
            "proxy.cm_import",
            json!({ "content": serde_json::to_string(&profile).unwrap() }),
        )
        .await;
    assert_eq!(imp["ok"], json!(true));
    let gen0 = imp["data"]["generation"].as_u64().unwrap();

    let sw = console
        .rpc(
            "proxy.set_mode",
            json!({
                "expected_generation": gen0,
                "mode": "builtin_app_only",
                "acknowledge_experimental": true
            }),
        )
        .await;
    assert_eq!(sw["ok"], json!(true));

    // 5. Call REAL `authorize` RPC -> verify `--mode external` (3-rule PF anchor, ZERO Mihomo!).
    let auth = console.rpc("authorize", json!({})).await;
    assert_eq!(auth["ok"], json!(true), "authorize in cm-core mode must succeed: {auth}");
    {
        let calls = captured_args.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let mode_pos = calls[0].iter().position(|a| a == "--mode").unwrap();
        assert_eq!(
            calls[0][mode_pos + 1],
            "external",
            "cm-core mode must launch cm-helper with --mode external (zero Mihomo)"
        );
    }

    // 6. Wait for REAL background VPN 5-check + 2x Health supervisors to automatically admit Gate!
    let admit_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while !svc.gate().is_permitted_now() && tokio::time::Instant::now() < admit_deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        svc.gate().is_permitted_now(),
        "Real background VPN (5-check) + Health supervisors must automatically open Gate for cm-core"
    );
    assert_eq!(svc.cm_core().active_node_name().as_deref(), Some("tokyo-primary"));

    // Verify P1 Swift contracts on `status_snapshot`:
    // 1. `run_cm_core_vpn_checks` emits `"key"` (not `"id"`) on all 5 checks + `"source": "cm-server"`.
    // 2. `runtime` contains `service`, `transfer`, `pid`, `busy`.
    // 3. `check_schedule` contains `desktop` & `monitor` sub-objects.
    // 4. `proxy.config` & `proxy.failover` are synthesized from `cm-core`.
    {
        let snap = svc.backend().status_snapshot().await;
        assert_eq!(snap.vpn_result["exit"]["source"], json!("cm-server"));
        let checks = snap.vpn_result["checks"].as_array().expect("5 checks");
        assert_eq!(checks.len(), 5);
        for c in checks {
            assert!(
                c.get("key").and_then(Value::as_str).is_some(),
                "VPN check must use 'key' field: {c}"
            );
            assert!(
                c.get("id").is_none(),
                "VPN check must NOT emit legacy 'id' field: {c}"
            );
        }
        assert!(snap.runtime.get("service").and_then(Value::as_str).is_some());
        assert!(snap.runtime.get("transfer").and_then(Value::as_str).is_some());
        assert!(snap.runtime.get("pid").and_then(Value::as_u64).unwrap_or(0) > 0);
        assert!(snap.runtime.get("busy").and_then(Value::as_bool).is_some());
        assert!(snap.check_schedule.get("desktop").and_then(Value::as_object).is_some());
        assert!(snap.check_schedule.get("monitor").and_then(Value::as_object).is_some());
        assert_eq!(snap.proxy.config.active_entry_group.as_deref(), Some("cm-core"));
        assert_eq!(snap.proxy.config.active_node_count, 2);
        assert_eq!(snap.proxy.failover.group.as_deref(), Some("cm-core"));
        assert_eq!(snap.proxy.failover.members.len(), 2);
    }

    // Verify P0-2: `launch` in `cm-core` mode passes `--mode cm-core` (NOT `--mode external`)!
    let launch_reply = console
        .rpc("launch", json!({ "target": "claude" }))
        .await;
    assert_eq!(
        launch_reply["ok"],
        json!(true),
        "launch in cm-core mode must succeed: {launch_reply}"
    );
    {
        let calls = captured_args.lock().unwrap();
        let launch_call = calls
            .iter()
            .find(|c| c.first().map(String::as_str) == Some("launch"))
            .expect("launch invocation captured");
        let mode_pos = launch_call.iter().position(|a| a == "--mode").unwrap();
        assert_eq!(
            launch_call[mode_pos + 1],
            "cm-core",
            "P0-2 regression: cm-core launch MUST pass --mode cm-core, not --mode external"
        );
    }

    // Confirm real traffic flows over Tokyo Primary!
    {
        let (mut s, resp) = connect_http_connect(gw_port, "api.anthropic.com:443").await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        let hello = build_synthetic_tls_client_hello("api.anthropic.com");
        s.write_all(&hello).await.unwrap();
        let mut out = vec![0u8; hello.len()];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(out, hello);
    }

    // 7. Kill Tokyo Primary -> verify automatic failover to Osaka Backup + full automatic re-verification!
    primary_srv.shutdown().await;
    let failover_deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    while !(svc.cm_core().active_node_name().as_deref() == Some("osaka-backup")
        && svc.gate().is_permitted_now())
        && tokio::time::Instant::now() < failover_deadline
    {
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert_eq!(
        svc.cm_core().active_node_name().as_deref(),
        Some("osaka-backup"),
        "Gateway must automatically fail over to osaka-backup when tokyo-primary dies"
    );
    assert!(
        svc.gate().is_permitted_now(),
        "Backup node must pass full 5-check VPN + 2x health re-verification and reopen Gate"
    );

    // Confirm traffic flows cleanly over Osaka Backup!
    {
        let (mut s, resp) = connect_http_connect(gw_port, "api.anthropic.com:443").await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        let hello = build_synthetic_tls_client_hello("api.anthropic.com");
        s.write_all(&hello).await.unwrap();
        let mut out = vec![0u8; hello.len()];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(out, hello);
    }

    // 8. Import unsafe domestic exit (`CN`) -> real VPN supervisor MUST FAIL CLOSED (`Gate` stays Blocked)!
    let unsafe_profile = CmProfile {
        version: 1,
        nodes: vec![unsafe_node],
        active_node: Some("beijing-unsafe".into()),
        failover_enabled: false,
    };
    let imp_bad = console
        .rpc(
            "proxy.cm_import",
            json!({ "content": serde_json::to_string(&unsafe_profile).unwrap() }),
        )
        .await;
    assert_eq!(imp_bad["ok"], json!(true));
    assert!(!svc.gate().is_permitted_now());

    // Give background VPN supervisor 1.5s to run 5-check against Beijing Unsafe -> must remain Blocked!
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        !svc.gate().is_permitted_now(),
        "Unsafe domestic (CN) egress MUST keep Gate strictly Blocked"
    );

    let _ = helper_stop_tx.send(true);
    svc.request_shutdown();
    let _ = svc.run_until_shutdown().await;
    backup_srv.shutdown().await;
    unsafe_srv.shutdown().await;
}

/// Verify External Clash Verge TUN mode ALSO records flows in `TrafficMonitor`
/// and blocks denied `CONNECT` domains with 403 before dialing `7893`!
#[tokio::test]
async fn e2e_external_mode_traffic_monitor_and_policy_block() {
    let ext_hits = Arc::new(AtomicUsize::new(0));
    let ext_hits_srv = Arc::clone(&ext_hits);
    let mock_verge = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let verge_port = mock_verge.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = mock_verge.accept().await {
            ext_hits_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                if let Ok(n) = sock.read(&mut buf).await {
                    if n > 0 {
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });

    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(SystemMonotonicClock::new());
    let mut cfg = ServiceConfig::for_tests(tmp.path()).unwrap();
    cfg.clock = clock.clone();
    cfg.external_upstream_port = verge_port;
    let svc = GatewayService::start(cfg).await.unwrap();
    let gw_port = svc.app_port();
    let mut console = TestConsoleClient::connect(svc.console_socket_path()).await;

    // Admit external mode directly via Gate + PolicyEngine.
    let now_ns = clock.now_ns();
    svc.backend().ingest_helper_heartbeat(HelperHeartbeat {
        seq: 1,
        checked_monotonic_ns: now_ns,
        ok: true,
        reason: None,
        pf_ok: true,
        process_count: 1,
        recheck_ps: false,
        santa: None,
        updates: None,
        mihomo: None,
    });
    svc.backend().step_policy_event(Event::TunUpdate {
        ok: true,
        device: "utun9".into(),
        reason: "ok".into(),
        managed_epoch: None,
    });
    let g = svc.backend().step_policy_event(Event::Tick).generation;
    svc.backend().step_policy_event(Event::VpnReport {
        ok: true,
        retryable: false,
        exit_unavailable: false,
        transport_failure: false,
        device: Some("utun9".into()),
        route_key: Some("default".into()),
        managed_epoch: None,
        generation: Some(g),
        exit_ip: Some("198.51.100.50".into()),
        exit_country: Some("US".into()),
        reason: "ok".into(),
    });
    for _ in 0..2 {
        svc.backend().step_policy_event(Event::ProxyProbeStart {
            generation: Some(g),
            route_key: Some("default".into()),
            retry: false,
        });
        svc.backend().step_policy_event(Event::ProxyProbeResult {
            ok: true,
            generation: Some(g),
            route_key: Some("default".into()),
            error_kind: None,
            timed_out: false,
            http_status: Some(200),
            elapsed_ms: Some(10),
            is_retry: false,
            cycle_timed_out: false,
            detail: None,
        });
    }
    assert!(svc.gate().is_permitted_now());

    // Set DenyList blocking `blocked.example.com`!
    let mut pol = TrafficPolicyConfig::default();
    pol.mode = TrafficPolicyMode::DenyList;
    pol.rules.push(TrafficRule {
        id: "deny-ext".into(),
        pattern: "blocked.example.com".into(),
        action: RuleAction::Deny,
        app_scope: None,
        builtin: false,
        note: None,
    });
    let r = console
        .rpc("traffic.set_policy", json!({ "policy": pol, "kill_matching_deny": true }))
        .await;
    assert_eq!(r["ok"], json!(true));

    // Denied domain MUST return 403 Forbidden with ZERO hits to mock Verge (`7893`),
    // while allowed domain reaches mock Verge cleanly!
    let (_s1, resp1) = connect_http_connect(gw_port, "blocked.example.com:443").await;
    assert!(
        resp1.starts_with("HTTP/1.1 403"),
        "External mode DenyList must return 403 before dialing 7893, got: {resp1}"
    );
    assert_eq!(
        ext_hits.load(Ordering::SeqCst),
        0,
        "Blocked domain in External mode MUST send 0 connections to port 7893"
    );

    let (_s2, resp2) = connect_http_connect(gw_port, "api.anthropic.com:443").await;
    assert!(resp2.starts_with("HTTP/1.1 200"), "allowed domain must reach mock Verge: {resp2}");
    assert_eq!(ext_hits.load(Ordering::SeqCst), 1);

    let snap = console.rpc("traffic.snapshot", json!({ "limit": 20 })).await;
    assert_eq!(snap["ok"], json!(true));
    let flows = snap["data"]["flows"].as_array().unwrap();
    assert!(
        flows.iter().any(|f| f["host"] == "blocked.example.com" && f["verdict"] == "blocked_policy"),
        "TrafficMonitor must record blocked_policy for blocked.example.com: {snap}"
    );
    assert!(
        flows.iter().any(|f| f["host"] == "api.anthropic.com"),
        "TrafficMonitor must record api.anthropic.com in External mode: {snap}"
    );

    svc.request_shutdown();
    let _ = svc.run_until_shutdown().await;
}

/// Build a multi-record fragmented TLS `ClientHello` splitting the handshake payload
/// across multiple `0x16` records (e.g., 16 bytes per record) to test P0-2 reassembly.
fn build_fragmented_tls_client_hello(sni: &str, record_chunk: usize) -> Vec<u8> {
    let nb = sni.as_bytes();
    let list_len = 1 + 2 + nb.len();
    let mut ext = Vec::new();
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
    ext.extend_from_slice(&(list_len as u16).to_be_bytes());
    ext.push(0x00);
    ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
    ext.extend_from_slice(nb);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x77; 32]);
    body.push(0x00);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(0x01);
    body.push(0x00);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs = Vec::new();
    hs.push(0x01);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut out = Vec::new();
    for chunk in hs.chunks(record_chunk.max(1)) {
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Regression tests for:
/// - P0-5: `proxy.cm_import` with >32-byte Chinese UTF-8 does NOT panic and returns clean JSON error.
/// - P0-2: Multi-record fragmented TLS `ClientHello` domain-fronting attack is BLOCKED with 0 upstream hits.
/// - P1-4: `Gate::set_upstream` (`cm-core -> external_tun`) delivers `0x05 RevokeSession` to the OLD `cm-server`.
#[tokio::test]
async fn e2e_utf8_import_fragmented_sni_block_and_set_upstream_revokes_old_cm_server() {
    let echo_hits = Arc::new(AtomicUsize::new(0));
    let echo_hits_srv = Arc::clone(&echo_hits);
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            echo_hits_srv.fetch_add(1, Ordering::SeqCst);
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

    let server_cert = generate_ed25519_cert(
        "cm-frag.local",
        &["cm-frag.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let client_cert = generate_ed25519_cert("mac-frag", &[], &[], false).unwrap();

    let cm_srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "tokyo-frag".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_frag_secret_123456".into(),
        allowed_client_spki_sha256: vec![client_cert.spki_sha256_hex.clone()],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        egress_ip: Some("198.51.100.77".into()),
        egress_country: Some("JP".into()),
        egress_asn: Some("AS64512".into()),
        max_streams_per_conn: 64,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: false,
        test_target_override: Some(echo_addr),
    })
    .await
    .unwrap();
    let srv_port = cm_srv.local_addr().port();

    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(SystemMonotonicClock::new());
    let mut cfg = ServiceConfig::for_tests(tmp.path()).unwrap();
    cfg.clock = clock.clone();
    cfg.experimental_builtin_allowed = true;

    let svc = GatewayService::start(cfg).await.unwrap();
    let gw_port = svc.app_port();
    let mut console = TestConsoleClient::connect(svc.console_socket_path()).await;

    // 1. P0-5: >32-byte Chinese UTF-8 input MUST NOT panic and MUST return clean JSON error!
    let utf8_bad = console
        .rpc(
            "proxy.cm_import",
            json!({ "content": "这是一个超过三十二字节的中文非法导入节点配置文本测试绝对不能崩溃" }),
        )
        .await;
    assert_eq!(utf8_bad["ok"], json!(false), "UTF-8 bad import must return clean error: {utf8_bad}");
    assert_eq!(utf8_bad["code"], json!("E_INVALID_NODE"));

    // Import valid cm-server profile & admit Gate.
    let profile = CmProfile {
        version: 1,
        nodes: vec![CmNodeConfig {
            name: "Tokyo Frag".into(),
            server: "127.0.0.1".into(),
            port: srv_port,
            sni: "cm-frag.local".into(),
            spki_sha256: server_cert.spki_sha256_hex.clone(),
            secret_prefix: "cm_frag_secret_123456".into(),
            require_webpki: false,
            transport: CmTransport::H2,
            auth: CmAuthConfig::Mtls {
                client_cert_pem: client_cert.cert_pem.clone(),
                client_key_pem: String::from_utf8(client_cert.key_pem.expose().to_vec()).unwrap(),
            },
        }],
        active_node: Some("Tokyo Frag".into()),
        failover_enabled: true,
    };
    let imp = console
        .rpc("proxy.cm_import", json!({ "content": serde_json::to_string(&profile).unwrap() }))
        .await;
    assert_eq!(imp["ok"], json!(true));
    let gen0 = imp["data"]["generation"].as_u64().unwrap();
    let sw = console
        .rpc(
            "proxy.set_mode",
            json!({
                "expected_generation": gen0,
                "mode": "builtin_app_only",
                "acknowledge_experimental": true
            }),
        )
        .await;
    assert_eq!(sw["ok"], json!(true));

    let now_ns = clock.now_ns();
    svc.backend().ingest_helper_heartbeat(HelperHeartbeat {
        seq: 1,
        checked_monotonic_ns: now_ns,
        ok: true,
        reason: None,
        pf_ok: true,
        process_count: 1,
        recheck_ps: false,
        santa: None,
        updates: None,
        mihomo: None,
    });
    let digest = svc.cm_core().digest_v2().unwrap();
    let cm_epoch = format!("cm-core:Tokyo Frag:{digest}");
    let cur_gen = svc.backend().step_policy_event(Event::Tick).generation;
    svc.backend().step_policy_event(Event::VpnReport {
        ok: true,
        retryable: false,
        exit_unavailable: false,
        transport_failure: false,
        device: Some(APP_SCOPE.to_string()),
        route_key: Some(cm_epoch.clone()),
        managed_epoch: Some(cm_epoch.clone()),
        generation: Some(cur_gen),
        exit_ip: Some("198.51.100.77".into()),
        exit_country: Some("JP".into()),
        reason: "ok".into(),
    });
    for _ in 0..2 {
        svc.backend().step_policy_event(Event::ProxyProbeStart {
            generation: Some(cur_gen),
            route_key: Some(cm_epoch.clone()),
            retry: false,
        });
        svc.backend().step_policy_event(Event::ProxyProbeResult {
            ok: true,
            generation: Some(cur_gen),
            route_key: Some(cm_epoch.clone()),
            error_kind: None,
            timed_out: false,
            http_status: Some(200),
            elapsed_ms: Some(10),
            is_retry: false,
            cycle_timed_out: false,
            detail: None,
        });
    }
    assert!(svc.gate().is_permitted_now());

    // 2. P0-2: Multi-record fragmented TLS ClientHello domain-fronting attack (sent in 2 TCP chunks)!
    {
        let (mut stream, resp) = connect_http_connect(gw_port, "api.anthropic.com:443").await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        let frag_evil = build_fragmented_tls_client_hello("evil.fragmented.example", 16);
        let mid = frag_evil.len() / 2;
        stream.write_all(&frag_evil[..mid]).await.unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        stream.write_all(&frag_evil[mid..]).await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("fragmented SNI mismatch must close promptly")
            .unwrap_or(0);
        assert_eq!(n, 0, "fragmented SNI domain fronting MUST close with 0 echoed bytes");
    }
    assert_eq!(
        echo_hits.load(Ordering::SeqCst),
        0,
        "P0-2: Fragmented TLS domain fronting MUST NOT hit cm-server or echo target!"
    );

    // 3. P1-4: Open a legitimate active stream on cm-server, then switch mode `cm-core -> external_tun`
    //    (triggering `Gate::set_upstream`). The OLD `cm-server` MUST receive `0x05 RevokeSession`!
    {
        let (mut stream, resp) = connect_http_connect(gw_port, "api.anthropic.com:443").await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        let hello = build_synthetic_tls_client_hello("api.anthropic.com");
        stream.write_all(&hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, hello);
        assert!(cm_srv.active_streams() >= 1);

        let cur_eff_gen = svc.backend().current_generation();
        let to_ext = console
            .rpc(
                "proxy.set_mode",
                json!({
                    "expected_generation": cur_eff_gen,
                    "mode": "external_tun",
                    "acknowledge_experimental": false
                }),
            )
            .await;
        assert_eq!(to_ext["ok"], json!(true), "switch to external_tun failed: {to_ext}");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while cm_srv.active_streams() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            cm_srv.active_streams(),
            0,
            "P1-4 regression: Gate::set_upstream (cm-core -> external_tun) MUST deliver 0x05 RevokeSession to OLD cm-server!"
        );
    }

    svc.request_shutdown();
    let _ = svc.run_until_shutdown().await;
    cm_srv.shutdown().await;
}

/// Regression test for P0-3: `ExternalPlain` `DenyList`/`AllowList` blocks slow/fragmented
/// CONNECT, plaintext non-CONNECT HTTP, and raw binary bypass attempts fail-closed with 0 bytes to `ext_port`!
#[tokio::test]
async fn e2e_external_plain_strict_blocks_fragmented_and_non_connect_bypass_fail_closed() {
    let ext_hits = Arc::new(AtomicUsize::new(0));
    let ext_hits_srv = Arc::clone(&ext_hits);
    let mock_verge = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let verge_port = mock_verge.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = mock_verge.accept().await {
            ext_hits_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                if let Ok(n) = sock.read(&mut buf).await {
                    if n > 0 {
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });

    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(SystemMonotonicClock::new());
    let mut cfg = ServiceConfig::for_tests(tmp.path()).unwrap();
    cfg.clock = clock.clone();
    cfg.external_upstream_port = verge_port;
    let svc = GatewayService::start(cfg).await.unwrap();
    let gw_port = svc.app_port();
    let mut console = TestConsoleClient::connect(svc.console_socket_path()).await;

    // Admit external mode.
    let now_ns = clock.now_ns();
    svc.backend().ingest_helper_heartbeat(HelperHeartbeat {
        seq: 1,
        checked_monotonic_ns: now_ns,
        ok: true,
        reason: None,
        pf_ok: true,
        process_count: 1,
        recheck_ps: false,
        santa: None,
        updates: None,
        mihomo: None,
    });
    svc.backend().step_policy_event(Event::TunUpdate {
        ok: true,
        device: "utun9".into(),
        reason: "ok".into(),
        managed_epoch: None,
    });
    let g = svc.backend().step_policy_event(Event::Tick).generation;
    svc.backend().step_policy_event(Event::VpnReport {
        ok: true,
        retryable: false,
        exit_unavailable: false,
        transport_failure: false,
        device: Some("utun9".into()),
        route_key: Some("default".into()),
        managed_epoch: None,
        generation: Some(g),
        exit_ip: Some("198.51.100.50".into()),
        exit_country: Some("US".into()),
        reason: "ok".into(),
    });
    for _ in 0..2 {
        svc.backend().step_policy_event(Event::ProxyProbeStart {
            generation: Some(g),
            route_key: Some("default".into()),
            retry: false,
        });
        svc.backend().step_policy_event(Event::ProxyProbeResult {
            ok: true,
            generation: Some(g),
            route_key: Some("default".into()),
            error_kind: None,
            timed_out: false,
            http_status: Some(200),
            elapsed_ms: Some(10),
            is_retry: false,
            cycle_timed_out: false,
            detail: None,
        });
    }
    assert!(svc.gate().is_permitted_now());

    // Enable strict AllowList!
    let mut pol = TrafficPolicyConfig::default();
    pol.mode = TrafficPolicyMode::AllowList;
    let r = console
        .rpc("traffic.set_policy", json!({ "policy": pol, "kill_matching_deny": true }))
        .await;
    assert_eq!(r["ok"], json!(true));

    // Attack 1: Slow/fragmented CONNECT for unauthorized host (sent in tiny chunks across >250ms).
    {
        let mut s = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        let req = b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n";
        for part in req.chunks(12) {
            s.write_all(part).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(55)).await;
        }
        let mut resp = vec![0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(text.starts_with("HTTP/1.1 403"), "fragmented unauthorized CONNECT must get 403, got: {text}");
    }

    // Attack 2: Plaintext non-CONNECT HTTP request (previously fell back to unchecked L4!).
    {
        let mut s = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        s.write_all(b"GET http://evil.example.com/secret HTTP/1.1\r\nHost: evil.example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = vec![0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(text.starts_with("HTTP/1.1 403"), "non-CONNECT HTTP must fail closed with 403, got: {text}");
    }

    // Attack 3: Unknown raw binary garbage (previously fell back to unchecked L4!).
    {
        let mut s = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        s.write_all(&[0x16, 0x03, 0x01, 0x00, 0x05, 0xde, 0xad, 0xbe, 0xef, 0x00])
            .await
            .unwrap();
        let mut resp = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut resp))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "unknown binary bytes in strict mode must close fail-closed");
    }

    assert_eq!(
        ext_hits.load(Ordering::SeqCst),
        0,
        "P0-3 regression: ALL bypass attempts in ExternalPlain strict mode MUST dial 0 bytes to mock Verge!"
    );

    // Legitimate fragmented CONNECT to allowlisted `api.anthropic.com:443` succeeds!
    {
        let mut s = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        let req = b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n";
        for part in req.chunks(15) {
            s.write_all(part).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut resp = vec![0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(text.starts_with("HTTP/1.1 200"), "allowlisted fragmented CONNECT must succeed, got: {text}");
    }
    assert_eq!(ext_hits.load(Ordering::SeqCst), 1);

    svc.request_shutdown();
    let _ = svc.run_until_shutdown().await;
}

/// Regression tests for:
/// - `CmAuthConfig::Psk` E2E through `GatewayService` -> `cm-server`.
/// - `proxy.select` invalid node rejected WITHOUT revoking Gate + valid node switch.
/// - `proxy.cm_delete` revoking `cm-server` (`0x05 RevokeSession`), deleting `cm-profile.json`,
///   and switching `Gate` to `ManagedUnconfigured`.
#[tokio::test]
async fn e2e_psk_auth_proxy_select_validation_and_cm_delete() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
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

    let psk_hex = "ab".repeat(32); // 256-bit PSK
    let server_cert = generate_ed25519_cert(
        "cm-psk.local",
        &["cm-psk.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let cm_srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "psk-node-1".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_psk_prefix_998877".into(),
        allowed_client_spki_sha256: vec![],
        psk_keys: vec![cm_server::PskKeyEntry {
            key_id: "mac-psk-01".into(),
            psk_hex: psk_hex.clone(),
        }],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        egress_ip: Some("198.51.100.90".into()),
        egress_country: Some("SG".into()),
        egress_asn: Some("AS64512".into()),
        max_streams_per_conn: 64,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: false,
        test_target_override: Some(echo_addr),
    })
    .await
    .unwrap();
    let srv_port = cm_srv.local_addr().port();

    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(SystemMonotonicClock::new());
    let mut cfg = ServiceConfig::for_tests(tmp.path()).unwrap();
    cfg.clock = clock.clone();
    cfg.experimental_builtin_allowed = true;

    let svc = GatewayService::start(cfg).await.unwrap();
    let gw_port = svc.app_port();
    let mut console = TestConsoleClient::connect(svc.console_socket_path()).await;

    let node1 = CmNodeConfig {
        name: "SG-PSK-1".into(),
        server: "127.0.0.1".into(),
        port: srv_port,
        sni: "cm-psk.local".into(),
        spki_sha256: server_cert.spki_sha256_hex.clone(),
        secret_prefix: "cm_psk_prefix_998877".into(),
        require_webpki: false,
        transport: CmTransport::H2,
        auth: CmAuthConfig::Psk {
            key_id: "mac-psk-01".into(),
            psk_hex: psk_hex.clone(),
        },
    };
    let mut node2 = node1.clone();
    node2.name = "SG-PSK-2".into();

    // Import via `cm://` PSK URIs!
    let uri_text = format!("{}\n{}\n", node1.to_psk_uri().unwrap(), node2.to_psk_uri().unwrap());
    let imp = console
        .rpc("proxy.cm_import", json!({ "content": uri_text }))
        .await;
    assert_eq!(imp["ok"], json!(true), "PSK URI import failed: {imp}");
    assert_eq!(imp["data"]["node_count"], json!(2));
    let gen0 = imp["data"]["generation"].as_u64().unwrap();

    let sw = console
        .rpc(
            "proxy.set_mode",
            json!({
                "expected_generation": gen0,
                "mode": "builtin_app_only",
                "acknowledge_experimental": true
            }),
        )
        .await;
    assert_eq!(sw["ok"], json!(true));

    // Admit Gate.
    let now_ns = clock.now_ns();
    svc.backend().ingest_helper_heartbeat(HelperHeartbeat {
        seq: 1,
        checked_monotonic_ns: now_ns,
        ok: true,
        reason: None,
        pf_ok: true,
        process_count: 1,
        recheck_ps: false,
        santa: None,
        updates: None,
        mihomo: None,
    });
    let digest = svc.cm_core().digest_v2().unwrap();
    let cm_epoch = format!("cm-core:SG-PSK-1:{digest}");
    let cur_gen = svc.backend().step_policy_event(Event::Tick).generation;
    svc.backend().step_policy_event(Event::VpnReport {
        ok: true,
        retryable: false,
        exit_unavailable: false,
        transport_failure: false,
        device: Some(APP_SCOPE.to_string()),
        route_key: Some(cm_epoch.clone()),
        managed_epoch: Some(cm_epoch.clone()),
        generation: Some(cur_gen),
        exit_ip: Some("198.51.100.90".into()),
        exit_country: Some("SG".into()),
        reason: "ok".into(),
    });
    for _ in 0..2 {
        svc.backend().step_policy_event(Event::ProxyProbeStart {
            generation: Some(cur_gen),
            route_key: Some(cm_epoch.clone()),
            retry: false,
        });
        svc.backend().step_policy_event(Event::ProxyProbeResult {
            ok: true,
            generation: Some(cur_gen),
            route_key: Some(cm_epoch.clone()),
            error_kind: None,
            timed_out: false,
            http_status: Some(200),
            elapsed_ms: Some(9),
            is_retry: false,
            cycle_timed_out: false,
            detail: None,
        });
    }
    assert!(svc.gate().is_permitted_now());

    // Verify PSK E2E tunnel streams data cleanly!
    let (mut active_stream, resp) = connect_http_connect(gw_port, "api.anthropic.com:443").await;
    assert!(resp.starts_with("HTTP/1.1 200"));
    let hello = build_synthetic_tls_client_hello("api.anthropic.com");
    active_stream.write_all(&hello).await.unwrap();
    let mut echoed = vec![0u8; hello.len()];
    active_stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, hello);
    assert!(cm_srv.active_streams() >= 1);

    // P1: `proxy.select` with invalid node or wrong group MUST fail WITHOUT revoking Gate!
    let eff_gen = svc.backend().current_generation();
    let bad_node = console
        .rpc(
            "proxy.select",
            json!({
                "expected_generation": eff_gen,
                "group": "cm-core",
                "node": "nonexistent-node"
            }),
        )
        .await;
    assert_eq!(bad_node["ok"], json!(false));
    assert_eq!(bad_node["code"], json!("E_INVALID_NODE"));
    assert!(
        svc.gate().is_permitted_now(),
        "Invalid proxy.select MUST NOT revoke an already-permitted Gate!"
    );

    let bad_group = console
        .rpc(
            "proxy.select",
            json!({
                "expected_generation": eff_gen,
                "group": "WrongGroup",
                "node": "SG-PSK-2"
            }),
        )
        .await;
    assert_eq!(bad_group["ok"], json!(false));
    assert_eq!(bad_group["code"], json!("E_INVALID_NODE"));
    assert!(
        svc.gate().is_permitted_now(),
        "Wrong group proxy.select MUST NOT revoke Gate!"
    );

    // Valid `proxy.select` switches to SG-PSK-2, revokes old Gate & delivers 0x05 RevokeSession!
    let good_sel = console
        .rpc(
            "proxy.select",
            json!({
                "expected_generation": eff_gen,
                "group": "cm-core",
                "node": "SG-PSK-2"
            }),
        )
        .await;
    assert_eq!(good_sel["ok"], json!(true), "valid proxy.select failed: {good_sel}");
    assert_eq!(svc.cm_core().active_node_name().as_deref(), Some("SG-PSK-2"));
    assert!(!svc.gate().is_permitted_now());

    // Wait for `0x05 RevokeSession` to tear down stream on cm-server.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while cm_srv.active_streams() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(cm_srv.active_streams(), 0);
    drop(active_stream);

    // P0-6: `proxy.cm_delete` removes `cm-profile.json`, bumps generation, switches Gate to ManagedUnconfigured!
    let gen_before_del = svc.backend().current_generation();
    let del_reply = console
        .rpc(
            "proxy.cm_delete",
            json!({ "expected_generation": gen_before_del }),
        )
        .await;
    assert_eq!(del_reply["ok"], json!(true), "proxy.cm_delete failed: {del_reply}");
    assert_eq!(del_reply["data"]["deleted"], json!(true));
    assert!(!svc.cm_core().is_configured());
    assert!(
        !svc.gate().snapshot_fence().upstream.mode.is_configured(),
        "proxy.cm_delete must switch Gate to ManagedUnconfigured"
    );

    svc.request_shutdown();
    let _ = svc.run_until_shutdown().await;
    cm_srv.shutdown().await;
}

/// Regression test for P0-4: `CmTunnelDriver` automatically evicts dead pooled HTTP/2
/// sessions after server restart / `GOAWAY` and transparently reconnects once!
#[tokio::test]
async fn e2e_cm_tunnel_driver_recovers_after_server_restart() {
    use cfc_gateway::outbound::{CmTunnelDriver, OutboundDriver};

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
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

    let server_cert = generate_ed25519_cert(
        "cm-restart.local",
        &["cm-restart.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let client_cert = generate_ed25519_cert("mac-restart", &[], &[], false).unwrap();

    let make_srv_cfg = |listen: String| ServerConfig {
        listen,
        node_id: "restart-node".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_restart_sec_1122".into(),
        allowed_client_spki_sha256: vec![client_cert.spki_sha256_hex.clone()],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        egress_ip: Some("198.51.100.66".into()),
        egress_country: Some("JP".into()),
        egress_asn: Some("AS64512".into()),
        max_streams_per_conn: 64,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: false,
        test_target_override: Some(echo_addr),
    };

    // Start instance 1 on ephemeral port, then remember exact port for restart.
    let srv1 = start_server(make_srv_cfg("127.0.0.1:0".into())).await.unwrap();
    let fixed_addr = srv1.local_addr();

    let drv = CmTunnelDriver::new(CmNodeConfig {
        name: "restart-node".into(),
        server: "127.0.0.1".into(),
        port: fixed_addr.port(),
        sni: "cm-restart.local".into(),
        spki_sha256: server_cert.spki_sha256_hex.clone(),
        secret_prefix: "cm_restart_sec_1122".into(),
        require_webpki: false,
        transport: CmTransport::H2,
        auth: CmAuthConfig::Mtls {
            client_cert_pem: client_cert.cert_pem.clone(),
            client_key_pem: String::from_utf8(client_cert.key_pem.expose().to_vec()).unwrap(),
        },
    })
    .unwrap();

    // Establish pooled H2 session and verify RTT + dial_tcp!
    let rtt1 = drv.probe_rtt(Duration::from_secs(3)).await.unwrap();
    assert_eq!(rtt1.egress_ip.as_deref(), Some("198.51.100.66"));
    let target = cm_proto::ssrf::validate_target("api.anthropic.com", 443).unwrap();
    {
        let mut s = drv.dial_tcp(target.clone(), Duration::from_secs(3)).await.unwrap();
        s.write_all(b"before-restart").await.unwrap();
        let mut buf = [0u8; 14];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"before-restart");
    }

    // Restart cm-server on the exact same port!
    srv1.shutdown().await;
    tokio::time::sleep(Duration::from_millis(40)).await;
    let srv2 = start_server(make_srv_cfg(fixed_addr.to_string())).await.unwrap();

    // Pooled session is now stale/dead; driver MUST automatically evict and reconnect once!
    let rtt2 = drv
        .probe_rtt(Duration::from_secs(3))
        .await
        .expect("probe_rtt must transparently recover after server restart");
    assert_eq!(rtt2.egress_ip.as_deref(), Some("198.51.100.66"));

    let mut s2 = drv
        .dial_tcp(target, Duration::from_secs(3))
        .await
        .expect("dial_tcp must transparently recover after server restart");
    s2.write_all(b"after-restart!").await.unwrap();
    let mut buf2 = [0u8; 14];
    s2.read_exact(&mut buf2).await.unwrap();
    assert_eq!(&buf2, b"after-restart!");
    drop(s2);

    srv2.shutdown().await;
}

/// Regression test for P1-7 / P1-8: `traffic.set_policy` enforces `AllowList` AND
/// `app_scope` rules on ALREADY-ACTIVE live flows (killing unauthorized active flows
/// immediately while leaving permitted flows untouched!).
#[tokio::test]
async fn e2e_traffic_set_policy_enforces_allowlist_and_app_scope_on_active_flows() {
    use cfc_gateway::intercept::{AppTag, ClientAttributor, ClientOwnerInfo, CS_VALID};
    use std::sync::atomic::AtomicUsize;

    struct AlternatingAppAttributor {
        counter: AtomicUsize,
    }
    impl ClientAttributor for AlternatingAppAttributor {
        fn attribute(&self, _client_port: u16, _gateway_port: u16) -> Option<ClientOwnerInfo> {
            let n = self.counter.fetch_add(1, Ordering::SeqCst);
            if n % 2 == 0 {
                Some(ClientOwnerInfo {
                    pid: 2001,
                    uid: 501,
                    gid: 60501,
                    is_protected_gid: true,
                    birth_us: 100,
                    cs_flags: CS_VALID,
                    team_id: "Q6L2SF6YDW".into(),
                    signing_id: "com.anthropic.claude-code".into(),
                    exe_path: "/opt/homebrew/bin/claude".into(),
                    exe_name: "claude".into(),
                    app_tag: AppTag::ClaudeCode,
                })
            } else {
                Some(ClientOwnerInfo {
                    pid: 2002,
                    uid: 501,
                    gid: 60501,
                    is_protected_gid: true,
                    birth_us: 200,
                    cs_flags: CS_VALID,
                    team_id: "Q6L2SF6YDW".into(),
                    signing_id: "com.anthropic.claudefordesktop".into(),
                    exe_path: "/Applications/Claude.app/Contents/MacOS/Claude".into(),
                    exe_name: "Claude".into(),
                    app_tag: AppTag::ClaudeDesktop,
                })
            }
        }
    }

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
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

    let server_cert = generate_ed25519_cert(
        "cm-pol.local",
        &["cm-pol.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        true,
    )
    .unwrap();
    let client_cert = generate_ed25519_cert("mac-pol", &[], &[], false).unwrap();

    let cm_srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".into(),
        node_id: "pol-node".into(),
        tls_cert_pem: server_cert.cert_pem.clone(),
        tls_key_pem: String::from_utf8(server_cert.key_pem.expose().to_vec()).unwrap(),
        secret_prefix: "cm_pol_prefix_554433".into(),
        allowed_client_spki_sha256: vec![client_cert.spki_sha256_hex.clone()],
        psk_keys: vec![],
        decoy_html: DEFAULT_DECOY_HTML.into(),
        decoy_dir: None,
        egress_ip: Some("198.51.100.77".into()),
        egress_country: Some("JP".into()),
        egress_asn: Some("AS64512".into()),
        max_streams_per_conn: 64,
        dial_timeout_ms: 5_000,
        allow_loopback_egress_for_tests: false,
        test_target_override: Some(echo_addr),
    })
    .await
    .unwrap();
    let srv_port = cm_srv.local_addr().port();

    // Direct test on TrafficMonitor + Gate with custom AlternatingAppAttributor!
    let mon = Arc::new(cfc_gateway::intercept::TrafficMonitor::new(
        None,
        Arc::new(AlternatingAppAttributor {
            counter: AtomicUsize::new(0),
        }),
    ));
    let drv = Arc::new(
        cfc_gateway::outbound::CmTunnelDriver::new(CmNodeConfig {
            name: "pol-node".into(),
            server: "127.0.0.1".into(),
            port: srv_port,
            sni: "cm-pol.local".into(),
            spki_sha256: server_cert.spki_sha256_hex.clone(),
            secret_prefix: "cm_pol_prefix_554433".into(),
            require_webpki: false,
            transport: CmTransport::H2,
            auth: CmAuthConfig::Mtls {
                client_cert_pem: client_cert.cert_pem.clone(),
                client_key_pem: String::from_utf8(client_cert.key_pem.expose().to_vec()).unwrap(),
            },
        })
        .unwrap(),
    );

    let clock = Arc::new(SystemMonotonicClock::new());
    let gate_cfg = cfc_gateway::gate::GateConfig::new(
        cfc_gateway::layer2::UpstreamMode::DirectOutbound(drv),
    )
    .with_clock(clock.clone())
    .with_traffic_monitor(Arc::clone(&mon));
    let gate = cfc_gateway::gate::Gate::new(gate_cfg);
    gate.permit(clock.now_ns() + 60_000_000_000, "test permitted");
    let listener = cfc_gateway::gate::Gate::bind_loopback(0).await.unwrap();
    let gw_port = listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(Arc::clone(&gate).serve_listener(listener));

    // Flow 1 (ClaudeCode): connects to `api.anthropic.com:443` (will be killed by app_scope Deny!).
    let (mut s_cc, resp1) = connect_http_connect(gw_port, "api.anthropic.com:443").await;
    assert!(resp1.starts_with("HTTP/1.1 200"));
    let h1 = build_synthetic_tls_client_hello("api.anthropic.com");
    s_cc.write_all(&h1).await.unwrap();
    let mut e1 = vec![0u8; h1.len()];
    s_cc.read_exact(&mut e1).await.unwrap();
    assert_eq!(e1, h1);

    // Flow 2 (ClaudeDesktop): connects to `api.anthropic.com:443` (MUST STAY ALIVE!).
    let (mut s_cd, resp2) = connect_http_connect(gw_port, "api.anthropic.com:443").await;
    assert!(resp2.starts_with("HTTP/1.1 200"));
    s_cd.write_all(&h1).await.unwrap();
    let mut e2 = vec![0u8; h1.len()];
    s_cd.read_exact(&mut e2).await.unwrap();
    assert_eq!(e2, h1);

    // Flow 3 (ClaudeCode): connects to `unlisted.example.com:443` (will be killed by AllowList!).
    let (mut s_unlisted, resp3) = connect_http_connect(gw_port, "unlisted.example.com:443").await;
    assert!(resp3.starts_with("HTTP/1.1 200"));
    let h3 = build_synthetic_tls_client_hello("unlisted.example.com");
    s_unlisted.write_all(&h3).await.unwrap();
    let mut e3 = vec![0u8; h3.len()];
    s_unlisted.read_exact(&mut e3).await.unwrap();
    assert_eq!(e3, h3);

    assert_eq!(mon.snapshot(20).active_count, 3);

    // Switch to AllowList + add app_scope=ClaudeCode Deny rule for `api.anthropic.com`!
    let mut pol = TrafficPolicyConfig::default();
    pol.mode = TrafficPolicyMode::AllowList;
    pol.rules.push(TrafficRule {
        id: "deny-cc-api".into(),
        pattern: "api.anthropic.com".into(),
        action: RuleAction::Deny,
        app_scope: Some(AppTag::ClaudeCode),
        builtin: false,
        note: Some("Block ClaudeCode only".into()),
    });
    mon.set_policy(pol).unwrap();
    let killed = mon.enforce_policy_on_active_flows();
    assert_eq!(
        killed, 2,
        "AllowList + app_scope Deny MUST kill Flow 1 (ClaudeCode api.anthropic.com) AND Flow 3 (unlisted.example.com), keeping Flow 2!"
    );

    // Flow 1 & Flow 3 terminate promptly!
    let mut probe = [0u8; 16];
    let r1 = tokio::time::timeout(Duration::from_secs(2), s_cc.read(&mut probe))
        .await
        .expect("ClaudeCode flow must terminate on app_scope deny");
    assert!(matches!(r1, Ok(0) | Err(_)));
    let r3 = tokio::time::timeout(Duration::from_secs(2), s_unlisted.read(&mut probe))
        .await
        .expect("unlisted flow must terminate on AllowList enforcement");
    assert!(matches!(r3, Ok(0) | Err(_)));

    // Flow 2 (ClaudeDesktop api.anthropic.com) MUST STILL WORK!
    s_cd.write_all(b"still-alive").await.unwrap();
    let mut alive_buf = [0u8; 11];
    s_cd.read_exact(&mut alive_buf).await.unwrap();
    assert_eq!(&alive_buf, b"still-alive");

    gate.close("test done");
    let _ = accept_task.await;
    cm_srv.shutdown().await;
}

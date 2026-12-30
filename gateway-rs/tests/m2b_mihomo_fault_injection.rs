//! M2b Mihomo lifecycle, fault-injection, and policy-revocation integration tests.
//!
//! Covers:
//! 1. Bounded restart backoff `[1s, 2s, 5s, 15s]` latching after 5 failures within
//!    5 minutes without ever falling back to external port `7893` (or direct).
//! 2. Delay probe 1-concurrent global cap, 3s per-node cooldown (`E_RATE_LIMITED`),
//!    outer 4s timeout cap, and fixed `TEST_URLS` allowlist enforcement.
//! 3. Explicit `proxy-mode.json` persistence defaulting strictly to `ExternalTun`
//!    regardless of built-in snapshots, pins, binaries, or runtime directories.
//! 4. Mode switch (`ExternalTun <-> BuiltinAppOnly`) immediately revoking prior
//!    verification, bumping generation, closing `Gate`, and fencing stale events.
//! 5. Mock Unix domain socket controller fault injection: epoch shifts/losses,
//!    route drift/cycles/forbidden targets, HTTP `502 Bad Gateway` controller/tunnel
//!    faults, and double-node (`dialer-proxy` / duplicate node) faults.

use cfc_gateway::clock::{ns_to_secs_f64, Clock, VirtualClock};
use cfc_gateway::console::{ConsoleBackend, CONSOLE_PROTOCOL_VERSION};
use cfc_gateway::digest::{sanitize_managed_config, TEST_URLS};
use cfc_gateway::gate::FencePhase;
use cfc_gateway::layer2::{ProxyCredentials, UpstreamMode};
use cfc_gateway::mihomo::{
    read_proxy_mode, write_proxy_mode, DelayLimiter, ExternalFailoverCandidate,
    ManagedConfigStore, MihomoError, PinStore, ProxyMode, ProxyModeStore, RestartBackoff,
    RestartDecision, UnixHttpClient, DEFAULT_DELAY_TEST_URL, DELAY_PROBE_EXPECTED_STATUS,
    DELAY_PROBE_MAX_CONCURRENT, DELAY_PROBE_NODE_COOLDOWN_NS, DELAY_PROBE_OUTER_CAP_MS,
    DELAY_PROBE_TIMEOUT_MS, MANAGED_PIN_V2_FILE, MAX_RESTARTS_PER_WINDOW, PROXY_MODE_FILE,
    RESTART_BACKOFF_SCHEDULE_NS, RESTART_WINDOW_NS,
};
use cfc_gateway::policy::PolicyEngine;
use cfc_gateway::service::{
    GatewayService, HelperHeartbeat, HelperMihomoHeartbeat, ServiceConfig,
};
use cfc_gateway::setup::{extract_external_listeners_from_yaml, validate_external_entry, SetupError};
use cfc_gateway::types::{
    Event, Mode, PolicyConfig, ProbeErrorKind, StreamAction, APP_SCOPE, EXTERNAL_UPSTREAM_PORT,
    MANAGED_UPSTREAM_PORT, NS_PER_SEC,
};
use serde_json::{json, Map, Value};
use std::fs::{self, Permissions};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;

const SAMPLE_BUILTIN_YAML: &str = r#"
proxies:
  - name: Tokyo-01
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: edge.example.com
    network: tcp
    udp: false
    skip-cert-verify: false
  - name: Osaka-02
    type: trojan
    server: 203.0.113.20
    port: 443
    password: fixture-trojan-secret-01
    sni: grpc.example.com
    network: tcp
    udp: false
    skip-cert-verify: false
proxy-groups:
  - name: Claude
    type: select
    proxies:
      - AutoPool
      - Tokyo-01
      - Osaka-02
  - name: AutoPool
    type: fallback
    proxies:
      - Tokyo-01
      - Osaka-02
    url: https://www.gstatic.com/generate_204
    interval: 300
    timeout: 3500
    lazy: true
"#;

const SAMPLE_EXTERNAL_VERGE_YAML: &str = r#"
listeners:
  - name: claude-entry
    type: mixed
    listen: 127.0.0.1
    port: 7893
    proxy: Protected
proxies:
  - name: Leaf-A
    type: vless
    server: 198.51.100.51
    port: 443
    uuid: 22222222-3333-4444-5555-666666666666
    tls: true
    servername: a.example.com
    network: tcp
  - name: Leaf-B
    type: trojan
    server: 203.0.113.52
    port: 443
    password: fixture-ext-secret-b
    sni: b.example.com
proxy-groups:
  - name: Protected
    type: select
    proxies:
      - AutoPool
      - Leaf-A
      - Leaf-B
  - name: AutoPool
    type: fallback
    proxies:
      - Leaf-A
      - Leaf-B
    url: https://www.gstatic.com/generate_204
"#;

fn short_temp_dir(prefix: &str) -> TempDir {
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/private/tmp")
        .expect("create short tempdir in /private/tmp");
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700))
        .expect("set 0o700 on tempdir");
    dir
}

struct TestConsoleClient {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    next_id: u64,
    session_id: String,
}

impl TestConsoleClient {
    async fn connect_and_hello(socket_path: &Path) -> Self {
        let stream = UnixStream::connect(socket_path)
            .await
            .expect("connect console-v2.sock");
        let (r, w) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(r),
            writer: w,
            next_id: 1,
            session_id: String::new(),
        };
        let hello = json!({
            "v": CONSOLE_PROTOCOL_VERSION,
            "id": client.next_id,
            "action": "hello",
            "console_version": "0.7.0",
            "capabilities": ["proxy-v1"],
        });
        client.next_id += 1;
        client.send_json(&hello).await;
        let attached = client.read_next_event().await;
        assert_eq!(attached["event"], "attached", "unexpected: {attached}");
        client.session_id = attached["session_id"]
            .as_str()
            .expect("session_id")
            .to_string();
        client
    }

    async fn send_json(&mut self, value: &Value) {
        let mut line = serde_json::to_vec(value).expect("serialize console json");
        line.push(b'\n');
        self.writer.write_all(&line).await.expect("write console req");
        self.writer.flush().await.expect("flush console req");
    }

    async fn read_next_event(&mut self) -> Value {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(3), self.reader.read_line(&mut line))
            .await
            .expect("read timeout")
            .expect("read io");
        assert!(n > 0, "unexpected EOF from console-v2.sock");
        serde_json::from_str(&line).expect("parse NDJSON event")
    }

    async fn request(&mut self, mut payload: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let obj = payload.as_object_mut().expect("payload object");
        obj.insert("v".into(), json!(CONSOLE_PROTOCOL_VERSION));
        obj.insert("id".into(), json!(id));
        if !obj.contains_key("session_id") {
            obj.insert("session_id".into(), json!(self.session_id));
        }
        self.send_json(&payload).await;
        loop {
            let evt = self.read_next_event().await;
            if evt["event"] == "reply" && evt["id"] == id {
                return evt;
            }
        }
    }
}

fn make_mihomo_hb(
    seq: u64,
    checked_ns: u64,
    active: bool,
    epoch: Option<&str>,
    digest: Option<&str>,
) -> HelperHeartbeat {
    HelperHeartbeat {
        seq,
        checked_monotonic_ns: checked_ns,
        ok: true,
        reason: if active {
            None
        } else {
            Some("mihomo exited".to_string())
        },
        pf_ok: true,
        process_count: 1,
        recheck_ps: false,
        santa: None,
        updates: None,
        mihomo: Some(HelperMihomoHeartbeat {
            active,
            state: if active { "running" } else { "crashed" }.to_string(),
            pid: if active { Some(4242) } else { None },
            birth_us: if active { Some(987654) } else { None },
            listener_owned: active,
            config_digest: digest.map(ToOwned::to_owned),
            route_epoch: epoch.map(ToOwned::to_owned),
            entry_group: Some("Claude".to_string()),
            active_chain: if active {
                vec!["Claude".to_string(), "AutoPool".to_string(), "Tokyo-01".to_string()]
            } else {
                Vec::new()
            },
            tun_disabled: true,
            mode_global: true,
            restart_count: seq as u32,
        }),
    }
}

fn verify_external_gate(service: &GatewayService, clock: &VirtualClock, route: &str) {
    let backend = service.backend();
    let now_ns = clock.now_ns();
    backend.step_policy_event(Event::AuditSample {
        ok: true,
        checked: ns_to_secs_f64(now_ns),
        count: 2,
        recheck_ps: false,
        reason: None,
        channel_closed: false,
        santa_ok: None,
    });
    let tun_snap = backend.step_policy_event(Event::TunUpdate {
        ok: true,
        device: "utun4".to_string(),
        reason: "TUN 已启用 · utun4".to_string(),
        managed_epoch: None,
    });
    let pgen = tun_snap.generation;
    backend.step_policy_event(Event::VpnReport {
        ok: true,
        retryable: false,
        exit_unavailable: false,
        transport_failure: false,
        device: Some("utun4".to_string()),
        route_key: Some(route.to_string()),
        managed_epoch: None,
        generation: Some(pgen),
        exit_ip: Some("198.51.100.10".to_string()),
        exit_country: Some("US".to_string()),
        reason: "VPN 必检 5/5 通过".to_string(),
    });
    for _ in 0..2 {
        clock.advance_ms(100);
        backend.step_policy_event(Event::ProxyProbeStart {
            generation: Some(pgen),
            route_key: Some(route.to_string()),
            retry: false,
        });
        backend.step_policy_event(Event::ProxyProbeResult {
            ok: true,
            generation: Some(pgen),
            route_key: Some(route.to_string()),
            error_kind: None,
            timed_out: false,
            http_status: Some(200),
            elapsed_ms: Some(40),
            is_retry: false,
            cycle_timed_out: false,
            detail: None,
        });
    }
    assert_eq!(service.gate().phase(), FencePhase::Permitted);
}

fn verify_builtin_gate(service: &GatewayService, clock: &VirtualClock, epoch: &str, digest: &str) {
    // Built-in mode MUST stay fail-closed (`ManagedUnconfigured`) until helper supplies
    // CSPRNG `ManagedAuth` credentials (never silently falling back to unauthenticated 7893/17893).
    assert!(
        !service
            .gate()
            .snapshot_fence()
            .upstream
            .mode
            .is_configured(),
        "built-in mode must start in UpstreamMode::ManagedUnconfigured before ApplyManagedConfigBytes"
    );
    let creds = Arc::new(ProxyCredentials::generate().expect("generate managed creds"));
    service.gate().set_upstream(
        UpstreamMode::ManagedAuth {
            port: MANAGED_UPSTREAM_PORT,
            creds,
        },
        "test simulated ApplyManagedConfigBytes",
    );

    let backend = service.backend();
    let now_ns = clock.now_ns();
    backend.ingest_helper_heartbeat(make_mihomo_hb(10, now_ns, true, Some(epoch), Some(digest)));
    let pgen = backend.step_policy_event(Event::Tick).generation;
    backend.step_policy_event(Event::VpnReport {
        ok: true,
        retryable: false,
        exit_unavailable: false,
        transport_failure: false,
        device: Some(APP_SCOPE.to_string()),
        route_key: Some(epoch.to_string()),
        managed_epoch: Some(epoch.to_string()),
        generation: Some(pgen),
        exit_ip: Some("198.51.100.77".to_string()),
        exit_country: Some("JP".to_string()),
        reason: "VPN 必检 5/5 通过".to_string(),
    });
    for _ in 0..2 {
        clock.advance_ms(100);
        backend.step_policy_event(Event::ProxyProbeStart {
            generation: Some(pgen),
            route_key: Some(epoch.to_string()),
            retry: false,
        });
        backend.step_policy_event(Event::ProxyProbeResult {
            ok: true,
            generation: Some(pgen),
            route_key: Some(epoch.to_string()),
            error_kind: None,
            timed_out: false,
            http_status: Some(200),
            elapsed_ms: Some(40),
            is_retry: false,
            cycle_timed_out: false,
            detail: None,
        });
    }
    assert_eq!(service.gate().phase(), FencePhase::Permitted);
}

// ===========================================================================
// 1. Bounded Backoff [1s, 2s, 5s, 15s] Latching After 5 Failures (Never 7893)
// ===========================================================================

#[test]
fn bounded_backoff_schedule_latches_after_5_failures_never_falls_back_to_7893() {
    assert_eq!(
        RESTART_BACKOFF_SCHEDULE_NS,
        [NS_PER_SEC, 2 * NS_PER_SEC, 5 * NS_PER_SEC, 15 * NS_PER_SEC]
    );
    assert_eq!(MAX_RESTARTS_PER_WINDOW, 5);
    assert_eq!(RESTART_WINDOW_NS, 300 * NS_PER_SEC);
    assert_ne!(MANAGED_UPSTREAM_PORT, EXTERNAL_UPSTREAM_PORT);
    assert_eq!(EXTERNAL_UPSTREAM_PORT, 7893);
    assert_eq!(MANAGED_UPSTREAM_PORT, 17893);

    let mut backoff = RestartBackoff::new();
    let t0 = 5_000 * NS_PER_SEC;
    let expected_delays = [
        NS_PER_SEC,
        2 * NS_PER_SEC,
        5 * NS_PER_SEC,
        15 * NS_PER_SEC,
        15 * NS_PER_SEC,
    ];

    for (idx, &delay) in expected_delays.iter().enumerate() {
        let crash_ts = t0 + (idx as u64) * 20 * NS_PER_SEC;
        let decision = backoff.record_crash(crash_ts, format!("crash #{}", idx + 1));
        assert_eq!(
            decision,
            RestartDecision::ScheduleRestart {
                attempt_in_window: idx + 1,
                delay_ns: delay,
                retry_at_ns: crash_ts + delay,
                upstream_port: MANAGED_UPSTREAM_PORT,
            }
        );
        if let RestartDecision::ScheduleRestart { upstream_port, .. } = decision {
            assert_ne!(
                upstream_port, EXTERNAL_UPSTREAM_PORT,
                "built-in restart must NEVER fall back to 7893"
            );
        }
        assert!(!backoff.is_latched());
        assert!(!backoff.is_restart_due(crash_ts + delay - 1));
        assert!(backoff.is_restart_due(crash_ts + delay));
        backoff.mark_restart_started();
        assert_eq!(backoff.next_restart_at_ns(), None);
    }
    assert_eq!(backoff.total_restarts(), 5);

    // 6th crash within the 5-minute window MUST latch a hard error without falling back to 7893.
    let latch_ts = t0 + 100 * NS_PER_SEC;
    let latch_decision = backoff.record_crash(latch_ts, "fatal loop");
    assert!(matches!(
        latch_decision,
        RestartDecision::LatchedHardError {
            restarts_in_window: 5,
            ..
        }
    ));
    assert!(backoff.is_latched());
    assert!(backoff.latch_reason().is_some());
    assert!(!backoff.is_restart_due(latch_ts + 7_200 * NS_PER_SEC));

    // Even hours later (> 5-minute window), latched hard error persists until explicit user reset.
    let much_later = latch_ts + 7_200 * NS_PER_SEC;
    assert!(matches!(
        backoff.record_crash(much_later, "still latched"),
        RestartDecision::LatchedHardError { .. }
    ));
    assert!(backoff.is_latched());

    // Only explicit user reset clears the latch and restarts at 1s on 17893.
    backoff.acknowledge_user_reset();
    assert!(!backoff.is_latched());
    assert_eq!(backoff.restarts_in_window(much_later), 0);
    assert_eq!(
        backoff.record_crash(much_later, "post-reset crash"),
        RestartDecision::ScheduleRestart {
            attempt_in_window: 1,
            delay_ns: NS_PER_SEC,
            retry_at_ns: much_later + NS_PER_SEC,
            upstream_port: MANAGED_UPSTREAM_PORT,
        }
    );

    // Sliding window pruning: crashes >= 300s old drop out of the 5-minute window.
    let mut sliding = RestartBackoff::new();
    for i in 0..5u64 {
        let dec = sliding.record_crash(100 * NS_PER_SEC + i * 10 * NS_PER_SEC, "transient");
        assert!(matches!(dec, RestartDecision::ScheduleRestart { .. }));
    }
    // At t = 400s, the crash at t = 100s is exact 300s old -> pruned, leaving 4 in window.
    let dec_after_prune = sliding.record_crash(400 * NS_PER_SEC, "6th after window edge");
    assert_eq!(
        dec_after_prune,
        RestartDecision::ScheduleRestart {
            attempt_in_window: 5,
            delay_ns: 15 * NS_PER_SEC,
            retry_at_ns: 415 * NS_PER_SEC,
            upstream_port: MANAGED_UPSTREAM_PORT,
        }
    );
    assert!(!sliding.is_latched());
}

#[tokio::test]
async fn service_heartbeat_crash_loop_latches_blocked_without_7893_fallback() {
    let tmp = short_temp_dir("cm-m2b-latch-");
    let clock = Arc::new(VirtualClock::from_secs(10_000));
    let cfg = ServiceConfig::for_tests(tmp.path())
        .expect("service config")
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let service = GatewayService::start(cfg).await.expect("start service");

    let mut console = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;
    let prev = console
        .request(json!({
            "action": "proxy.import_preview",
            "source_kind": "local_yaml",
            "content": SAMPLE_BUILTIN_YAML,
        }))
        .await;
    assert_eq!(prev["ok"], true, "{prev}");
    let digest = prev["data"]["config_digest_v2"].as_str().unwrap().to_string();
    let gen0 = service.backend().current_generation();
    let commit = console
        .request(json!({
            "action": "proxy.import_commit",
            "expected_generation": gen0,
            "preview_token": prev["data"]["preview_token"],
            "expected_digest": digest,
        }))
        .await;
    assert_eq!(commit["ok"], true, "{commit}");
    let gen1 = commit["data"]["generation"].as_u64().unwrap();
    let set_mode = console
        .request(json!({
            "action": "proxy.set_mode",
            "expected_generation": gen1,
            "mode": "builtin_app_only",
            "acknowledge_experimental": true,
        }))
        .await;
    assert_eq!(set_mode["ok"], true, "{set_mode}");
    drop(console);

    // Simulate 6 active -> crashed transitions within 5 minutes.
    let mut seq = 1u64;
    for crash_idx in 0..6u64 {
        clock.advance_secs(5);
        service.backend().ingest_helper_heartbeat(make_mihomo_hb(
            seq,
            clock.now_ns(),
            true,
            Some(&format!("ep-{crash_idx}")),
            Some(&digest),
        ));
        seq += 1;

        clock.advance_secs(5);
        service.backend().ingest_helper_heartbeat(make_mihomo_hb(
            seq,
            clock.now_ns(),
            false,
            None,
            Some(&digest),
        ));
        seq += 1;
        assert_eq!(service.gate().phase(), FencePhase::Blocked);
    }

    let snap = service.backend().status_snapshot().await;
    assert!(!snap.ready);
    assert!(snap.managed);
    assert_eq!(snap.upstream, MANAGED_UPSTREAM_PORT);
    assert_ne!(snap.upstream, EXTERNAL_UPSTREAM_PORT);
    assert_eq!(snap.proxy.mode, ProxyMode::BuiltinAppOnly);
    assert_eq!(snap.proxy.upstream_port, MANAGED_UPSTREAM_PORT);
    assert!(
        snap.route_note.contains("manual user intervention required"),
        "expected latched hard error in route_note, got {:?}",
        snap.route_note
    );

    service.shutdown().await.expect("shutdown");
}

// ===========================================================================
// 2. Delay Probe: 1-Concurrent / 3s Cooldown (E_RATE_LIMITED) & Fixed TEST_URLS
// ===========================================================================

#[tokio::test]
async fn delay_probe_1_concurrent_3s_cooldown_e_rate_limited_and_fixed_test_urls() {
    assert_eq!(DELAY_PROBE_MAX_CONCURRENT, 1);
    assert_eq!(DELAY_PROBE_NODE_COOLDOWN_NS, 3 * NS_PER_SEC);
    assert_eq!(DELAY_PROBE_TIMEOUT_MS, 3_500);
    assert_eq!(DELAY_PROBE_OUTER_CAP_MS, 4_000);
    assert_eq!(DELAY_PROBE_EXPECTED_STATUS, "204");

    let dir = short_temp_dir("cm-m2b-delay-");
    let sock_path = dir.path().join("mock-ctrl.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind mock socket");

    let release_slow = Arc::new(Notify::new());
    let release_slow_srv = Arc::clone(&release_slow);
    let in_slow_handler = Arc::new(Notify::new());
    let in_slow_handler_srv = Arc::clone(&in_slow_handler);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let release = Arc::clone(&release_slow_srv);
            let entered = Arc::clone(&in_slow_handler_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                if target.starts_with("/proxies/node-slow/delay") {
                    entered.notify_one();
                    release.notified().await;
                    let body = br#"{"delay":142}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                } else if target.starts_with("/proxies/") && target.contains("/delay") {
                    let body = br#"{"delay":55}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                }
            });
        }
    });

    let clock = Arc::new(VirtualClock::from_secs(4_000));
    let limiter = DelayLimiter::with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let client = UnixHttpClient::new(&sock_path);

    // Fixed TEST_URLS allowlist & reserved node rejection.
    for &allowed in TEST_URLS {
        let permit = limiter
            .try_acquire(&format!("leaf-ok-{}", allowed.len()), allowed)
            .expect("allowlisted TEST_URL must succeed");
        drop(permit);
    }
    for bad_url in [
        "http://127.0.0.1:8080/generate_204",
        "https://evil.example/generate_204",
        "http://169.254.169.254/latest/meta-data/",
        "",
    ] {
        let err = limiter.try_acquire("node-a", bad_url).unwrap_err();
        assert_eq!(err, MihomoError::DisallowedTestUrl);
        assert_eq!(err.code(), "E_INVALID_NODE");
    }
    for bad_node in ["DIRECT", "GLOBAL", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "../x", "a/b", ""] {
        let err = limiter
            .try_acquire(bad_node, DEFAULT_DELAY_TEST_URL)
            .unwrap_err();
        assert!(matches!(err, MihomoError::InvalidNode(_)));
        assert_eq!(err.code(), "E_INVALID_NODE");
    }

    // Global 1-concurrent cap: task 1 enters slow probe; task 2 MUST fail immediately with E_RATE_LIMITED.
    let limiter_c = limiter.clone();
    let client_c = client.clone();
    let probe_task = tokio::spawn(async move {
        limiter_c
            .probe_leaf_delay(&client_c, "node-slow", DEFAULT_DELAY_TEST_URL)
            .await
    });
    in_slow_handler.notified().await;
    assert!(limiter.is_busy());

    let concurrent_err = limiter
        .probe_leaf_delay(&client, "node-other", DEFAULT_DELAY_TEST_URL)
        .await
        .unwrap_err();
    assert_eq!(concurrent_err, MihomoError::ProbeBusy);
    assert_eq!(concurrent_err.code(), "E_RATE_LIMITED");

    release_slow.notify_one();
    let slow_res = probe_task.await.unwrap().expect("slow probe completed");
    assert_eq!(slow_res.delay_ms, 142);
    assert!(!limiter.is_busy());

    // 3s per-node cooldown (`E_RATE_LIMITED`) enforced on VirtualClock.
    let fast_res = limiter
        .probe_leaf_delay(&client, "node-fast", DEFAULT_DELAY_TEST_URL)
        .await
        .expect("initial node-fast probe");
    assert_eq!(fast_res.delay_ms, 55);

    clock.advance_ms(2_999);
    let limited = limiter
        .probe_leaf_delay(&client, "node-fast", DEFAULT_DELAY_TEST_URL)
        .await
        .unwrap_err();
    assert_eq!(limited, MihomoError::NodeRateLimited { retry_after_ms: 1 });
    assert_eq!(limited.code(), "E_RATE_LIMITED");

    // Different leaf node is NOT blocked by `node-fast`'s cooldown.
    let other_res = limiter
        .probe_leaf_delay(&client, "node-other", DEFAULT_DELAY_TEST_URL)
        .await
        .expect("independent node-other probe");
    assert_eq!(other_res.delay_ms, 55);

    // At exact +3000ms, `node-fast` cooldown expires.
    clock.advance_ms(1);
    let fast_again = limiter
        .probe_leaf_delay(&client, "node-fast", DEFAULT_DELAY_TEST_URL)
        .await
        .expect("node-fast allowed after 3s");
    assert_eq!(fast_again.delay_ms, 55);

    server.abort();
}

#[tokio::test]
async fn console_proxy_probe_delay_enforces_rate_limit_and_test_urls_without_opening_gate() {
    let tmp = short_temp_dir("cm-m2b-cpdelay-");
    let sock_path = tmp.path().join("verge.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind mock verge socket");

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let body = if target == "/proxies" {
                    r#"{"proxies":{"Protected":{"type":"Selector","now":"AutoPool","all":["AutoPool","Leaf-A"]},"AutoPool":{"type":"Fallback","now":"Leaf-A","all":["Leaf-A"]},"Leaf-A":{"type":"Vless","alive":true}}}"#.to_string()
                } else if target.starts_with("/proxies/Leaf-A/delay") {
                    r#"{"delay":73}"#.to_string()
                } else {
                    r#"{"message":"not found"}"#.to_string()
                };
                let status = if target == "/proxies" || target.starts_with("/proxies/Leaf-A/delay") {
                    "200 OK"
                } else {
                    "404 Not Found"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
            });
        }
    });

    let clock = Arc::new(VirtualClock::from_secs(6_000));
    let mut cfg = ServiceConfig::for_tests(tmp.path()).expect("config");
    cfg.external_controller_socket = Some(sock_path);
    cfg = cfg.with_clock(Arc::clone(&clock) as Arc<dyn Clock>);

    let service = GatewayService::start(cfg).await.expect("start service");
    let mut console = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

    // Disallowed URL rejected with E_INVALID_NODE.
    let bad_url = console
        .request(json!({
            "action": "proxy.probe_delay",
            "node": "Leaf-A",
            "test_url": "https://untrusted.example/204",
        }))
        .await;
    assert_eq!(bad_url["ok"], false);
    assert_eq!(bad_url["code"], "E_INVALID_NODE");

    // First valid probe succeeds and leaves Gate strictly Blocked.
    let ok_probe = console
        .request(json!({
            "action": "proxy.probe_delay",
            "node": "Leaf-A",
            "test_url": TEST_URLS[2],
        }))
        .await;
    assert_eq!(ok_probe["ok"], true, "{ok_probe}");
    assert_eq!(ok_probe["data"]["delay_ms"], 73);
    assert_eq!(service.gate().phase(), FencePhase::Blocked);

    // Immediate second probe of same node returns E_RATE_LIMITED.
    let rate_limited = console
        .request(json!({
            "action": "proxy.probe_delay",
            "node": "Leaf-A",
            "test_url": TEST_URLS[2],
        }))
        .await;
    assert_eq!(rate_limited["ok"], false);
    assert_eq!(rate_limited["code"], "E_RATE_LIMITED");

    drop(console);
    service.shutdown().await.expect("shutdown");
    server.abort();
}

// ===========================================================================
// 3. Explicit proxy-mode.json Default ExternalTun
// ===========================================================================

#[tokio::test]
async fn explicit_proxy_mode_json_defaults_to_external_tun_despite_builtin_artifacts() {
    let tmp = short_temp_dir("cm-m2b-mode-");
    let cfg = ServiceConfig::for_tests(tmp.path()).expect("config");

    // 1. Direct store checks: missing proxy-mode.json MUST return ExternalTun.
    let mode_store = ProxyModeStore::new(&cfg.support_dir);
    assert_eq!(mode_store.load_mode().unwrap(), ProxyMode::ExternalTun);
    assert_eq!(read_proxy_mode(&cfg.support_dir).unwrap(), ProxyMode::ExternalTun);

    // Populate built-in snapshot, built-in V2 pin, Helpers/mihomo binary, and runtime dir.
    let sanitized = sanitize_managed_config(&json!({
        "proxies": [
            {
                "name": "node-ip-1",
                "type": "vless",
                "server": "198.51.100.10",
                "port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": true,
                "servername": "edge.example.com"
            },
            {
                "name": "node-ip-2",
                "type": "trojan",
                "server": "203.0.113.20",
                "port": 443,
                "password": "fixture-secret-password",
                "sni": "edge.example.com"
            }
        ],
        "proxy-groups": [
            { "name": "Entry", "type": "select", "proxies": ["Auto", "node-ip-1", "node-ip-2"] },
            { "name": "Auto", "type": "fallback", "proxies": ["node-ip-1", "node-ip-2"], "url": "https://www.gstatic.com/generate_204", "interval": 300, "timeout": 3500, "lazy": true }
        ]
    }))
    .unwrap();
    let cfg_store = ManagedConfigStore::new(&cfg.support_dir);
    cfg_store
        .commit_sanitized_config(&sanitized, Some(1_700_000_000))
        .unwrap();
    PinStore::new(&cfg.support_dir)
        .write_managed_pin(&"a".repeat(64))
        .unwrap();
    assert!(cfg.support_dir.join(MANAGED_PIN_V2_FILE).is_file());
    let helpers_dir = cfg.app_contents_dir.join("Helpers");
    fs::create_dir_all(&helpers_dir).unwrap();
    fs::write(helpers_dir.join("mihomo"), b"dummy-mihomo-binary").unwrap();
    fs::create_dir_all(cfg.support_dir.join("mihomo-runtime")).unwrap();

    // Even with every built-in artifact present, missing proxy-mode.json STILL defaults to ExternalTun!
    assert!(!cfg.support_dir.join(PROXY_MODE_FILE).exists());
    assert_eq!(mode_store.load_mode().unwrap(), ProxyMode::ExternalTun);

    // 2. Starting GatewayService without proxy-mode.json boots in ExternalTun (7893).
    let service = GatewayService::start(cfg.clone()).await.expect("start service");
    assert_eq!(service.backend().current_mode(), ProxyMode::ExternalTun);
    let snap = service.backend().status_snapshot().await;
    assert!(!snap.managed);
    assert_eq!(snap.upstream, EXTERNAL_UPSTREAM_PORT);
    assert_eq!(snap.proxy.mode, ProxyMode::ExternalTun);
    assert!(snap.proxy.builtin_configured);
    service.shutdown().await.expect("shutdown");

    // 3. Switching to BuiltinAppOnly without experimental ack fails closed.
    assert_eq!(
        write_proxy_mode(&cfg.support_dir, ProxyMode::BuiltinAppOnly, false),
        Err(MihomoError::ExperimentalAckRequired)
    );
    assert!(!cfg.support_dir.join(PROXY_MODE_FILE).exists());

    // 4. Corrupt / bad-permission / symlinked proxy-mode.json fails closed (never silent fallback).
    let valid_rec = write_proxy_mode(&cfg.support_dir, ProxyMode::BuiltinAppOnly, true).unwrap();
    assert_eq!(valid_rec.mode, ProxyMode::BuiltinAppOnly);
    assert_eq!(mode_store.load_mode().unwrap(), ProxyMode::BuiltinAppOnly);

    let mode_path = cfg.support_dir.join(PROXY_MODE_FILE);
    fs::set_permissions(&mode_path, Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        mode_store.load_mode(),
        Err(MihomoError::CorruptModeFile(_))
    ));

    fs::remove_file(&mode_path).unwrap();
    let outside = tmp.path().join("outside-mode.json");
    fs::write(&outside, br#"{"version":1,"mode":"external_tun"}"#).unwrap();
    fs::set_permissions(&outside, Permissions::from_mode(0o600)).unwrap();
    symlink(&outside, &mode_path).unwrap();
    assert!(matches!(
        mode_store.load_mode(),
        Err(MihomoError::CorruptModeFile(_))
    ));
}

// ===========================================================================
// 4. Mode Switch Revoking Old Verification
// ===========================================================================

#[tokio::test]
async fn mode_switch_revokes_old_verification_and_fences_stale_events() {
    let tmp = short_temp_dir("cm-m2b-switch-");
    let clock = Arc::new(VirtualClock::from_secs(8_000));
    let cfg = ServiceConfig::for_tests(tmp.path())
        .expect("config")
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);

    let service = GatewayService::start(cfg.clone()).await.expect("start service");
    let mut console = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

    // Import & commit a built-in snapshot while still in ExternalTun.
    let prev = console
        .request(json!({
            "action": "proxy.import_preview",
            "source_kind": "local_yaml",
            "content": SAMPLE_BUILTIN_YAML,
        }))
        .await;
    assert_eq!(prev["ok"], true, "{prev}");
    let digest = prev["data"]["config_digest_v2"].as_str().unwrap().to_string();
    let gen_init = service.backend().current_generation();
    let commit = console
        .request(json!({
            "action": "proxy.import_commit",
            "expected_generation": gen_init,
            "preview_token": prev["data"]["preview_token"],
            "expected_digest": digest,
        }))
        .await;
    assert_eq!(commit["ok"], true, "{commit}");

    // Bring ExternalTun mode to fully Permitted.
    verify_external_gate(&service, &clock, "ext-route-1");
    let ext_snap = service.backend().status_snapshot().await;
    assert!(ext_snap.ready);
    assert!(ext_snap.firewall);
    assert!(ext_snap.tun);
    assert!(ext_snap.vpn);
    assert_eq!(ext_snap.upstream, EXTERNAL_UPSTREAM_PORT);
    let gen_ext_permitted = service.backend().current_generation();
    let pgen_ext = service.backend().step_policy_event(Event::Tick).generation;

    // Switch ExternalTun -> BuiltinAppOnly. MUST revoke all old verification immediately!
    let sw_to_builtin = console
        .request(json!({
            "action": "proxy.set_mode",
            "expected_generation": gen_ext_permitted,
            "mode": "builtin_app_only",
            "acknowledge_experimental": true,
        }))
        .await;
    assert_eq!(sw_to_builtin["ok"], true, "{sw_to_builtin}");
    let gen_builtin_start = sw_to_builtin["data"]["generation"].as_u64().unwrap();
    assert!(gen_builtin_start > gen_ext_permitted);
    assert_eq!(service.backend().current_mode(), ProxyMode::BuiltinAppOnly);
    assert_eq!(service.gate().phase(), FencePhase::Blocked);

    let after_sw1 = service.backend().status_snapshot().await;
    assert!(!after_sw1.ready);
    assert!(!after_sw1.firewall);
    assert!(!after_sw1.tun);
    assert!(!after_sw1.vpn);
    assert!(after_sw1.managed);
    assert_eq!(after_sw1.upstream, MANAGED_UPSTREAM_PORT);

    // Stale External-mode TunUpdate / VpnReport MUST NOT open BuiltinAppOnly Gate!
    service.backend().step_policy_event(Event::TunUpdate {
        ok: true,
        device: "utun4".to_string(),
        reason: "stale external tun".to_string(),
        managed_epoch: None,
    });
    service.backend().step_policy_event(Event::VpnReport {
        ok: true,
        retryable: false,
        exit_unavailable: false,
        transport_failure: false,
        device: Some("utun4".to_string()),
        route_key: Some("ext-route-1".to_string()),
        managed_epoch: None,
        generation: Some(pgen_ext),
        exit_ip: Some("198.51.100.10".to_string()),
        exit_country: Some("US".to_string()),
        reason: "stale external vpn".to_string(),
    });
    assert_eq!(service.gate().phase(), FencePhase::Blocked);

    // Verify BuiltinAppOnly cleanly -> Permitted.
    clock.advance_secs(1);
    verify_builtin_gate(&service, &clock, "epoch-1", &digest);
    let mgd_snap = service.backend().status_snapshot().await;
    assert!(mgd_snap.ready);
    assert!(mgd_snap.managed);
    assert_eq!(mgd_snap.upstream, MANAGED_UPSTREAM_PORT);
    let gen_mgd_permitted = service.backend().current_generation();
    let pgen_mgd = service.backend().step_policy_event(Event::Tick).generation;

    // Switch BuiltinAppOnly -> ExternalTun. MUST revoke all built-in verification immediately!
    let sw_to_ext = console
        .request(json!({
            "action": "proxy.set_mode",
            "expected_generation": gen_mgd_permitted,
            "mode": "external_tun",
            "acknowledge_experimental": false,
        }))
        .await;
    assert_eq!(sw_to_ext["ok"], true, "{sw_to_ext}");
    let gen_ext_restarted = sw_to_ext["data"]["generation"].as_u64().unwrap();
    assert!(gen_ext_restarted > gen_mgd_permitted);
    assert_eq!(service.backend().current_mode(), ProxyMode::ExternalTun);
    assert_eq!(service.gate().phase(), FencePhase::Blocked);

    let after_sw2 = service.backend().status_snapshot().await;
    assert!(!after_sw2.ready);
    assert!(!after_sw2.firewall);
    assert!(!after_sw2.tun);
    assert!(!after_sw2.vpn);
    assert!(!after_sw2.managed);
    assert_eq!(after_sw2.upstream, EXTERNAL_UPSTREAM_PORT);

    // Stale Builtin-mode ManagedEpochChange / TunUpdate / VpnReport MUST NOT open External Gate!
    service.backend().step_policy_event(Event::TunUpdate {
        ok: true,
        device: APP_SCOPE.to_string(),
        reason: "stale app-only".to_string(),
        managed_epoch: Some("epoch-1".to_string()),
    });
    service.backend().step_policy_event(Event::VpnReport {
        ok: true,
        retryable: false,
        exit_unavailable: false,
        transport_failure: false,
        device: Some(APP_SCOPE.to_string()),
        route_key: Some("epoch-1".to_string()),
        managed_epoch: Some("epoch-1".to_string()),
        generation: Some(pgen_mgd),
        exit_ip: Some("198.51.100.77".to_string()),
        exit_country: Some("JP".to_string()),
        reason: "stale managed vpn".to_string(),
    });
    assert_eq!(service.gate().phase(), FencePhase::Blocked);

    // Manual block MUST be preserved across mode switches (never silently unblocked).
    let blk = console.request(json!({ "action": "block" })).await;
    assert_eq!(blk["ok"], true);
    let gen_blk = service.backend().current_generation();
    let sw_while_manual = console
        .request(json!({
            "action": "proxy.set_mode",
            "expected_generation": gen_blk,
            "mode": "builtin_app_only",
            "acknowledge_experimental": true,
        }))
        .await;
    assert_eq!(sw_while_manual["ok"], true, "{sw_while_manual}");
    let manual_snap = service.backend().status_snapshot().await;
    assert!(manual_snap.manual, "manual block must survive mode switch");
    assert!(!manual_snap.ready);

    drop(console);
    service.shutdown().await.expect("shutdown");
}

// ===========================================================================
// 5. Mock Unix Controller Epoch / Route / 502 / Double-Node Fault Injection
// ===========================================================================

#[test]
fn policy_managed_epoch_faults_revoke_and_fence_stale_updates() {
    let mut engine = PolicyEngine::new(PolicyConfig::for_mode(Mode::Managed));
    let t0 = 1_000.0;
    engine.step(
        t0,
        Event::AuditSample {
            ok: true,
            checked: t0,
            count: 1,
            recheck_ps: false,
            reason: None,
            channel_closed: false,
            santa_ok: None,
        },
    );
    engine.step(
        t0,
        Event::TunUpdate {
            ok: true,
            device: APP_SCOPE.to_string(),
            reason: "app-only".to_string(),
            managed_epoch: Some("epoch-1".to_string()),
        },
    );
    let gen0 = engine.generation();
    engine.step(
        t0 + 0.1,
        Event::VpnReport {
            ok: true,
            retryable: false,
            exit_unavailable: false,
            transport_failure: false,
            device: Some(APP_SCOPE.to_string()),
            route_key: Some("epoch-1".to_string()),
            managed_epoch: Some("epoch-1".to_string()),
            generation: Some(gen0),
            exit_ip: Some("198.51.100.77".to_string()),
            exit_country: Some("JP".to_string()),
            reason: "ok".to_string(),
        },
    );
    for step_t in [t0 + 0.2, t0 + 0.3] {
        engine.step(
            step_t,
            Event::ProxyProbeStart {
                generation: Some(gen0),
                route_key: Some("epoch-1".to_string()),
                retry: false,
            },
        );
        engine.step(
            step_t,
            Event::ProxyProbeResult {
                ok: true,
                generation: Some(gen0),
                route_key: Some("epoch-1".to_string()),
                error_kind: None,
                timed_out: false,
                http_status: Some(200),
                elapsed_ms: Some(30),
                is_retry: false,
                cycle_timed_out: false,
                detail: None,
            },
        );
    }
    assert!(engine.snapshot(t0 + 0.4).permitted);

    // Fault 1: Epoch flips epoch-1 -> epoch-2 -> immediate close, stale epoch-1 TunUpdate fenced.
    let ep_flip = engine.step(
        t0 + 0.5,
        Event::ManagedEpochChange {
            epoch: Some("epoch-2".to_string()),
            filter_error: false,
            reason: Some("controller restarted".to_string()),
        },
    );
    assert!(!ep_flip.permitted);
    assert_eq!(ep_flip.stream_action(), StreamAction::Close);

    // Stale TunUpdate with old epoch-1 must NOT resurrect permission or clobber live_managed_epoch!
    let stale_tun = engine.step(
        t0 + 0.6,
        Event::TunUpdate {
            ok: true,
            device: APP_SCOPE.to_string(),
            reason: "stale epoch-1".to_string(),
            managed_epoch: Some("epoch-1".to_string()),
        },
    );
    assert!(!stale_tun.permitted);
    assert!(!stale_tun.tun_current);
    assert_eq!(engine.live_managed_epoch(), Some("epoch-2"));

    // Fault 2: Empty/None epoch or filter_error -> immediate hard block.
    let missing_ep = engine.step(
        t0 + 0.7,
        Event::ManagedEpochChange {
            epoch: None,
            filter_error: true,
            reason: Some("pf anchor drift".to_string()),
        },
    );
    assert!(!missing_ep.permitted);
    assert!(!missing_ep.ready);
    assert!(missing_ep.generation_changed);
}

#[tokio::test]
async fn mock_unix_controller_502_route_and_double_node_faults() {
    let dir = short_temp_dir("cm-m2b-ctrlfaults-");
    let sock_path = dir.path().join("faulty-ctrl.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind faulty controller sock");

    let scenario = Arc::new(AtomicUsize::new(0));
    let scenario_srv = Arc::clone(&scenario);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let sc = Arc::clone(&scenario_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let _method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");

                let mode = sc.load(Ordering::Acquire);
                let (status, body): (&str, String) = match mode {
                    // Mode 0: Controller returns HTTP 502 Bad Gateway on every endpoint.
                    0 => ("502 Bad Gateway", r#"{"error":"upstream bad gateway"}"#.to_string()),
                    // Mode 1: Controller returns double-node (`dialer-proxy`) cycle & rule mode faults.
                    1 => {
                        if target == "/configs" {
                            (
                                "200 OK",
                                r#"{"mode":"rule","allow-lan":true,"tun":{"enable":false,"auto-route":false}}"#.to_string(),
                            )
                        } else if target == "/proxies" {
                            (
                                "200 OK",
                                r#"{"proxies":{"GLOBAL":{"type":"Selector","now":"Protected","all":["Protected","Leaf-A"]},"Protected":{"type":"Selector","now":"Leaf-A","all":["AutoPool","Leaf-A","DoubleHop"]},"AutoPool":{"type":"Fallback","now":"Leaf-A","all":["Leaf-A","DoubleHop"]},"Leaf-A":{"type":"Vless","alive":true},"DoubleHop":{"type":"Vless","alive":true,"dialer-proxy":"Protected"}}}"#.to_string(),
                            )
                        } else {
                            ("502 Bad Gateway", r#"{"error":"bad gateway"}"#.to_string())
                        }
                    }
                    // Mode 2: Valid entry route, but an external rogue node chains `dialer-proxy: Protected` (E_GROUP_UNSHARED).
                    2 => {
                        if target == "/configs" {
                            (
                                "200 OK",
                                r#"{"mode":"global","allow-lan":false,"tun":{"enable":true,"auto-route":true,"device":"utun4"}}"#.to_string(),
                            )
                        } else if target == "/proxies" {
                            (
                                "200 OK",
                                r#"{"proxies":{"GLOBAL":{"type":"Selector","now":"DirectLeaf","all":["DirectLeaf","Protected"]},"DirectLeaf":{"type":"Vless","alive":true},"Protected":{"type":"Selector","now":"AutoPool","all":["AutoPool","Leaf-A","Leaf-B"]},"AutoPool":{"type":"Fallback","now":"Leaf-A","all":["Leaf-A","Leaf-B"]},"Leaf-A":{"type":"Vless","alive":true},"Leaf-B":{"type":"Trojan","alive":true},"RogueChain":{"type":"Vless","alive":true,"dialer-proxy":"Protected"}}}"#.to_string(),
                            )
                        } else {
                            ("502 Bad Gateway", r#"{"error":"bad gateway"}"#.to_string())
                        }
                    }
                    _ => ("500 Internal Server Error", r#"{"error":"unexpected"}"#.to_string()),
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
            });
        }
    });

    let clock = Arc::new(VirtualClock::from_secs(12_000));
    let limiter = DelayLimiter::with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let client = UnixHttpClient::new(&sock_path);

    // --- 502 Fault Injection against UnixHttpClient & DelayLimiter ---
    assert!(matches!(
        client.get_configs().await.unwrap_err(),
        MihomoError::ControllerProtocol(_)
    ));
    assert!(matches!(
        client.get_proxies().await.unwrap_err(),
        MihomoError::ControllerProtocol(_)
    ));
    assert!(matches!(
        client.put_select("Protected", "Leaf-A").await.unwrap_err(),
        MihomoError::ControllerProtocol(_)
    ));
    let delay_502 = limiter
        .probe_leaf_delay(&client, "Leaf-A", DEFAULT_DELAY_TEST_URL)
        .await
        .unwrap_err();
    assert!(
        matches!(delay_502, MihomoError::ProbeNoResponse { status: 502, .. }),
        "expected ProbeNoResponse(502), got {delay_502:?}"
    );
    // Permit MUST be released on 502 error while 3s cooldown on Leaf-A remains active.
    assert!(!limiter.is_busy());
    assert_eq!(
        limiter
            .try_acquire("Leaf-A", DEFAULT_DELAY_TEST_URL)
            .unwrap_err(),
        MihomoError::NodeRateLimited {
            retry_after_ms: 3_000
        }
    );

    // PolicyEngine treats HTTP 502 / TunnelEstablish as strictly non-retryable (even with timed_out=true).
    let mut engine = PolicyEngine::new(PolicyConfig::default());
    let t0 = 1_000.0;
    engine.step(
        t0,
        Event::AuditSample {
            ok: true,
            checked: t0,
            count: 1,
            recheck_ps: false,
            reason: None,
            channel_closed: false,
            santa_ok: None,
        },
    );
    engine.step(
        t0,
        Event::TunUpdate {
            ok: true,
            device: "utun4".to_string(),
            reason: "ok".to_string(),
            managed_epoch: None,
        },
    );
    engine.step(
        t0,
        Event::VpnReport {
            ok: true,
            retryable: false,
            exit_unavailable: false,
            transport_failure: false,
            device: Some("utun4".to_string()),
            route_key: Some("r1".to_string()),
            managed_epoch: None,
            generation: None,
            exit_ip: Some("198.51.100.10".to_string()),
            exit_country: Some("US".to_string()),
            reason: "ok".to_string(),
        },
    );
    for dt in [0.1, 0.2] {
        engine.step(
            t0 + dt,
            Event::ProxyProbeStart {
                generation: None,
                route_key: Some("r1".to_string()),
                retry: false,
            },
        );
        engine.step(
            t0 + dt,
            Event::ProxyProbeResult {
                ok: true,
                generation: None,
                route_key: Some("r1".to_string()),
                error_kind: None,
                timed_out: false,
                http_status: Some(200),
                elapsed_ms: Some(15),
                is_retry: false,
                cycle_timed_out: false,
                detail: None,
            },
        );
    }
    assert!(engine.snapshot(t0 + 0.3).permitted);
    engine.step(
        t0 + 0.4,
        Event::ProxyProbeStart {
            generation: None,
            route_key: Some("r1".to_string()),
            retry: false,
        },
    );
    let tunnel_502 = engine.step(
        t0 + 0.5,
        Event::ProxyProbeResult {
            ok: false,
            generation: None,
            route_key: Some("r1".to_string()),
            error_kind: Some(ProbeErrorKind::TunnelEstablish),
            timed_out: true,
            http_status: Some(502),
            elapsed_ms: Some(50),
            is_retry: false,
            cycle_timed_out: true,
            detail: Some("502 Bad Gateway".to_string()),
        },
    );
    assert!(!tunnel_502.permitted);
    assert!(tunnel_502.generation_changed);
    assert!(tunnel_502.connections_closed);

    // --- Mode 1: Controller Route & Double-Node (`dialer-proxy` / cycle / duplicate) Faults ---
    scenario.store(1, Ordering::Release);
    let cfg_view = client.get_configs().await.expect("configs mode=rule");
    assert_ne!(cfg_view.mode, "global");
    assert!(!cfg_view.tun_enable);

    let proxies = client.get_proxies().await.expect("proxies with double-node");
    assert_eq!(
        proxies["DoubleHop"].dialer_proxy.as_deref(),
        Some("Protected")
    );

    // Double-node cyclic `dialer-proxy` (Protected -> Leaf/DoubleHop -> dialer-proxy: Protected)
    // MUST be rejected as a cycle by `validate_external_entry`!
    let listeners = extract_external_listeners_from_yaml(SAMPLE_EXTERNAL_VERGE_YAML.as_bytes())
        .expect("extract listeners");
    let proxies_map: Map<String, Value> = proxies
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                json!({
                    "type": v.kind,
                    "now": v.now,
                    "all": v.all,
                    "dialer-proxy": v.dialer_proxy,
                }),
            )
        })
        .collect();
    let route_err = validate_external_entry(&listeners, &proxies_map, EXTERNAL_UPSTREAM_PORT)
        .unwrap_err();
    assert!(
        matches!(route_err, SetupError::ProxyRouteInvalid(_)),
        "double-node dialer-proxy cycle must fail route validation: {route_err:?}"
    );

    // ExternalFailoverCandidate rejects double-node (`dialer-proxy`) leaf members.
    let double_node_yaml = r#"
proxies:
  - name: Leaf-A
    type: vless
    server: 198.51.100.51
    port: 443
    uuid: 22222222-3333-4444-5555-666666666666
    tls: true
    dialer-proxy: Relay-01
  - name: Leaf-B
    type: trojan
    server: 203.0.113.52
    port: 443
    password: fixture-ext-secret-b
"#;
    let cand_double = ExternalFailoverCandidate::from_yaml_bytes(
        double_node_yaml.as_bytes(),
        "Protected",
        "AutoPool",
        DEFAULT_DELAY_TEST_URL,
        &["Leaf-A", "Leaf-B"],
    )
    .expect("parse double-node yaml");
    assert!(matches!(
        cand_double.validate_and_digest_v2(),
        Err(MihomoError::InvalidNode(_))
    ));

    // Built-in sanitizer also rejects double-node `dialer-proxy` on any leaf node.
    assert!(sanitize_managed_config(&json!({
        "proxies": [{
            "name": "Leaf-A",
            "type": "vless",
            "server": "198.51.100.51",
            "port": 443,
            "uuid": "22222222-3333-4444-5555-666666666666",
            "tls": true,
            "dialer-proxy": "Relay-01"
        }],
        "proxy-groups": [{
            "name": "Claude",
            "type": "select",
            "proxies": ["Leaf-A"]
        }]
    }))
    .is_err());

    // Duplicate node definition in YAML MUST fail closed.
    let dup_node_yaml = r#"
proxies:
  - name: Leaf-A
    type: vless
    server: 198.51.100.51
    port: 443
    uuid: 22222222-3333-4444-5555-666666666666
  - name: Leaf-A
    type: trojan
    server: 203.0.113.52
    port: 443
    password: fixture-ext-secret-b
"#;
    assert!(matches!(
        ExternalFailoverCandidate::from_yaml_bytes(
            dup_node_yaml.as_bytes(),
            "Protected",
            "AutoPool",
            DEFAULT_DELAY_TEST_URL,
            &["Leaf-A"],
        ),
        Err(MihomoError::Digest(_))
    ));

    // --- End-to-End GatewayService proxy.select against unisolated double-node controller ---
    let verge_yaml_path = dir.path().join("clash-verge.yaml");
    fs::write(&verge_yaml_path, SAMPLE_EXTERNAL_VERGE_YAML).unwrap();

    let mut svc_cfg = ServiceConfig::for_tests(dir.path()).expect("service config");
    svc_cfg.external_controller_socket = Some(sock_path.clone());
    svc_cfg.external_config_path = Some(verge_yaml_path);
    let service = GatewayService::start(svc_cfg).await.expect("start service");
    let mut console = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

    let gen0 = service.backend().current_generation();
    let sel_err = console
        .request(json!({
            "action": "proxy.select",
            "expected_generation": gen0,
            "group": "Protected",
            "node": "Leaf-A",
        }))
        .await;
    assert_eq!(sel_err["ok"], false, "unisolated double-node route must fail");
    assert_eq!(sel_err["code"], "E_INVALID_NODE");

    // Mode 2: Valid entry route, but external node `RogueChain` chains `dialer-proxy: "Protected"` -> E_GROUP_UNSHARED.
    scenario.store(2, Ordering::Release);
    let sel_unshared = console
        .request(json!({
            "action": "proxy.select",
            "expected_generation": gen0,
            "group": "Protected",
            "node": "Leaf-A",
        }))
        .await;
    assert_eq!(sel_unshared["ok"], false, "external dialer-proxy sharing Protected must fail");
    assert_eq!(sel_unshared["code"], "E_GROUP_UNSHARED");

    // Flip mock controller back to HTTP 502 -> `proxy.probe_delay` fails closed (`E_HELPER_REJECTED`).
    scenario.store(0, Ordering::Release);
    let probe_err = console
        .request(json!({
            "action": "proxy.probe_delay",
            "node": "Leaf-A",
        }))
        .await;
    assert_eq!(probe_err["ok"], false);
    assert_eq!(probe_err["code"], "E_HELPER_REJECTED");
    assert_eq!(service.gate().phase(), FencePhase::Blocked);

    drop(console);
    service.shutdown().await.expect("shutdown");
    server.abort();
}

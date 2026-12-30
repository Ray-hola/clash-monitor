//! M3 integration tests for `guard.lock` exclusion, authenticated `console-v2.sock`
//! NDJSON v2 control server, and restricted `proxy-panel.sock` server.
//!
//! Covers:
//! - `guard.lock` exclusive `flock` mutual exclusion, symlink/permission hardening,
//!   and `GatewayService::start` `ServiceError::LockHeld` rejection.
//! - `console-v2.sock` `hello` -> `attached` handshake, monotonic `id`, `session_id`
//!   validation, pre-`hello` rejection, duplicate `hello` rejection.
//! - All 8 `proxy.*` RPC groups (`proxy.list`, `proxy.set_mode`, `proxy.select`,
//!   `proxy.probe_delay`, `proxy.trust_failover`, `proxy.revoke_failover_trust`,
//!   `proxy.import_preview` + `proxy.import_commit`, `proxy.rollback_info` +
//!   `proxy.rollback`).
//! - Canonical errors: `E_SUBSCRIPTION_UNSUPPORTED_IN_0_7`, `E_STALE_GENERATION`,
//!   `E_FRAME_TOO_LARGE` (8 KiB normal cap, 512 KiB decoded import cap, 768 KiB
//!   line cap), `deny_unknown_fields`, `E_UNKNOWN_ACTION`, duplicate JSON keys.
//! - Hard 4-client cap (`MAX_CONSOLE_CLIENTS`), slot release on disconnect, 500ms
//!   status broadcast cadence, and ZERO secrets across all frames.
//! - Restricted `proxy-panel.sock` allowing ONLY the 5 narrow primitives (`status`,
//!   `block`, `resume`, `list`, `select`), rejecting privileged actions with
//!   `E_UNAUTHORIZED`, and enforcing protected GID + sibling binary isolation.

use base64::Engine as _;
use cfc_gateway::clock::{Clock, VirtualClock};
use cfc_gateway::console::{
    ensure_private_support_dir, format_backup_summary, ConsoleBackend, ConsoleError, GatewayLock,
    PanelPeerPolicy, ProxyPanelServer, ProxyPanelServerConfig, BACKUP_SUMMARY_NO_CONFIRMED_BACKUP,
    CONSOLE_PROTOCOL_VERSION, CONSOLE_V2_SOCKET_NAME, GATEWAY_VERSION, MAX_CONSOLE_CLIENTS,
    MAX_IMPORT_PREVIEW_LINE_BYTES, MAX_NORMAL_LINE_BYTES, PROXY_PANEL_SOCKET_NAME,
    SESSION_ID_HEX_LEN,
};
use cfc_gateway::gate::FencePhase;
use cfc_gateway::ipc::{protected_gid_for_uid, validate_helper_config_payload};
use cfc_gateway::mihomo::{
    EXTERNAL_PIN_V2_FILE, MANAGED_PIN_V2_FILE, ProxyMode, ProxyModeStore,
};
use cfc_gateway::service::{
    encode_helper_frame, load_gateway_port_record, read_helper_frame_async,
    write_helper_frame_async, GatewayService, HelperHeartbeat, HelperHello, HelperHelloAck,
    HelperModeWire, HelperRpcResponse, ServiceConfig, ServiceError, TAG_APPLY_CONFIG,
    TAG_DELAY_PROBE, TAG_GET_PROXIES, TAG_HEARTBEAT, TAG_HELLO, TAG_HELLO_ACK,
    TAG_PROXY_SELECT, TAG_RESPONSE, TAG_SHUTDOWN, TAG_STOP_CORE, HELPER_IPC_PROTOCOL,
};
use cfc_gateway::yaml_import::MAX_IMPORT_INPUT_BYTES;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;
use tokio::task::JoinHandle;

const SECRET_UUID_V1: &str = "11111111-2222-3333-4444-555555555555";
const SECRET_PASS_V1: &str = "super-secret-trojan-password-v1";
const SECRET_UUID_V2: &str = "deadbeef-1111-2222-3333-444455556666";
const SECRET_PASS_V2: &str = "trojan-top-secret-pw-998877";
const SECRET_URI_UUID: &str = "99999999-aaaa-bbbb-cccc-dddddddddddd";

const SAMPLE_YAML_V1: &str = r#"
proxies:
  - name: Tokyo-01
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: example.com
    network: tcp
    udp: false
    skip-cert-verify: false
  - name: Osaka-02
    type: trojan
    server: 203.0.113.20
    port: 443
    password: super-secret-trojan-password-v1
    sni: example.org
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

const SAMPLE_YAML_V2: &str = r#"
proxies:
  - name: Singapore-03
    type: vless
    server: 198.51.100.33
    port: 443
    uuid: deadbeef-1111-2222-3333-444455556666
    tls: true
    servername: sg.example.com
    network: tcp
    udp: false
    skip-cert-verify: false
  - name: Frankfurt-04
    type: trojan
    server: 203.0.113.44
    port: 443
    password: trojan-top-secret-pw-998877
    sni: de.example.org
    network: tcp
    udp: false
    skip-cert-verify: false
proxy-groups:
  - name: Claude
    type: select
    proxies:
      - Singapore-03
      - Frankfurt-04
"#;

fn make_short_tempdir() -> TempDir {
    tempfile::Builder::new()
        .prefix("cm-m3-")
        .tempdir_in("/private/tmp")
        .expect("create short tempdir in /private/tmp")
}

fn current_uid() -> u32 {
    // SAFETY: POSIX `getuid(2)` cannot fail and accesses no memory.
    unsafe { libc::getuid() }
}

fn assert_contains_no_secrets(payload: &str) {
    for forbidden in [
        SECRET_UUID_V1,
        SECRET_PASS_V1,
        SECRET_UUID_V2,
        SECRET_PASS_V2,
        SECRET_URI_UUID,
        "\"uuid\"",
        "\"password\"",
        "\"public-key\"",
        "\"short-id\"",
        "\"private-key\"",
        "\"proxy_auth\"",
    ] {
        assert!(
            !payload.contains(forbidden),
            "wire payload leaked secret material ({forbidden}): {payload}"
        );
    }
}

struct TestConsoleClient {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    next_id: u64,
    session_id: String,
    attached: Value,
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
            attached: Value::Null,
        };
        let hello = json!({
            "v": CONSOLE_PROTOCOL_VERSION,
            "id": client.next_id,
            "action": "hello",
            "console_version": GATEWAY_VERSION,
            "capabilities": ["proxy-v1"],
        });
        client.next_id += 1;
        client.send_json(&hello).await;
        let attached = client.read_next_event().await;
        assert_eq!(attached["event"], "attached", "expected attached: {attached}");
        assert_eq!(attached["v"], CONSOLE_PROTOCOL_VERSION);
        assert_eq!(attached["protocol"], CONSOLE_PROTOCOL_VERSION);
        assert_eq!(attached["id"], 1);
        let sid = attached["session_id"]
            .as_str()
            .expect("session_id string")
            .to_string();
        assert_eq!(sid.len(), SESSION_ID_HEX_LEN);
        assert!(sid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        client.session_id = sid;
        client.attached = attached;
        client
    }

    async fn send_json(&mut self, value: &Value) {
        let mut line = serde_json::to_vec(value).expect("serialize JSON");
        line.push(b'\n');
        self.writer.write_all(&line).await.expect("write line");
        self.writer.flush().await.expect("flush line");
    }

    async fn send_raw_line(&mut self, line: &[u8]) {
        self.writer.write_all(line).await.expect("write raw line");
        if !line.ends_with(b"\n") {
            self.writer.write_all(b"\n").await.expect("write newline");
        }
        self.writer.flush().await.expect("flush raw line");
    }

    async fn read_next_event(&mut self) -> Value {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(4), self.reader.read_line(&mut line))
            .await
            .expect("console-v2 read timeout")
            .expect("console-v2 read error");
        assert!(n > 0, "unexpected EOF from console-v2.sock");
        serde_json::from_str(&line).expect("parse NDJSON event")
    }

    async fn read_next_non_status_event(&mut self) -> Value {
        loop {
            let evt = self.read_next_event().await;
            if evt["event"] != "status" {
                return evt;
            }
            assert_contains_no_secrets(&evt.to_string());
        }
    }

    async fn request(&mut self, mut payload: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let obj = payload.as_object_mut().expect("payload must be JSON object");
        obj.insert("v".into(), json!(CONSOLE_PROTOCOL_VERSION));
        obj.insert("id".into(), json!(id));
        if !obj.contains_key("session_id") {
            obj.insert("session_id".into(), json!(self.session_id));
        }
        self.send_json(&payload).await;
        loop {
            let evt = self.read_next_event().await;
            if evt["event"] == "status" {
                assert_contains_no_secrets(&evt.to_string());
                continue;
            }
            if evt["event"] == "reply" && evt["id"] == id {
                return evt;
            }
            panic!("unexpected event while waiting for reply id={id}: {evt}");
        }
    }

    async fn wait_for_status(&mut self) -> Value {
        loop {
            let evt = self.read_next_event().await;
            if evt["event"] == "status" {
                assert_contains_no_secrets(&evt.to_string());
                return evt;
            }
        }
    }
}

struct MockHelperFlags {
    apply_called: AtomicBool,
    select_called: AtomicBool,
    delay_called: AtomicBool,
    stop_called: AtomicBool,
    shutdown_called: AtomicBool,
    current_leaf: Mutex<String>,
}

impl MockHelperFlags {
    fn new(initial_leaf: &str) -> Arc<Self> {
        Arc::new(Self {
            apply_called: AtomicBool::new(false),
            select_called: AtomicBool::new(false),
            delay_called: AtomicBool::new(false),
            stop_called: AtomicBool::new(false),
            shutdown_called: AtomicBool::new(false),
            current_leaf: Mutex::new(initial_leaf.to_string()),
        })
    }
}

fn spawn_mock_helper(
    sock_path: PathBuf,
    clock: Arc<VirtualClock>,
    flags: Arc<MockHelperFlags>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut stream = UnixStream::connect(&sock_path)
            .await
            .expect("mock helper connect");
        let hello = HelperHello {
            protocol: HELPER_IPC_PROTOCOL,
            helper_pid: std::process::id(),
            mode: HelperModeWire::Managed,
            pf_baseline: ["a".repeat(64), "b".repeat(64)],
            mihomo_sha256: Some("c".repeat(64)),
        };
        let hello_frame =
            encode_helper_frame(TAG_HELLO, &serde_json::to_vec(&hello).unwrap()).unwrap();
        write_helper_frame_async(&mut stream, &hello_frame, Duration::from_secs(2))
            .await
            .unwrap();

        let (ack_kind, ack_payload) =
            read_helper_frame_async(&mut stream, Some(Duration::from_secs(2)))
                .await
                .unwrap();
        assert_eq!(ack_kind, TAG_HELLO_ACK);
        let ack: HelperHelloAck = serde_json::from_slice(&ack_payload).unwrap();
        assert_eq!(ack.protocol, HELPER_IPC_PROTOCOL);
        assert_eq!(ack.gateway_pid, std::process::id());
        assert_eq!(ack.mode, HelperModeWire::Managed);

        let hb = HelperHeartbeat {
            seq: 1,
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
        let hb_frame =
            encode_helper_frame(TAG_HEARTBEAT, &serde_json::to_vec(&hb).unwrap()).unwrap();
        write_helper_frame_async(&mut stream, &hb_frame, Duration::from_secs(2))
            .await
            .unwrap();

        while let Ok((kind, payload)) =
            read_helper_frame_async(&mut stream, Some(Duration::from_secs(10))).await
        {
            match kind {
                TAG_APPLY_CONFIG => {
                    let meta_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                    let meta: Value = serde_json::from_slice(&payload[2..2 + meta_len]).unwrap();
                    let req_id = meta["request_id"].as_u64().unwrap();
                    let digest_v2 = meta["expected_digest_v2"].as_str().unwrap().to_string();
                    let cfg_bytes = &payload[2 + meta_len..];
                    validate_helper_config_payload(cfg_bytes).expect("valid Stage-1 JSON");
                    flags.apply_called.store(true, Ordering::Release);
                    let resp = HelperRpcResponse {
                        req_id,
                        ok: true,
                        data: Some(json!({
                            "config_digest": digest_v2,
                            "route_epoch": "epoch-m3-1",
                            "proxy_auth": {
                                "username": "0123456789abcdef0123456789abcdef",
                                "password": "f".repeat(64),
                            },
                            "mihomo_pid": 5252,
                            "mihomo_birth_us": 987654321,
                        })),
                        error_code: None,
                        message: None,
                    };
                    let rf =
                        encode_helper_frame(TAG_RESPONSE, &serde_json::to_vec(&resp).unwrap())
                            .unwrap();
                    write_helper_frame_async(&mut stream, &rf, Duration::from_secs(2))
                        .await
                        .unwrap();
                }
                TAG_STOP_CORE => {
                    let req: Value = serde_json::from_slice(&payload).unwrap();
                    let req_id = req["request_id"].as_u64().unwrap();
                    flags.stop_called.store(true, Ordering::Release);
                    let resp = HelperRpcResponse {
                        req_id,
                        ok: true,
                        data: Some(json!({ "stopped": true })),
                        error_code: None,
                        message: None,
                    };
                    let rf =
                        encode_helper_frame(TAG_RESPONSE, &serde_json::to_vec(&resp).unwrap())
                            .unwrap();
                    write_helper_frame_async(&mut stream, &rf, Duration::from_secs(2))
                        .await
                        .unwrap();
                }
                TAG_GET_PROXIES => {
                    let req: Value = serde_json::from_slice(&payload).unwrap();
                    let req_id = req["req_id"].as_u64().unwrap();
                    let now_leaf = flags.current_leaf.lock().unwrap().clone();
                    let resp = HelperRpcResponse {
                        req_id,
                        ok: true,
                        data: Some(json!({
                            "proxies": {
                                "Claude": {
                                    "type": "Selector",
                                    "now": now_leaf,
                                }
                            }
                        })),
                        error_code: None,
                        message: None,
                    };
                    let rf =
                        encode_helper_frame(TAG_RESPONSE, &serde_json::to_vec(&resp).unwrap())
                            .unwrap();
                    write_helper_frame_async(&mut stream, &rf, Duration::from_secs(2))
                        .await
                        .unwrap();
                }
                TAG_PROXY_SELECT => {
                    let req: Value = serde_json::from_slice(&payload).unwrap();
                    let req_id = req["req_id"].as_u64().unwrap();
                    if let Some(member) = req["member"].as_str() {
                        *flags.current_leaf.lock().unwrap() = member.to_string();
                    }
                    flags.select_called.store(true, Ordering::Release);
                    let resp = HelperRpcResponse {
                        req_id,
                        ok: true,
                        data: Some(json!({ "route_epoch": "epoch-m3-2" })),
                        error_code: None,
                        message: None,
                    };
                    let rf =
                        encode_helper_frame(TAG_RESPONSE, &serde_json::to_vec(&resp).unwrap())
                            .unwrap();
                    write_helper_frame_async(&mut stream, &rf, Duration::from_secs(2))
                        .await
                        .unwrap();
                }
                TAG_DELAY_PROBE => {
                    let req: Value = serde_json::from_slice(&payload).unwrap();
                    let req_id = req["req_id"].as_u64().unwrap();
                    flags.delay_called.store(true, Ordering::Release);
                    let resp = HelperRpcResponse {
                        req_id,
                        ok: true,
                        data: Some(json!({ "delay_ms": 42 })),
                        error_code: None,
                        message: None,
                    };
                    let rf =
                        encode_helper_frame(TAG_RESPONSE, &serde_json::to_vec(&resp).unwrap())
                            .unwrap();
                    write_helper_frame_async(&mut stream, &rf, Duration::from_secs(2))
                        .await
                        .unwrap();
                }
                TAG_SHUTDOWN => {
                    let req: Value = serde_json::from_slice(&payload).unwrap();
                    let req_id = req["req_id"].as_u64().unwrap();
                    flags.shutdown_called.store(true, Ordering::Release);
                    let resp = HelperRpcResponse {
                        req_id,
                        ok: true,
                        data: Some(json!({ "pf_anchor_preserved": true })),
                        error_code: None,
                        message: None,
                    };
                    let rf =
                        encode_helper_frame(TAG_RESPONSE, &serde_json::to_vec(&resp).unwrap())
                            .unwrap();
                    let _ = write_helper_frame_async(&mut stream, &rf, Duration::from_secs(2))
                        .await;
                    break;
                }
                _ => break,
            }
        }
    })
}

async fn panel_call_raw(sock: &Path, line: &[u8]) -> (BufReader<OwnedReadHalf>, OwnedWriteHalf) {
    let stream = UnixStream::connect(sock)
        .await
        .expect("connect proxy-panel.sock");
    let (rh, mut wh) = stream.into_split();
    wh.write_all(line).await.expect("write panel line");
    wh.write_all(b"\n").await.expect("write panel newline");
    wh.flush().await.expect("flush panel line");
    (BufReader::new(rh), wh)
}

async fn read_panel_json(reader: &mut BufReader<OwnedReadHalf>) -> Value {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
        .await
        .expect("panel read timeout")
        .expect("panel read error");
    assert!(n > 0, "unexpected EOF on proxy-panel.sock");
    serde_json::from_str(&line).expect("parse panel JSON")
}

// ---------------------------------------------------------------------------
// 1. `guard.lock` Exclusive Lock & Service Mutual Exclusion
// ---------------------------------------------------------------------------

#[tokio::test]
async fn guard_lock_exclusion_hardening_and_service_mutual_exclusion() {
    let tmp = make_short_tempdir();

    // 1. Primitive `GatewayLock` exclusion + `0o600` mode + preserved file after drop.
    let support_a = tmp.path().join("lock_only");
    let lock1 = GatewayLock::acquire(&support_a).expect("acquire initial guard.lock");
    assert_eq!(
        fs::symlink_metadata(lock1.path()).unwrap().mode() & 0o777,
        0o600
    );
    assert!(matches!(
        GatewayLock::acquire(&support_a),
        Err(ConsoleError::LockHeld)
    ));
    assert!(GatewayLock::probe_held(&support_a).expect("probe held"));

    let lock_path = lock1.path().to_path_buf();
    drop(lock1);
    assert!(
        lock_path.exists(),
        "guard.lock must NOT be unlinked on drop (avoids inode race)"
    );
    assert!(!GatewayLock::probe_held(&support_a).expect("probe released"));

    // 2. Symlink `guard.lock` and world-readable support directory must be rejected.
    let support_sym = tmp.path().join("symlink_lock");
    ensure_private_support_dir(&support_sym).unwrap();
    symlink(tmp.path().join("outside-target"), support_sym.join("guard.lock")).unwrap();
    assert!(matches!(
        GatewayLock::acquire(&support_sym),
        Err(ConsoleError::InvalidLockFile(_))
    ));

    let support_wide = tmp.path().join("wide_dir");
    fs::create_dir_all(&support_wide).unwrap();
    fs::set_permissions(&support_wide, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        GatewayLock::acquire(&support_wide),
        Err(ConsoleError::InsecureSupportDir(_))
    ));

    // 3. `GatewayService::start` acquires `guard.lock` first; a competing gateway
    //    fails immediately with `ServiceError::LockHeld` without disturbing sockets.
    let svc_root = tmp.path().join("svc_root");
    fs::create_dir_all(&svc_root).unwrap();
    let cfg = ServiceConfig::for_tests(&svc_root).expect("ServiceConfig::for_tests");

    let service = GatewayService::start(cfg.clone())
        .await
        .expect("start primary GatewayService");
    let console_sock = service.console_socket_path().to_path_buf();
    let panel_sock = service.panel_socket_path().to_path_buf();
    assert_eq!(console_sock, cfg.support_dir.join(CONSOLE_V2_SOCKET_NAME));
    assert_eq!(panel_sock, cfg.support_dir.join(PROXY_PANEL_SOCKET_NAME));
    assert_eq!(fs::symlink_metadata(&console_sock).unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::symlink_metadata(&panel_sock).unwrap().mode() & 0o777, 0o600);

    let competing = GatewayService::start(cfg.clone()).await;
    assert!(
        matches!(competing, Err(ServiceError::LockHeld)),
        "second GatewayService must fail with LockHeld"
    );
    assert!(console_sock.exists(), "primary console-v2.sock must stay intact");
    assert!(panel_sock.exists(), "primary proxy-panel.sock must stay intact");

    let persisted_port = service.app_port();
    let saved = load_gateway_port_record(&cfg.support_dir)
        .expect("load gateway.json")
        .expect("gateway.json exists");
    assert_eq!(saved.port, persisted_port);
    assert_ne!(persisted_port, service.internal_port());

    service.shutdown().await.expect("clean shutdown");
    assert!(!console_sock.exists());
    assert!(!panel_sock.exists());
    assert!(!GatewayLock::probe_held(&cfg.support_dir).expect("lock released"));

    // 4. Restart succeeds after release and reuses the exact persisted Listener 1A port.
    let restarted = GatewayService::start(cfg.clone())
        .await
        .expect("restart after guard.lock release");
    assert_eq!(restarted.app_port(), persisted_port);
    restarted.shutdown().await.expect("second shutdown");
}

// ---------------------------------------------------------------------------
// 2. `console-v2.sock` `hello` Handshake & All 8 `proxy.*` RPCs
// ---------------------------------------------------------------------------

#[tokio::test]
async fn console_v2_hello_and_all_8_proxy_rpcs_end_to_end() {
    let tmp = make_short_tempdir();
    let clock = Arc::new(VirtualClock::from_secs(10_000));
    let mut cfg = ServiceConfig::for_tests(tmp.path())
        .expect("config")
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    cfg.console_config.status_broadcast_interval = Duration::from_secs(60);

    let service = GatewayService::start(cfg.clone()).await.expect("start");
    let flags = MockHelperFlags::new("Singapore-03");

    // Pre-hello command MUST be rejected with E_UNAUTHORIZED.
    {
        let stream = UnixStream::connect(service.console_socket_path())
            .await
            .unwrap();
        let (rh, mut wh) = stream.into_split();
        let mut reader = BufReader::new(rh);
        wh.write_all(b"{\"v\":2,\"id\":1,\"action\":\"proxy.list\"}\n")
            .await
            .unwrap();
        wh.flush().await.unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["code"], "E_UNAUTHORIZED");
    }

    let mut client = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;
    assert_eq!(client.attached["gateway_version"], GATEWAY_VERSION);
    assert_eq!(client.attached["gateway_pid"], std::process::id());
    assert_eq!(client.attached["experimental_builtin_allowed"], true);
    assert_eq!(client.attached["dns_capture_verified"], false);

    // Duplicate `hello`, non-monotonic `id`, `id == 0`, and wrong `session_id` -> E_UNAUTHORIZED.
    let dup_hello_id = client.next_id;
    client.next_id += 1;
    client
        .send_json(&json!({
            "v": CONSOLE_PROTOCOL_VERSION,
            "id": dup_hello_id,
            "action": "hello",
            "console_version": GATEWAY_VERSION,
        }))
        .await;
    let dup_hello = client.read_next_non_status_event().await;
    assert_eq!(dup_hello["id"], dup_hello_id);
    assert_eq!(dup_hello["ok"], false);
    assert_eq!(dup_hello["code"], "E_UNAUTHORIZED");

    let cur_id = client.next_id;
    client
        .send_json(&json!({
            "v": 2,
            "id": cur_id - 1,
            "session_id": client.session_id,
            "action": "proxy.list",
        }))
        .await;
    let non_mono = client.read_next_non_status_event().await;
    assert_eq!(non_mono["ok"], false);
    assert_eq!(non_mono["code"], "E_UNAUTHORIZED");

    client
        .send_json(&json!({
            "v": 2,
            "id": 0,
            "session_id": client.session_id,
            "action": "proxy.list",
        }))
        .await;
    let zero_id = client.read_next_non_status_event().await;
    assert_eq!(zero_id["ok"], false);
    assert_eq!(zero_id["code"], "E_UNAUTHORIZED");

    let bad_sid = client
        .request(json!({
            "action": "proxy.set_mode",
            "session_id": "0".repeat(32),
            "expected_generation": 0,
            "mode": "external_tun",
        }))
        .await;
    assert_eq!(bad_sid["ok"], false);
    assert_eq!(bad_sid["code"], "E_UNAUTHORIZED");

    // RPC 1/8 (part a): `proxy.import_preview` via `node_uris` + `local_yaml`.
    let uri_prev = client
        .request(json!({
            "action": "proxy.import_preview",
            "source_kind": "node_uris",
            "content": format!("vless://{SECRET_URI_UUID}@198.51.100.55:443?security=tls&sni=uri.example.com&type=tcp#URI-Node"),
        }))
        .await;
    assert_eq!(uri_prev["ok"], true, "{uri_prev}");
    assert_contains_no_secrets(&uri_prev.to_string());

    let prev1 = client
        .request(json!({
            "action": "proxy.import_preview",
            "source_kind": "local_yaml",
            "content": SAMPLE_YAML_V1,
        }))
        .await;
    assert_eq!(prev1["ok"], true, "{prev1}");
    assert_contains_no_secrets(&prev1.to_string());
    let token1 = prev1["data"]["preview_token"].as_str().unwrap().to_string();
    let digest1 = prev1["data"]["config_digest_v2"].as_str().unwrap().to_string();

    // RPC 2/8: `proxy.rollback_info` before any commit -> rollback_available=false;
    // `proxy.rollback` fails with E_NO_ROLLBACK_SNAPSHOT.
    let rb_empty = client.request(json!({ "action": "proxy.rollback_info" })).await;
    assert_eq!(rb_empty["ok"], true);
    assert_eq!(rb_empty["data"]["rollback_available"], false);

    let no_rb = client
        .request(json!({
            "action": "proxy.rollback",
            "expected_generation": service.backend().current_generation(),
            "snapshot_id": "snap-missing",
            "expected_digest": digest1,
        }))
        .await;
    assert_eq!(no_rb["ok"], false);
    assert_eq!(no_rb["code"], "E_NO_ROLLBACK_SNAPSHOT");

    // RPC 1/8 (part b): `proxy.import_commit` v1 -> wrong digest fails, valid commit succeeds, replay expires.
    let gen0 = service.backend().current_generation();
    let bad_digest_commit = client
        .request(json!({
            "action": "proxy.import_commit",
            "expected_generation": gen0,
            "preview_token": token1,
            "expected_digest": "f".repeat(64),
        }))
        .await;
    assert_eq!(bad_digest_commit["ok"], false);
    assert_eq!(bad_digest_commit["code"], "E_DIGEST_MISMATCH");

    let commit1 = client
        .request(json!({
            "action": "proxy.import_commit",
            "expected_generation": gen0,
            "preview_token": token1,
            "expected_digest": digest1,
        }))
        .await;
    assert_eq!(commit1["ok"], true, "{commit1}");
    assert_contains_no_secrets(&commit1.to_string());
    let snap1_id = commit1["data"]["snapshot"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let gen1 = commit1["data"]["generation"].as_u64().unwrap();
    assert!(gen1 > gen0);

    let replay = client
        .request(json!({
            "action": "proxy.import_commit",
            "expected_generation": gen1,
            "preview_token": token1,
            "expected_digest": digest1,
        }))
        .await;
    assert_eq!(replay["ok"], false);
    assert_eq!(replay["code"], "E_PREVIEW_EXPIRED");

    // Preview + commit v2 so v1 becomes `previous` rollback snapshot.
    let prev2 = client
        .request(json!({
            "action": "proxy.import_preview",
            "source_kind": "local_yaml",
            "content": SAMPLE_YAML_V2,
        }))
        .await;
    assert_eq!(prev2["ok"], true, "{prev2}");
    assert_contains_no_secrets(&prev2.to_string());
    let token2 = prev2["data"]["preview_token"].as_str().unwrap().to_string();
    let digest2 = prev2["data"]["config_digest_v2"].as_str().unwrap().to_string();

    let commit2 = client
        .request(json!({
            "action": "proxy.import_commit",
            "expected_generation": gen1,
            "preview_token": token2,
            "expected_digest": digest2,
        }))
        .await;
    assert_eq!(commit2["ok"], true, "{commit2}");
    let gen2 = commit2["data"]["generation"].as_u64().unwrap();

    // `proxy.rollback_info` now sees v1 as `previous`.
    let rb_info = client.request(json!({ "action": "proxy.rollback_info" })).await;
    assert_eq!(rb_info["ok"], true, "{rb_info}");
    assert_eq!(rb_info["data"]["rollback_available"], true);
    assert_eq!(rb_info["data"]["previous"]["snapshot_id"], snap1_id);
    assert_eq!(rb_info["data"]["previous"]["digest_v2"], digest1);
    assert_contains_no_secrets(&rb_info.to_string());

    // RPC 3/8: `proxy.set_mode` -> requires `acknowledge_experimental: true` for `builtin_app_only`.
    let no_ack = client
        .request(json!({
            "action": "proxy.set_mode",
            "expected_generation": gen2,
            "mode": "builtin_app_only",
            "acknowledge_experimental": false,
        }))
        .await;
    assert_eq!(no_ack["ok"], false);
    assert_eq!(no_ack["code"], "E_UNAUTHORIZED");

    let set_builtin_initial = client
        .request(json!({
            "action": "proxy.set_mode",
            "expected_generation": gen2,
            "mode": "builtin_app_only",
            "acknowledge_experimental": true,
        }))
        .await;
    assert_eq!(set_builtin_initial["ok"], true, "{set_builtin_initial}");
    assert_eq!(set_builtin_initial["data"]["mode"], "builtin_app_only");

    // Connect Managed mock helper now that gateway mode is `builtin_app_only`
    // (strict Hello/HelloAck mode equality!), then re-apply to verify `0x10 ApplyConfig`.
    let rdv = service.create_helper_rendezvous().expect("rendezvous");
    let helper_task = spawn_mock_helper(
        rdv.socket_path().to_path_buf(),
        Arc::clone(&clock),
        Arc::clone(&flags),
    );
    let _helper_client = service
        .accept_helper_rendezvous(rdv, Duration::from_secs(3))
        .await
        .expect("accept mock helper");

    // Wait briefly for initial helper heartbeat to settle before reading current generation.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let gen2_connected = service.backend().current_generation();
    let set_builtin = client
        .request(json!({
            "action": "proxy.set_mode",
            "expected_generation": gen2_connected,
            "mode": "builtin_app_only",
            "acknowledge_experimental": true,
        }))
        .await;
    assert_eq!(set_builtin["ok"], true, "{set_builtin}");
    assert_eq!(set_builtin["data"]["mode"], "builtin_app_only");
    assert_eq!(set_builtin["data"]["restart_required"], false);
    assert!(flags.apply_called.load(Ordering::Acquire));
    assert!(service.gate().snapshot_fence().upstream.mode.is_managed());
    assert_eq!(service.gate().phase(), FencePhase::Blocked);
    assert_eq!(
        ProxyModeStore::new(&cfg.support_dir).load_mode().unwrap(),
        ProxyMode::BuiltinAppOnly
    );
    let gen3 = set_builtin["data"]["generation"].as_u64().unwrap();

    // RPC 4/8: `proxy.list` -> returns redacted groups & nodes in built-in mode.
    let list_res = client.request(json!({ "action": "proxy.list" })).await;
    assert_eq!(list_res["ok"], true, "{list_res}");
    assert_eq!(list_res["data"]["mode"], "builtin_app_only");
    assert_eq!(list_res["data"]["editable"], true);
    assert_eq!(list_res["data"]["entry_group"], "Claude");
    assert_eq!(list_res["data"]["groups"][0]["current"], "Singapore-03");
    assert_contains_no_secrets(&list_res.to_string());

    // RPC 5/8: `proxy.select` -> reserved names rejected; valid leaf switches via helper.
    let reserved_sel = client
        .request(json!({
            "action": "proxy.select",
            "expected_generation": gen3,
            "group": "GLOBAL",
            "node": "Frankfurt-04",
        }))
        .await;
    assert_eq!(reserved_sel["ok"], false);
    assert_eq!(reserved_sel["code"], "E_INVALID_NODE");

    let sel_res = client
        .request(json!({
            "action": "proxy.select",
            "expected_generation": gen3,
            "group": "Claude",
            "node": "Frankfurt-04",
        }))
        .await;
    assert_eq!(sel_res["ok"], true, "{sel_res}");
    assert_eq!(sel_res["data"]["node"], "Frankfurt-04");
    assert_eq!(sel_res["data"]["selection_mode"], "manual");
    assert!(flags.select_called.load(Ordering::Acquire));
    assert_eq!(service.gate().phase(), FencePhase::Blocked);
    let gen4 = sel_res["data"]["generation"].as_u64().unwrap();
    assert!(gen4 > gen3);

    // RPC 6/8: `proxy.probe_delay` -> single-shot leaf probe + 3s cooldown + non-allowlisted URL rejected.
    let bad_url_probe = client
        .request(json!({
            "action": "proxy.probe_delay",
            "node": "Singapore-03",
            "test_url": "https://attacker.example.com/probe",
        }))
        .await;
    assert_eq!(bad_url_probe["ok"], false);
    assert_eq!(bad_url_probe["code"], "E_INVALID_NODE");

    let probe_ok = client
        .request(json!({
            "action": "proxy.probe_delay",
            "node": "Singapore-03",
        }))
        .await;
    assert_eq!(probe_ok["ok"], true, "{probe_ok}");
    assert_eq!(probe_ok["data"]["delay_ms"], 42);
    assert_eq!(probe_ok["data"]["cooldown_ms"], 3000);
    assert!(flags.delay_called.load(Ordering::Acquire));
    assert_eq!(service.gate().phase(), FencePhase::Blocked);

    let probe_cd = client
        .request(json!({
            "action": "proxy.probe_delay",
            "node": "Singapore-03",
        }))
        .await;
    assert_eq!(probe_cd["ok"], false);
    assert_eq!(probe_cd["code"], "E_RATE_LIMITED");

    // RPC 7/8: `proxy.trust_failover` -> wrong digest rejected; valid digest writes isolated pin.
    let bad_trust = client
        .request(json!({
            "action": "proxy.trust_failover",
            "expected_generation": gen4,
            "expected_digest": "0".repeat(64),
        }))
        .await;
    assert_eq!(bad_trust["ok"], false);
    assert_eq!(bad_trust["code"], "E_DIGEST_MISMATCH");

    let trust_ok = client
        .request(json!({
            "action": "proxy.trust_failover",
            "expected_generation": gen4,
            "expected_digest": digest2,
        }))
        .await;
    assert_eq!(trust_ok["ok"], true, "{trust_ok}");
    assert_eq!(trust_ok["data"]["failover"]["state"], "trusted");
    assert!(cfg.support_dir.join(MANAGED_PIN_V2_FILE).is_file());
    assert!(!cfg.support_dir.join(EXTERNAL_PIN_V2_FILE).exists());
    let gen5 = trust_ok["data"]["generation"].as_u64().unwrap();

    // RPC 2/8 (part b): `proxy.rollback` -> wrong digest rejected; valid rollback restores v1.
    let bad_rb = client
        .request(json!({
            "action": "proxy.rollback",
            "expected_generation": gen5,
            "snapshot_id": snap1_id,
            "expected_digest": "e".repeat(64),
        }))
        .await;
    assert_eq!(bad_rb["ok"], false);
    assert_eq!(bad_rb["code"], "E_DIGEST_MISMATCH");

    let rb_ok = client
        .request(json!({
            "action": "proxy.rollback",
            "expected_generation": gen5,
            "snapshot_id": snap1_id,
            "expected_digest": digest1,
        }))
        .await;
    assert_eq!(rb_ok["ok"], true, "{rb_ok}");
    assert_eq!(rb_ok["data"]["snapshot"]["snapshot_id"], snap1_id);
    assert_eq!(rb_ok["data"]["reloaded_core"], true);
    assert_eq!(rb_ok["data"]["failover_review_required"], true);
    assert_eq!(service.gate().phase(), FencePhase::Blocked);
    let gen6 = rb_ok["data"]["generation"].as_u64().unwrap();

    // RPC 8/8: `proxy.revoke_failover_trust` -> removes isolated pin & returns `unenrolled`.
    let revoke_ok = client
        .request(json!({
            "action": "proxy.revoke_failover_trust",
            "expected_generation": gen6,
        }))
        .await;
    assert_eq!(revoke_ok["ok"], true, "{revoke_ok}");
    assert_eq!(revoke_ok["data"]["failover"]["state"], "unenrolled");
    assert!(!cfg.support_dir.join(MANAGED_PIN_V2_FILE).exists());
    let gen7 = revoke_ok["data"]["generation"].as_u64().unwrap();

    // Switch back to `external_tun` -> calls `0x11 StopManagedCore` on helper.
    let set_ext = client
        .request(json!({
            "action": "proxy.set_mode",
            "expected_generation": gen7,
            "mode": "external_tun",
        }))
        .await;
    assert_eq!(set_ext["ok"], true, "{set_ext}");
    assert!(flags.stop_called.load(Ordering::Acquire));
    assert_eq!(
        ProxyModeStore::new(&cfg.support_dir).load_mode().unwrap(),
        ProxyMode::ExternalTun
    );

    drop(client);
    service.shutdown().await.expect("clean shutdown");
    helper_task.await.expect("mock helper exit");
    assert!(flags.shutdown_called.load(Ordering::Acquire));
}

// ---------------------------------------------------------------------------
// 3. `E_SUBSCRIPTION_UNSUPPORTED_IN_0_7`, `E_STALE_GENERATION`,
//    `E_FRAME_TOO_LARGE`, and `deny_unknown_fields`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn console_v2_enforces_subscription_ban_stale_gen_frame_caps_and_deny_unknown_fields() {
    let tmp = make_short_tempdir();
    let mut cfg = ServiceConfig::for_tests(tmp.path()).expect("config");
    cfg.console_config.status_broadcast_interval = Duration::from_secs(60);

    let service = GatewayService::start(cfg).await.expect("start");
    let mut client = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

    // 1. `E_SUBSCRIPTION_UNSUPPORTED_IN_0_7` in `node_uris` and `local_yaml`.
    for (kind, url) in [
        ("node_uris", "https://sub.example.com/clash.yaml"),
        ("node_uris", "http://sub.example.com/nodes.txt"),
        ("local_yaml", "https://sub.example.com/profile.yaml"),
    ] {
        let resp = client
            .request(json!({
                "action": "proxy.import_preview",
                "source_kind": kind,
                "content": url,
            }))
            .await;
        assert_eq!(resp["ok"], false, "expected error for {kind} {url}: {resp}");
        assert_eq!(resp["code"], "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7");
    }

    // Prepare a preview & commit v1 so we can also test stale generation across all RPCs.
    let prev = client
        .request(json!({
            "action": "proxy.import_preview",
            "source_kind": "local_yaml",
            "content": SAMPLE_YAML_V1,
        }))
        .await;
    assert_eq!(prev["ok"], true, "{prev}");
    let token = prev["data"]["preview_token"].as_str().unwrap().to_string();
    let digest = prev["data"]["config_digest_v2"].as_str().unwrap().to_string();

    let cur_gen = service.backend().current_generation();
    let stale_gen = cur_gen + 99;

    // 2. `E_STALE_GENERATION` across all generation-guarded `proxy.*` RPCs.
    for req in [
        json!({
            "action": "proxy.set_mode",
            "expected_generation": stale_gen,
            "mode": "builtin_app_only",
            "acknowledge_experimental": true,
        }),
        json!({
            "action": "proxy.select",
            "expected_generation": stale_gen,
            "group": "Claude",
            "node": "Tokyo-01",
        }),
        json!({
            "action": "proxy.trust_failover",
            "expected_generation": stale_gen,
            "expected_digest": digest,
        }),
        json!({
            "action": "proxy.revoke_failover_trust",
            "expected_generation": stale_gen,
        }),
        json!({
            "action": "proxy.import_commit",
            "expected_generation": stale_gen,
            "preview_token": token,
            "expected_digest": digest,
        }),
        json!({
            "action": "proxy.rollback",
            "expected_generation": stale_gen,
            "snapshot_id": "snap-missing",
            "expected_digest": digest,
        }),
    ] {
        let resp = client.request(req.clone()).await;
        assert_eq!(resp["ok"], false, "expected E_STALE_GENERATION for {req}: {resp}");
        assert_eq!(resp["code"], "E_STALE_GENERATION", "for {req}: {resp}");
    }

    // Stale commit MUST NOT have consumed the preview token.
    let commit = client
        .request(json!({
            "action": "proxy.import_commit",
            "expected_generation": cur_gen,
            "preview_token": token,
            "expected_digest": digest,
        }))
        .await;
    assert_eq!(commit["ok"], true, "{commit}");

    // 3. `deny_unknown_fields`, unknown actions, wrong `"v"`, and duplicate keys.
    let unknown_act = client
        .request(json!({
            "action": "proxy.delete_everything",
        }))
        .await;
    assert_eq!(unknown_act["ok"], false);
    assert_eq!(unknown_act["code"], "E_UNKNOWN_ACTION");

    let wrong_v_id = client.next_id;
    client.next_id += 1;
    client
        .send_json(&json!({
            "v": 1,
            "id": wrong_v_id,
            "session_id": client.session_id,
            "action": "proxy.list",
        }))
        .await;
    let wrong_v = client.read_next_non_status_event().await;
    assert_eq!(wrong_v["ok"], false);
    assert_eq!(wrong_v["code"], "E_UNAUTHORIZED");

    let hello_extra_id = client.next_id;
    client.next_id += 1;
    client
        .send_json(&json!({
            "v": CONSOLE_PROTOCOL_VERSION,
            "id": hello_extra_id,
            "action": "hello",
            "extra_field": 1,
        }))
        .await;
    let hello_extra = client.read_next_non_status_event().await;
    assert_eq!(hello_extra["ok"], false);
    assert_eq!(hello_extra["code"], "E_UNAUTHORIZED");

    for extra_req in [
        json!({ "action": "proxy.list", "extra_field": 1 }),
        json!({
            "action": "proxy.set_mode",
            "expected_generation": 0,
            "mode": "external_tun",
            "extra_field": true,
        }),
        json!({
            "action": "proxy.select",
            "expected_generation": 0,
            "group": "Claude",
            "node": "Tokyo-01",
            "extra_field": "x",
        }),
        json!({
            "action": "proxy.probe_delay",
            "node": "Tokyo-01",
            "extra_field": 123,
        }),
        json!({
            "action": "proxy.trust_failover",
            "expected_generation": 0,
            "expected_digest": digest,
            "extra_field": 1,
        }),
        json!({
            "action": "proxy.revoke_failover_trust",
            "expected_generation": 0,
            "extra_field": 1,
        }),
        json!({
            "action": "proxy.import_preview",
            "source_kind": "local_yaml",
            "content": "x",
            "extra_field": 1,
        }),
        json!({
            "action": "proxy.import_commit",
            "expected_generation": 0,
            "preview_token": "tok",
            "expected_digest": digest,
            "extra_field": 1,
        }),
        json!({ "action": "proxy.rollback_info", "extra_field": 1 }),
        json!({
            "action": "proxy.rollback",
            "expected_generation": 0,
            "snapshot_id": "snap",
            "expected_digest": digest,
            "extra_field": 1,
        }),
    ] {
        let resp = client.request(extra_req.clone()).await;
        assert_eq!(
            resp["ok"], false,
            "deny_unknown_fields failed for {extra_req}: {resp}"
        );
        assert!(
            matches!(
                resp["code"].as_str(),
                Some("E_UNAUTHORIZED" | "E_INVALID_NODE")
            ),
            "expected schema rejection code (not stale gen) for {extra_req}: {resp}"
        );
    }

    // Duplicate JSON keys rejected before backend dispatch.
    let dup_id = client.next_id;
    client.next_id += 1;
    let dup_line = format!(
        "{{\"v\":2,\"id\":{dup_id},\"session_id\":\"{}\",\"action\":\"proxy.list\",\"action\":\"quit\"}}",
        client.session_id
    );
    client.send_raw_line(dup_line.as_bytes()).await;
    let dup_evt = client.read_next_non_status_event().await;
    assert_eq!(dup_evt["event"], "error");
    assert_eq!(dup_evt["code"], "E_UNAUTHORIZED");

    // 4. `E_FRAME_TOO_LARGE`:
    //    (a) Normal command > 8 KiB (`MAX_NORMAL_LINE_BYTES`).
    let normal_over = client
        .request(json!({
            "action": "launch",
            "target": "x".repeat(MAX_NORMAL_LINE_BYTES + 64),
        }))
        .await;
    assert_eq!(normal_over["ok"], false);
    assert_eq!(normal_over["code"], "E_FRAME_TOO_LARGE");

    //    (b) `proxy.import_preview` decoded `content` > 512 KiB (`MAX_IMPORT_INPUT_BYTES`).
    let over_text = "x".repeat(MAX_IMPORT_INPUT_BYTES + 1);
    let over_content = client
        .request(json!({
            "action": "proxy.import_preview",
            "source_kind": "local_yaml",
            "content": over_text,
        }))
        .await;
    assert_eq!(over_content["ok"], false);
    assert_eq!(over_content["code"], "E_FRAME_TOO_LARGE");

    //    (c) `proxy.import_preview` `content_base64` decoding to > 512 KiB.
    let over_b64 = base64::engine::general_purpose::STANDARD
        .encode(vec![b'a'; MAX_IMPORT_INPUT_BYTES + 1]);
    let over_b64_resp = client
        .request(json!({
            "action": "proxy.import_preview",
            "source_kind": "local_yaml",
            "content_base64": over_b64,
        }))
        .await;
    assert_eq!(over_b64_resp["ok"], false);
    assert_eq!(over_b64_resp["code"], "E_FRAME_TOO_LARGE");

    //    (d) Line > 768 KiB (`MAX_IMPORT_PREVIEW_LINE_BYTES`) emits `E_FRAME_TOO_LARGE` and closes.
    let huge_id = client.next_id;
    client.next_id += 1;
    let mut huge = Vec::with_capacity(MAX_IMPORT_PREVIEW_LINE_BYTES + 128);
    huge.extend_from_slice(
        format!("{{\"v\":2,\"id\":{huge_id},\"action\":\"proxy.import_preview\",\"pad\":\"").as_bytes(),
    );
    huge.resize(MAX_IMPORT_PREVIEW_LINE_BYTES + 64, b'x');
    huge.extend_from_slice(b"\"}");
    client.send_raw_line(&huge).await;
    let err_evt = client.read_next_non_status_event().await;
    assert_eq!(err_evt["event"], "error");
    assert_eq!(err_evt["code"], "E_FRAME_TOO_LARGE");
    let mut tail = String::new();
    assert_eq!(
        client.reader.read_line(&mut tail).await.unwrap(),
        0,
        "connection must close after exceeding 768 KiB frame limit"
    );

    service.shutdown().await.expect("shutdown");
}

// ---------------------------------------------------------------------------
// 4. 4-Client Cap & Zero Secrets Across Status + RPCs
// ---------------------------------------------------------------------------

#[tokio::test]
async fn console_v2_enforces_4_client_cap_slot_recovery_and_zero_secrets() {
    let tmp = make_short_tempdir();
    let mut cfg = ServiceConfig::for_tests(tmp.path()).expect("config");
    cfg.console_config.status_broadcast_interval = Duration::from_millis(60);

    let service = GatewayService::start(cfg).await.expect("start");
    let sock = service.console_socket_path().to_path_buf();

    assert_eq!(
        format_backup_summary(true, 0, 0),
        BACKUP_SUMMARY_NO_CONFIRMED_BACKUP
    );

    // Connect 4 concurrent clients (MAX_CONSOLE_CLIENTS == 4).
    let mut clients = Vec::new();
    for _ in 0..MAX_CONSOLE_CLIENTS {
        clients.push(TestConsoleClient::connect_and_hello(&sock).await);
    }
    assert_eq!(service.console_handle().connected_clients(), MAX_CONSOLE_CLIENTS);

    // 5th concurrent client MUST be rejected immediately (EOF).
    let extra = UnixStream::connect(&sock).await.unwrap();
    let (rh, mut wh) = extra.into_split();
    let mut extra_reader = BufReader::new(rh);
    let _ = wh
        .write_all(b"{\"v\":2,\"id\":1,\"action\":\"hello\"}\n")
        .await;
    let _ = wh.flush().await;
    let mut eof_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(2), extra_reader.read_line(&mut eof_line))
        .await
        .expect("5th client read timeout")
        .expect("5th client read io");
    assert_eq!(n, 0, "5th concurrent client must be closed immediately");

    // Import & commit YAML with secrets, switch to built-in mode, and verify ZERO secrets
    // across `proxy.import_preview`, `proxy.import_commit`, `proxy.list`, `proxy.rollback_info`,
    // and 500ms-cadence `status` + `status.proxy` broadcasts.
    let prev = clients[0]
        .request(json!({
            "action": "proxy.import_preview",
            "source_kind": "local_yaml",
            "content": SAMPLE_YAML_V2,
        }))
        .await;
    assert_eq!(prev["ok"], true, "{prev}");
    assert_contains_no_secrets(&prev.to_string());

    let gen0 = service.backend().current_generation();
    let commit = clients[0]
        .request(json!({
            "action": "proxy.import_commit",
            "expected_generation": gen0,
            "preview_token": prev["data"]["preview_token"],
            "expected_digest": prev["data"]["config_digest_v2"],
        }))
        .await;
    assert_eq!(commit["ok"], true, "{commit}");
    assert_contains_no_secrets(&commit.to_string());
    let gen1 = commit["data"]["generation"].as_u64().unwrap();

    let mode_res = clients[0]
        .request(json!({
            "action": "proxy.set_mode",
            "expected_generation": gen1,
            "mode": "builtin_app_only",
            "acknowledge_experimental": true,
        }))
        .await;
    assert_eq!(mode_res["ok"], true, "{mode_res}");
    assert_contains_no_secrets(&mode_res.to_string());

    let list_res = clients[0].request(json!({ "action": "proxy.list" })).await;
    assert_eq!(list_res["ok"], true, "{list_res}");
    assert_contains_no_secrets(&list_res.to_string());

    let rb_info = clients[0]
        .request(json!({ "action": "proxy.rollback_info" }))
        .await;
    assert_eq!(rb_info["ok"], true, "{rb_info}");
    assert_contains_no_secrets(&rb_info.to_string());

    for client in &mut clients {
        // Drain any buffered pre-`set_mode` status ticks (verifying zero secrets on every frame!)
        // until a post-switch status broadcast arrives showing `builtin_app_only`.
        let mut observed_builtin = false;
        for _ in 0..10 {
            let status = client.wait_for_status().await;
            assert_eq!(status["v"], CONSOLE_PROTOCOL_VERSION);
            assert_eq!(status["event"], "status");
            assert_contains_no_secrets(&status.to_string());
            if status["proxy"]["mode"] == "builtin_app_only" {
                observed_builtin = true;
                break;
            }
        }
        assert!(
            observed_builtin,
            "client never observed builtin_app_only status broadcast"
        );
    }

    // Disconnecting 1 client frees a slot so a new client can connect and `hello`.
    clients.pop();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        service.console_handle().connected_clients(),
        MAX_CONSOLE_CLIENTS - 1
    );
    let replacement = TestConsoleClient::connect_and_hello(&sock).await;
    assert_eq!(service.console_handle().connected_clients(), MAX_CONSOLE_CLIENTS);

    drop(replacement);
    drop(clients);
    service.shutdown().await.expect("shutdown");
}

// ---------------------------------------------------------------------------
// 5. Restricted `proxy-panel.sock`: ONLY 5 Primitives + Peer Isolation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn proxy_panel_sock_allows_only_5_primitives_and_enforces_peer_isolation() {
    let tmp = make_short_tempdir();
    let clock = Arc::new(VirtualClock::from_secs(20_000));
    let mut cfg = ServiceConfig::for_tests(tmp.path())
        .expect("config")
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    cfg.console_config.status_broadcast_interval = Duration::from_secs(60);

    let service = GatewayService::start(cfg).await.expect("start");

    // Seed built-in config & switch to `builtin_app_only` so `list` & `select`
    // on `proxy-panel.sock` exercise real `GatewayBackend` groups/nodes!
    let mut console = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;
    let prev = console
        .request(json!({
            "action": "proxy.import_preview",
            "source_kind": "local_yaml",
            "content": SAMPLE_YAML_V2,
        }))
        .await;
    assert_eq!(prev["ok"], true);
    let gen0 = service.backend().current_generation();
    let commit = console
        .request(json!({
            "action": "proxy.import_commit",
            "expected_generation": gen0,
            "preview_token": prev["data"]["preview_token"],
            "expected_digest": prev["data"]["config_digest_v2"],
        }))
        .await;
    assert_eq!(commit["ok"], true);
    let gen1 = commit["data"]["generation"].as_u64().unwrap();
    let mode_res = console
        .request(json!({
            "action": "proxy.set_mode",
            "expected_generation": gen1,
            "mode": "builtin_app_only",
            "acknowledge_experimental": true,
        }))
        .await;
    assert_eq!(mode_res["ok"], true);

    let rdv = service.create_helper_rendezvous().expect("rendezvous");
    let flags = MockHelperFlags::new("Singapore-03");
    let helper_task = spawn_mock_helper(
        rdv.socket_path().to_path_buf(),
        Arc::clone(&clock),
        Arc::clone(&flags),
    );
    let _helper = service
        .accept_helper_rendezvous(rdv, Duration::from_secs(3))
        .await
        .expect("accept mock helper");

    let panel_sock = service.panel_socket_path().to_path_buf();

    // Primitive 1: `status` (plain + JSON)
    let (mut r, _w) = panel_call_raw(&panel_sock, b"status").await;
    let st_plain = read_panel_json(&mut r).await;
    assert_eq!(st_plain["ok"], true);
    assert_eq!(st_plain["managed"], true);
    assert_eq!(st_plain["ready"], false);
    assert_contains_no_secrets(&st_plain.to_string());

    let (mut r, _w) = panel_call_raw(&panel_sock, br#"{"action":"status"}"#).await;
    let st_json = read_panel_json(&mut r).await;
    assert_eq!(st_json["ok"], true);
    assert_eq!(st_json["manual"], false);

    // Primitive 2: `block`
    let (mut r, _w) = panel_call_raw(&panel_sock, br#"{"action":"block"}"#).await;
    let blk = read_panel_json(&mut r).await;
    assert_eq!(blk["ok"], true);
    assert_eq!(blk["manual"], true);

    // Primitive 3: `resume`
    let (mut r, _w) = panel_call_raw(&panel_sock, b"resume").await;
    let res = read_panel_json(&mut r).await;
    assert_eq!(res["ok"], true);
    assert_eq!(res["manual"], false);

    // Primitive 4: `list`
    let (mut r, _w) = panel_call_raw(&panel_sock, br#"{"action":"list"}"#).await;
    let list = read_panel_json(&mut r).await;
    assert_eq!(list["ok"], true);
    assert_eq!(list["groups"][0]["name"], "Claude");
    assert_eq!(list["groups"][0]["current"], "Singapore-03");
    assert_eq!(list["groups"][0]["selectable"], true);
    assert_contains_no_secrets(&list.to_string());

    // Primitive 5: `select`
    let (mut r, _w) = panel_call_raw(
        &panel_sock,
        br#"{"action":"select","group":"Claude","node":"Frankfurt-04"}"#,
    )
    .await;
    let sel = read_panel_json(&mut r).await;
    assert_eq!(sel["ok"], true);
    assert_eq!(sel["groups"][0]["current"], "Frankfurt-04");
    assert!(flags.select_called.load(Ordering::Acquire));
    assert_contains_no_secrets(&sel.to_string());

    // Every non-primitive / privileged / unknown-field request MUST be rejected with E_UNAUTHORIZED.
    for forbidden in [
        r#"{"action":"import"}"#,
        r#"{"action":"proxy.import_preview","source_kind":"local_yaml","content":"x"}"#,
        r#"{"action":"proxy.import_commit","expected_generation":0,"preview_token":"t","expected_digest":"a"}"#,
        r#"{"action":"set_mode","mode":"external_tun"}"#,
        r#"{"action":"proxy.set_mode","mode":"external_tun"}"#,
        r#"{"action":"rollback"}"#,
        r#"{"action":"proxy.rollback"}"#,
        r#"{"action":"rollback_info"}"#,
        r#"{"action":"proxy.rollback_info"}"#,
        r#"{"action":"trust_failover"}"#,
        r#"{"action":"proxy.trust_failover"}"#,
        r#"{"action":"revoke_failover_trust"}"#,
        r#"{"action":"proxy.revoke_failover_trust"}"#,
        r#"{"action":"probe_delay","node":"Singapore-03"}"#,
        r#"{"action":"proxy.probe_delay","node":"Singapore-03"}"#,
        r#"{"action":"quit"}"#,
        r#"{"action":"authorize"}"#,
        r#"{"action":"setup"}"#,
        r#"{"action":"issue-checks-token"}"#,
        r#"{"action":"raw_controller","path":"/configs"}"#,
        r#"{"action":"status","extra_field":1}"#,
        r#"{"action":"block","extra_field":1}"#,
        r#"{"action":"select","group":"Claude","node":"Singapore-03","extra_field":1}"#,
    ] {
        let (mut r, _w) = panel_call_raw(&panel_sock, forbidden.as_bytes()).await;
        let resp = read_panel_json(&mut r).await;
        assert_eq!(resp["ok"], false, "forbidden panel action succeeded: {forbidden}");
        assert_eq!(resp["code"], "E_UNAUTHORIZED", "for {forbidden}: {resp}");
    }

    // Peer isolation: ordinary GID (!= 60000 + uid) can query `code-status`,
    // MUST be silently closed on `status` / `block` / `list` / `select` without mutating state.
    let backend_trait: Arc<dyn ConsoleBackend> = service.backend().clone();
    let iso_dir = tmp.path().join("panel_ordinary_gid");
    let mut ordinary_cfg = ProxyPanelServerConfig::for_tests().unwrap();
    let real_protected_gid = protected_gid_for_uid(current_uid()).unwrap();
    ordinary_cfg.peer_policy = ordinary_cfg
        .peer_policy
        .with_protected_gid(real_protected_gid);
    let ordinary_server =
        ProxyPanelServer::bind(&iso_dir, ordinary_cfg, Arc::clone(&backend_trait)).unwrap();
    let ordinary_sock = ordinary_server.socket_path().to_path_buf();
    let ordinary_handle = ordinary_server.start();

    let (mut r, _w) = panel_call_raw(&ordinary_sock, b"code-status").await;
    let cs = read_panel_json(&mut r).await;
    assert_eq!(cs["ok"], false);

    for cmd in [
        &b"status"[..],
        &b"block"[..],
        &br#"{"action":"list"}"#[..],
        &br#"{"action":"select","group":"Claude","node":"Singapore-03"}"#[..],
    ] {
        let (mut r, _w) = panel_call_raw(&ordinary_sock, cmd).await;
        let mut s = String::new();
        assert_eq!(
            r.read_line(&mut s).await.unwrap(),
            0,
            "ordinary GID must receive silent EOF"
        );
    }
    // Verify `manual` was NOT mutated by ordinary-GID `block`.
    let (mut r, _w) = panel_call_raw(&panel_sock, b"status").await;
    let st_after = read_panel_json(&mut r).await;
    assert_eq!(st_after["manual"], false);
    ordinary_handle.shutdown().await;

    // Peer isolation: wrong executable path (even with matching GID) -> silent EOF.
    let bad_exe_dir = tmp.path().join("panel_wrong_exe");
    let mut bad_exe_cfg = ProxyPanelServerConfig::for_tests().unwrap();
    bad_exe_cfg.peer_policy = PanelPeerPolicy::allow_current_process_for_tests()
        .unwrap()
        .with_allowed_panel_executables(vec![PathBuf::from(
            "/Applications/NonExistent.app/Contents/MacOS/cfc-cli",
        )]);
    let bad_exe_server =
        ProxyPanelServer::bind(&bad_exe_dir, bad_exe_cfg, backend_trait).unwrap();
    let bad_exe_sock = bad_exe_server.socket_path().to_path_buf();
    let bad_exe_handle = bad_exe_server.start();

    let (mut r, _w) = panel_call_raw(&bad_exe_sock, br#"{"action":"status"}"#).await;
    let mut s = String::new();
    assert_eq!(r.read_line(&mut s).await.unwrap(), 0);
    bad_exe_handle.shutdown().await;

    drop(console);
    service.shutdown().await.expect("clean shutdown");
    helper_task.await.expect("mock helper exit");
}

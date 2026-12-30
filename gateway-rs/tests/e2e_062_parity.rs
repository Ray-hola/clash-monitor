//! End-to-end 0.6.2 parity verification for Claude Monitor 0.7.0 (`cfc-gateway`).
//!
//! Exercises the real `GatewayService` over live `console-v2.sock` and
//! `proxy-panel.sock` sockets with injectable mock privileged helper / app opener /
//! desktop verifier (zero `sudo`, zero host PF/Santa changes, zero network):
//!
//! - **P0-1**: `auto-authorize`, `authorize`, `santa`, cancelled admin prompt,
//!   and built-in Mihomo `ApplyManagedConfigBytes` over live one-shot `HelperRendezvous`.
//! - **P0-2**: `launch claude` & `launch chrome` with real child processes,
//!   post-launch `confirm_claude_desktop`, VPN failure ingestion, and Claude Code
//!   CLI `code-listen` / `code-status` / `code-start` over `proxy-panel.sock`.
//! - **P0-3**: `desktop-rollback` fail-closed on empty or corrupted slots and
//!   verified `previous -> pending (rollbackFrom)` + `confirm_claude_desktop` rotation.
//! - **P0-4**: `monitor-apply` resident-fingerprint manual-upgrade gate, timeout
//!   atomic rollback, live `console-ready` handoff commit + backup pruning +
//!   `ConsoleEvent::Replace`, and `santa-install` tamper rejection.

use cfc_gateway::clock::{Clock, VirtualClock};
use cfc_gateway::console::{ConsoleBackend, CONSOLE_PROTOCOL_VERSION};
use cfc_gateway::gate::{Direction, FencePhase, FencedWriteOutcome};
use cfc_gateway::mihomo::ProxyMode;
use cfc_gateway::privileged::{AppOpener, PrivilegedLauncher};
use cfc_gateway::service::{
    encode_helper_frame, read_helper_frame_async, write_helper_frame_async, GatewayService,
    HelperHeartbeat, HelperHello, HelperMihomoHeartbeat, HelperModeWire, HelperRpcResponse,
    ServiceConfig, HELPER_IPC_PROTOCOL, HELPER_SOCKET_NAME, RENDEZVOUS_DIR_PREFIX,
    TAG_APPLY_CONFIG, TAG_HEARTBEAT, TAG_HELLO, TAG_HELLO_ACK, TAG_RESPONSE, TAG_SHUTDOWN,
    TAG_VERIFY_BASELINE,
};
use cfc_gateway::setup::read_info_plist_strings;
use cfc_gateway::types::Event;
use cfc_gateway::updates::{
    confirm_claude_desktop, desktop_storage, inspect_desktop_slots, publish_claude_desktop,
    read_desktop_receipt, DesktopBundleVerifier, UpdateError, BUNDLED_RELEASE_SIGNERS,
    CHECKS_APP, CLAUDE_DESKTOP_BUNDLE_ID, GATEWAY_APP, MAIN_APP, SANTA_FILE,
};
use serde_json::{json, Value};
use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::oneshot;

// ---------------------------------------------------------------------------
// Test Helpers: Real `console-v2.sock` Client, Mock Privileged Launcher,
// Mock App Opener, Stub Desktop Verifier, ZIP Builders
// ---------------------------------------------------------------------------

struct TestConsoleClient {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
    session_id: String,
    next_id: u64,
    observed_events: Vec<Value>,
    read_timeout: Duration,
}

impl TestConsoleClient {
    async fn connect_and_hello(sock_path: &Path) -> Self {
        let stream = UnixStream::connect(sock_path)
            .await
            .expect("connect console-v2.sock");
        let (read_half, write_half) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(read_half),
            writer: write_half,
            session_id: String::new(),
            next_id: 1,
            observed_events: Vec::new(),
            read_timeout: Duration::from_secs(5),
        };
        let hello = json!({
            "v": CONSOLE_PROTOCOL_VERSION,
            "id": 1,
            "action": "hello",
            "console_version": "0.7.0",
            "capabilities": ["proxy_v1"]
        });
        client.write_json(&hello).await;
        loop {
            let v = client.read_json().await;
            if v.get("event").and_then(Value::as_str) == Some("attached") {
                client.session_id = v["session_id"]
                    .as_str()
                    .expect("session_id in attached")
                    .to_string();
                client.next_id = 2;
                break;
            }
            client.observed_events.push(v);
        }
        client
    }

    async fn write_json(&mut self, v: &Value) {
        let mut line = serde_json::to_vec(v).expect("serialize");
        line.push(b'\n');
        self.writer.write_all(&line).await.expect("write");
        self.writer.flush().await.expect("flush");
    }

    async fn read_json(&mut self) -> Value {
        let mut line = String::new();
        let n = tokio::time::timeout(self.read_timeout, self.reader.read_line(&mut line))
            .await
            .expect("console read timeout")
            .expect("console read error");
        assert!(n > 0, "console-v2.sock EOF");
        serde_json::from_str(&line).expect("parse console NDJSON")
    }

    async fn request(&mut self, mut payload: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let obj = payload.as_object_mut().expect("object payload");
        obj.insert("v".to_string(), json!(CONSOLE_PROTOCOL_VERSION));
        obj.insert("id".to_string(), json!(id));
        if !obj.contains_key("session_id") {
            obj.insert("session_id".to_string(), json!(self.session_id.clone()));
        }
        self.write_json(&payload).await;
        loop {
            let v = self.read_json().await;
            if v.get("event").and_then(Value::as_str) == Some("reply")
                && v.get("id").and_then(Value::as_u64) == Some(id)
            {
                return v;
            }
            self.observed_events.push(v);
        }
    }

    async fn wait_for_event(&mut self, event_name: &str, timeout: Duration) -> Option<Value> {
        if let Some(pos) = self
            .observed_events
            .iter()
            .position(|v| v.get("event").and_then(Value::as_str) == Some(event_name))
        {
            return Some(self.observed_events.remove(pos));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            let mut line = String::new();
            let rem = deadline - tokio::time::Instant::now();
            match tokio::time::timeout(rem, self.reader.read_line(&mut line)).await {
                Ok(Ok(n)) if n > 0 => {
                    if let Ok(v) = serde_json::from_str::<Value>(&line) {
                        if v.get("event").and_then(Value::as_str) == Some(event_name) {
                            return Some(v);
                        }
                        self.observed_events.push(v);
                    }
                }
                _ => break,
            }
        }
        None
    }
}

struct SpawnedChildrenGuard(Mutex<Vec<Child>>);

impl SpawnedChildrenGuard {
    fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    fn spawn_sleep(&self) -> u32 {
        let child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn /bin/sleep");
        let pid = child.id();
        self.0.lock().unwrap().push(child);
        pid
    }
}

impl Drop for SpawnedChildrenGuard {
    fn drop(&mut self) {
        let mut children = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for child in children.iter_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct MockPrivilegedLauncher {
    rendezvous_root: PathBuf,
    clock: Arc<VirtualClock>,
    calls: Mutex<Vec<Vec<String>>>,
    fail_prepare_with: Mutex<Option<String>>,
    prepare_delay: Mutex<Duration>,
    managed_apply: Arc<AtomicBool>,
    managed_pf_ok: AtomicBool,
    mismatched_core: AtomicBool,
    fail_launch_vpn: Mutex<Option<Value>>,
    children: SpawnedChildrenGuard,
    desktop_version: Mutex<Option<String>>,
    enable_santa_in_hb: AtomicBool,
    code_pid: u32,
}

impl MockPrivilegedLauncher {
    fn new(rendezvous_root: PathBuf, clock: Arc<VirtualClock>) -> Arc<Self> {
        Arc::new(Self {
            rendezvous_root,
            clock,
            calls: Mutex::new(Vec::new()),
            fail_prepare_with: Mutex::new(None),
            prepare_delay: Mutex::new(Duration::ZERO),
            managed_apply: Arc::new(AtomicBool::new(false)),
            managed_pf_ok: AtomicBool::new(true),
            mismatched_core: AtomicBool::new(false),
            fail_launch_vpn: Mutex::new(None),
            children: SpawnedChildrenGuard::new(),
            desktop_version: Mutex::new(Some("1.2.0".to_string())),
            enable_santa_in_hb: AtomicBool::new(false),
            code_pid: std::process::id(),
        })
    }

    fn recorded_calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

impl PrivilegedLauncher for MockPrivilegedLauncher {
    fn run_helper<'a>(
        &'a self,
        _helper_bin: &'a Path,
        args: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(args.clone());
            let subcmd = args.first().map(String::as_str).unwrap_or("");
            match subcmd {
                "prepare" => {
                    if let Some(err) = self.fail_prepare_with.lock().unwrap().clone() {
                        return Err(err);
                    }
                    let token = flag_value(&args, "--session-token")
                        .ok_or_else(|| "missing --session-token".to_string())?
                        .to_string();
                    let mode_str = flag_value(&args, "--mode").unwrap_or("external");
                    let wire_mode = if mode_str == "managed" {
                        HelperModeWire::Managed
                    } else {
                        HelperModeWire::External
                    };
                    let enable_santa = args.iter().any(|a| a == "--enable-santa")
                        || self.enable_santa_in_hb.load(Ordering::Acquire);
                    if enable_santa {
                        self.enable_santa_in_hb.store(true, Ordering::Release);
                    }

                    let sock_path = self
                        .rendezvous_root
                        .join(format!("{RENDEZVOUS_DIR_PREFIX}{token}"))
                        .join(HELPER_SOCKET_NAME);

                    let clock = Arc::clone(&self.clock);
                    let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();
                    let santa_hb = enable_santa;

                    // Wait cleanly until `HelloAck` finishes before returning prepare JSON,
                    // mirroring `cm-helper prepare`'s `--ready-fd` synchronization!
                    let delay = *self.prepare_delay.lock().unwrap();
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let managed_apply = Arc::clone(&self.managed_apply);
                    let managed_pf_ok = self.managed_pf_ok.load(Ordering::Acquire);
                    let mismatched_core = self.mismatched_core.load(Ordering::Acquire);
                    let mut stream = UnixStream::connect(&sock_path)
                        .await
                        .map_err(|e| format!("mock helper connect failed: {e}"))?;
                    let hello = HelperHello {
                        protocol: HELPER_IPC_PROTOCOL,
                        helper_pid: std::process::id(),
                        mode: wire_mode,
                        pf_baseline: ["a".repeat(64), "b".repeat(64)],
                        mihomo_sha256: if wire_mode == HelperModeWire::Managed {
                            Some("c".repeat(64))
                        } else {
                            None
                        },
                    };
                    let hf = encode_helper_frame(TAG_HELLO, &serde_json::to_vec(&hello).unwrap())
                        .map_err(|e| e.to_string())?;
                    write_helper_frame_async(&mut stream, &hf, Duration::from_secs(2))
                        .await
                        .map_err(|e| e.to_string())?;
                    let (ack_kind, _) =
                        read_helper_frame_async(&mut stream, Some(Duration::from_secs(2)))
                            .await
                            .map_err(|e| e.to_string())?;
                    if ack_kind != TAG_HELLO_ACK {
                        return Err(format!("expected HelloAck, got 0x{ack_kind:02x}"));
                    }

                    // Send first valid `0x03 Heartbeat` with strictly advancing monotonic timestamp.
                    clock.advance_ms(10);
                    let mut first_hb = HelperHeartbeat {
                        seq: 1,
                        checked_monotonic_ns: clock.now_ns(),
                        ok: true,
                        reason: None,
                        pf_ok: true,
                        process_count: 1,
                        recheck_ps: false,
                        santa: if santa_hb {
                            Some(json!({ "ok": true, "enabled": true, "detail": "Santa 规则已核验" }))
                        } else {
                            None
                        },
                        updates: None,
                        mihomo: None,
                    };
                    if wire_mode == HelperModeWire::Managed {
                        set_inactive(&mut first_hb);
                        first_hb.pf_ok = managed_pf_ok;
                    }
                    let hbf = encode_helper_frame(
                        TAG_HEARTBEAT,
                        &serde_json::to_vec(&first_hb).unwrap(),
                    )
                    .map_err(|e| e.to_string())?;
                    write_helper_frame_async(&mut stream, &hbf, Duration::from_secs(2))
                        .await
                        .map_err(|e| e.to_string())?;
                    let _ = ready_tx.send(Ok(()));

                    // Spawn persistent mock `cm-helper serve` loop.
                    tokio::spawn(async move {
                        let mut seq = 2u64;
                        let mut active_digest: Option<String> = None;
                        loop {
                            match read_helper_frame_async(&mut stream, Some(Duration::from_millis(200)))
                                .await
                            {
                                Ok((TAG_APPLY_CONFIG, payload)) => {
                                    managed_apply.store(true, Ordering::Release);
                                    let meta_len =
                                        u16::from_be_bytes([payload[0], payload[1]]) as usize;
                                    let meta: Value =
                                        serde_json::from_slice(&payload[2..2 + meta_len]).unwrap();
                                    let req_id = meta["request_id"].as_u64().unwrap();
                                    let digest =
                                        meta["expected_digest_v2"].as_str().unwrap().to_string();
                                    active_digest = Some(digest.clone());
                                    let resp = HelperRpcResponse {
                                        req_id,
                                        ok: true,
                                        data: Some(json!({
                                            "config_digest": digest,
                                            "route_epoch": "epoch-managed-1",
                                            "proxy_auth": {
                                                "username": "u0123456789abcdef0123456789abcdef",
                                                "password": "p0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                            },
                                            "mihomo_pid": if mismatched_core { 4243 } else { 4242 },
                                            "mihomo_birth_us": 123456789
                                        })),
                                        error_code: None,
                                        message: None,
                                    };
                                    let rf = encode_helper_frame(
                                        TAG_RESPONSE,
                                        &serde_json::to_vec(&resp).unwrap(),
                                    )
                                    .unwrap();
                                    if write_helper_frame_async(
                                        &mut stream,
                                        &rf,
                                        Duration::from_secs(2),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                    // Emit immediate managed heartbeat confirming Mihomo live!
                                    clock.advance_ms(10);
                                    let mhb = HelperHeartbeat {
                                        seq,
                                        checked_monotonic_ns: clock.now_ns(),
                                        ok: true,
                                        reason: None,
                                        pf_ok: true,
                                        process_count: 1,
                                        recheck_ps: false,
                                        santa: if santa_hb {
                                            Some(json!({ "ok": true, "enabled": true, "detail": "Santa 规则已核验" }))
                                        } else {
                                            None
                                        },
                                        updates: None,
                                        mihomo: Some(HelperMihomoHeartbeat {
                                            active: true,
                                            state: "running".to_string(),
                                            pid: Some(4242),
                                            birth_us: Some(123456789),
                                            listener_owned: true,
                                            config_digest: active_digest.clone(),
                                            route_epoch: Some("epoch-managed-1".to_string()),
                                            entry_group: Some("Claude".to_string()),
                                            active_chain: vec![
                                                "Claude".to_string(),
                                                "Tokyo-01".to_string(),
                                            ],
                                            tun_disabled: true,
                                            mode_global: true,
                                            restart_count: 0,
                                        }),
                                    };
                                    seq += 1;
                                    let frame = encode_helper_frame(
                                        TAG_HEARTBEAT,
                                        &serde_json::to_vec(&mhb).unwrap(),
                                    )
                                    .unwrap();
                                    if write_helper_frame_async(
                                        &mut stream,
                                        &frame,
                                        Duration::from_secs(2),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                                Ok((TAG_VERIFY_BASELINE, payload)) => {
                                    let req: Value = serde_json::from_slice(&payload).unwrap();
                                    let req_id = req["request_id"].as_u64().unwrap();
                                    let resp = HelperRpcResponse {
                                        req_id,
                                        ok: true,
                                        data: Some(json!({ "pf_ok": true })),
                                        error_code: None,
                                        message: None,
                                    };
                                    let rf = encode_helper_frame(
                                        TAG_RESPONSE,
                                        &serde_json::to_vec(&resp).unwrap(),
                                    )
                                    .unwrap();
                                    let _ = write_helper_frame_async(
                                        &mut stream,
                                        &rf,
                                        Duration::from_secs(2),
                                    )
                                    .await;
                                }
                                Ok((TAG_SHUTDOWN, payload)) => {
                                    let req: Value = serde_json::from_slice(&payload).unwrap();
                                    let req_id = req["req_id"].as_u64().unwrap();
                                    let resp = HelperRpcResponse {
                                        req_id,
                                        ok: true,
                                        data: Some(json!({ "stopped": true })),
                                        error_code: None,
                                        message: None,
                                    };
                                    let rf = encode_helper_frame(
                                        TAG_RESPONSE,
                                        &serde_json::to_vec(&resp).unwrap(),
                                    )
                                    .unwrap();
                                    let _ = write_helper_frame_async(
                                        &mut stream,
                                        &rf,
                                        Duration::from_secs(2),
                                    )
                                    .await;
                                    break;
                                }
                                Ok(_) => {}
                                Err(e) if e.to_string().contains("timed out") => {
                                    // Periodic keepalive heartbeat with strictly advancing clock.
                                    clock.advance_ms(50);
                                    let mut hb = HelperHeartbeat {
                                        seq,
                                        checked_monotonic_ns: clock.now_ns(),
                                        ok: true,
                                        reason: None,
                                        pf_ok: true,
                                        process_count: 1,
                                        recheck_ps: false,
                                        santa: if santa_hb {
                                            Some(json!({ "ok": true, "enabled": true, "detail": "Santa 规则已核验" }))
                                        } else {
                                            None
                                        },
                                        updates: None,
                                        mihomo: if wire_mode == HelperModeWire::Managed
                                            && active_digest.is_some()
                                        {
                                            Some(HelperMihomoHeartbeat {
                                                active: true,
                                                state: "running".to_string(),
                                                pid: Some(4242),
                                                birth_us: Some(123456789),
                                                listener_owned: true,
                                                config_digest: active_digest.clone(),
                                                route_epoch: Some("epoch-managed-1".to_string()),
                                                entry_group: Some("Claude".to_string()),
                                                active_chain: vec![
                                                    "Claude".to_string(),
                                                    "Tokyo-01".to_string(),
                                                ],
                                                tun_disabled: true,
                                                mode_global: true,
                                                restart_count: 0,
                                            })
                                        } else {
                                            None
                                        },
                                    };
                                    if wire_mode == HelperModeWire::Managed && active_digest.is_none() {
                                        set_inactive(&mut hb);
                                        hb.pf_ok = managed_pf_ok;
                                    }
                                    seq += 1;
                                    let frame = encode_helper_frame(
                                        TAG_HEARTBEAT,
                                        &serde_json::to_vec(&hb).unwrap(),
                                    )
                                    .unwrap();
                                    if write_helper_frame_async(
                                        &mut stream,
                                        &frame,
                                        Duration::from_secs(2),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    });

                    ready_rx
                        .await
                        .map_err(|_| "mock ready channel dropped".to_string())??;

                    let mut out = json!({
                        "ok": true,
                        "gid": 60501,
                        "mode": mode_str,
                        "helper_pid": std::process::id(),
                        "code_pid": self.code_pid,
                    });
                    if enable_santa {
                        out["santa"] =
                            json!({ "ok": true, "enabled": true, "detail": "Santa 规则已核验" });
                    }
                    Ok(out)
                }
                "launch" => {
                    if let Some(vpn_err) = self.fail_launch_vpn.lock().unwrap().clone() {
                        use std::os::unix::process::ExitStatusExt;
                        // Exercise the production parser including the failed osascript status.
                        let result = json!({
                            "ok": false, "code": "E_VPN_PREFLIGHT",
                            "error": "出口必检未通过，拒绝启动", "vpn": vpn_err
                        });
                        return cfc_gateway::privileged::parse_osascript_output(
                            std::process::ExitStatus::from_raw(1 << 8),
                            b"",
                            format!("0:157: execution error: {result} (1)\n").as_bytes(),
                        );
                    }
                    let target = flag_value(&args, "--target").unwrap_or("");
                    let pid = self.children.spawn_sleep();
                    let mut out = json!({
                        "ok": true,
                        "pid": pid,
                    });
                    if target == "claude" {
                        if let Some(ver) = self.desktop_version.lock().unwrap().clone() {
                            out["desktop_version"] = json!(ver);
                        }
                    }
                    Ok(out)
                }
                other => Err(format!("unexpected helper subcommand: {other}")),
            }
        })
    }
}

struct MockAppOpener {
    opened_apps: Mutex<Vec<PathBuf>>,
    opened_installers: Mutex<Vec<PathBuf>>,
}

impl MockAppOpener {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            opened_apps: Mutex::new(Vec::new()),
            opened_installers: Mutex::new(Vec::new()),
        })
    }
}

impl AppOpener for MockAppOpener {
    fn open_app_background(&self, path: &Path) -> Result<(), String> {
        self.opened_apps.lock().unwrap().push(path.to_path_buf());
        Ok(())
    }

    fn open_installer(&self, path: &Path) -> Result<(), String> {
        self.opened_installers
            .lock()
            .unwrap()
            .push(path.to_path_buf());
        Ok(())
    }
}

struct StubDesktopVerifier;

impl DesktopBundleVerifier for StubDesktopVerifier {
    fn verify_release(&self, folder: &Path, expected_version: &str) -> Result<(), UpdateError> {
        let info = read_info_plist_strings(&folder.join("Claude.app/Contents/Info.plist"))
            .map_err(|_| UpdateError::DesktopUpdate("missing Info.plist".to_string()))?;
        let actual = info
            .get("CFBundleShortVersionString")
            .cloned()
            .unwrap_or_default();
        if actual != expected_version {
            return Err(UpdateError::DesktopUpdate(format!(
                "version mismatch: {actual} != {expected_version}"
            )));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Minimal STORED ZIP Builder for Desktop & Monitor Release Fixtures
// ---------------------------------------------------------------------------

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn build_stored_zip(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, payload, posix_mode) in entries {
        let lfh_offset = out.len() as u32;
        let len = payload.len() as u32;
        let crc = crc32_ieee(payload);
        let ext_attr = posix_mode << 16;

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(payload);

        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&0x031Eu16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&ext_attr.to_le_bytes());
        cd.extend_from_slice(&lfh_offset.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    let count = entries.len() as u16;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_desktop_zip(ver: &str) -> Vec<u8> {
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{CLAUDE_DESKTOP_BUNDLE_ID}</string>
<key>CFBundleExecutable</key><string>Claude</string>
<key>CFBundleShortVersionString</key><string>{ver}</string>
</dict></plist>"#
    )
    .into_bytes();
    let bin = format!("claude-desktop-{ver}").into_bytes();
    build_stored_zip(&[
        ("Claude.app/", &[], 0o040_755),
        ("Claude.app/Contents/Info.plist", &plist, 0o100_644),
        ("Claude.app/Contents/MacOS/Claude", &bin, 0o100_755),
    ])
}

fn make_fake_helper_binary(dir: &Path) -> PathBuf {
    let p = dir.join("cm-helper");
    fs::write(&p, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn make_signed_tiny_arm64_macho(tmp: &Path) -> Vec<u8> {
    let out = tmp.join("tiny_arm64");
    let lipo = Command::new("/usr/bin/lipo")
        .args(["-thin", "arm64e", "/usr/bin/true", "-output", out.to_str().unwrap()])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("lipo");
    assert!(lipo.status.success(), "lipo failed");
    let cs = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", out.to_str().unwrap()])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("codesign");
    assert!(cs.status.success(), "codesign failed");
    fs::read(&out).unwrap()
}

fn make_monitor_plist(id: &str, exe: &str, ver: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{id}</string>
<key>CFBundleExecutable</key><string>{exe}</string>
<key>CFBundleShortVersionString</key><string>{ver}</string>
<key>CFBundleVersion</key><string>{ver}</string>
</dict></plist>"#
    )
    .into_bytes()
}

const MONITOR_APPS: [(&str, &str, &str); 3] = [
    (MAIN_APP, "local.clashforclaude.app", "ClashForClaude"),
    (CHECKS_APP, "local.clashforclaude.checks", "ClashForClaudeChecks"),
    (GATEWAY_APP, "local.clashforclaude.claude-entry", "ClaudeGateway"),
];

fn populate_monitor_apps(dir: &Path, ver: &str, macho: &[u8], signers: &[u8]) {
    for (app, id, exe) in MONITOR_APPS {
        let c = dir.join(app).join("Contents");
        fs::create_dir_all(c.join("MacOS")).unwrap();
        fs::write(c.join("Info.plist"), make_monitor_plist(id, exe, ver)).unwrap();
        let exe_p = c.join("MacOS").join(exe);
        fs::write(&exe_p, macho).unwrap();
        fs::set_permissions(&exe_p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let main_c = dir.join(MAIN_APP).join("Contents");
    fs::create_dir_all(main_c.join("Frameworks")).unwrap();
    fs::create_dir_all(main_c.join("Resources")).unwrap();
    for rel in [
        "MacOS/cfc-gateway",
        "MacOS/cfc-checks",
        "MacOS/cm-helper",
        "MacOS/cfc-cli",
        "Frameworks/CMStatus.dylib",
    ] {
        let p = main_c.join(rel);
        fs::write(&p, macho).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(main_c.join("Resources/release_signers"), signers).unwrap();
    fs::write(main_c.join("Resources/Claude Code.command"), b"#!/bin/sh\n").unwrap();
}

fn build_monitor_zip(ver: &str, macho: &[u8], signers: &[u8], ui_note: &[u8]) -> Vec<u8> {
    let prefix = format!("Clash-Monitor-{ver}-macOS-arm64");
    let mut owned: Vec<(String, Vec<u8>, u32)> = Vec::new();
    for (app, id, exe) in MONITOR_APPS {
        owned.push((
            format!("{prefix}/{app}/Contents/Info.plist"),
            make_monitor_plist(id, exe, ver),
            0o100_644,
        ));
        owned.push((
            format!("{prefix}/{app}/Contents/MacOS/{exe}"),
            macho.to_vec(),
            0o100_755,
        ));
    }
    for rel in [
        "MacOS/cfc-gateway",
        "MacOS/cfc-checks",
        "MacOS/cm-helper",
        "MacOS/cfc-cli",
        "Frameworks/CMStatus.dylib",
    ] {
        owned.push((
            format!("{prefix}/{MAIN_APP}/Contents/{rel}"),
            macho.to_vec(),
            0o100_755,
        ));
    }
    owned.push((
        format!("{prefix}/{MAIN_APP}/Contents/Resources/release_signers"),
        signers.to_vec(),
        0o100_644,
    ));
    owned.push((
        format!("{prefix}/{MAIN_APP}/Contents/Resources/Claude Code.command"),
        b"#!/bin/sh\n".to_vec(),
        0o100_644,
    ));
    owned.push((
        format!("{prefix}/{MAIN_APP}/Contents/Resources/ui.txt"),
        ui_note.to_vec(),
        0o100_644,
    ));
    let refs: Vec<(&str, &[u8], u32)> = owned
        .iter()
        .map(|(k, v, m)| (k.as_str(), v.as_slice(), *m))
        .collect();
    build_stored_zip(&refs)
}

fn admit_gate_external(service: &GatewayService) {
    let backend = service.backend();
    backend.step_policy_event(Event::TunUpdate {
        ok: true,
        device: "utun5".to_string(),
        reason: "TUN 已启用 · utun5".to_string(),
        managed_epoch: None,
    });
    let gen = backend.current_generation();
    backend.step_policy_event(Event::VpnReport {
        ok: true,
        retryable: false,
        exit_unavailable: false,
        transport_failure: false,
        device: Some("utun5".to_string()),
        route_key: Some("default".to_string()),
        managed_epoch: None,
        generation: Some(gen),
        exit_ip: Some("198.51.100.77".to_string()),
        exit_country: Some("JP".to_string()),
        reason: "VPN 必检通过".to_string(),
    });
    for _ in 0..2 {
        backend.step_policy_event(Event::ProxyProbeStart {
            generation: Some(gen),
            route_key: Some("default".to_string()),
            retry: false,
        });
        backend.step_policy_event(Event::ProxyProbeResult {
            ok: true,
            generation: Some(gen),
            route_key: Some("default".to_string()),
            error_kind: None,
            timed_out: false,
            http_status: Some(200),
            elapsed_ms: Some(25),
            is_retry: false,
            cycle_timed_out: false,
            detail: None,
        });
    }
    assert_eq!(service.gate().phase(), FencePhase::Permitted);
}

// ---------------------------------------------------------------------------
// P0-1: Authorize, Auto-Authorize, Santa, Cancel & Built-in Mihomo Wiring
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_p0_1_authorize_auto_authorize_santa_and_builtin_mode() {
    let tmp = tempfile::Builder::new()
        .prefix("cm-p01-")
        .tempdir_in("/private/tmp")
        .expect("tempdir in /private/tmp");
    let clock = Arc::new(VirtualClock::from_secs(5_000));
    let mut cfg = ServiceConfig::for_tests(tmp.path())
        .expect("for_tests")
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let fake_helper = make_fake_helper_binary(tmp.path());
    let launcher = MockPrivilegedLauncher::new(cfg.rendezvous_root.clone(), Arc::clone(&clock));
    cfg.helper_binary = Some(fake_helper.clone());
    cfg.privileged_launcher = Arc::clone(&launcher) as Arc<dyn PrivilegedLauncher>;

    let service = GatewayService::start(cfg.clone()).await.expect("start");
    let mut console = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

    // 1. Fresh `auto-authorize` invokes `cm-helper prepare`, completes live one-shot
    //    rendezvous + first `0x03 Heartbeat`, pins `code_pid`, and returns ok=true + authorized=true!
    let r1 = console.request(json!({ "action": "auto-authorize" })).await;
    assert_eq!(r1["ok"], true, "auto-authorize must succeed: {r1}");
    assert_eq!(r1["data"]["authorized"], true);
    let calls = launcher.recorded_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0][0], "prepare");
    assert_eq!(flag_value(&calls[0], "--mode"), Some("external"));
    assert_eq!(
        flag_value(&calls[0], "--port"),
        Some(service.app_port().to_string().as_str())
    );
    assert_eq!(
        flag_value(&calls[0], "--blocked-port"),
        Some(service.blocked_port().to_string().as_str())
    );
    assert!(service.backend().status_snapshot().await.firewall);

    // 2. Second `auto-authorize` reuses fresh audit WITHOUT calling launcher again!
    let r2 = console.request(json!({ "action": "auto-authorize" })).await;
    assert_eq!(r2["ok"], true, "{r2}");
    assert_eq!(r2["data"]["authorized"], true);
    assert_eq!(
        launcher.recorded_calls().len(),
        1,
        "repeat auto-authorize must not re-prompt administrator"
    );

    // 3. `santa` action ALWAYS invokes `prepare --enable-santa` even when already connected!
    let rsanta = console.request(json!({ "action": "santa" })).await;
    assert_eq!(rsanta["ok"], true, "santa authorize must succeed: {rsanta}");
    let calls_after_santa = launcher.recorded_calls();
    assert_eq!(calls_after_santa.len(), 2);
    assert!(calls_after_santa[1].iter().any(|a| a == "--enable-santa"));
    let snap = service.backend().status_snapshot().await;
    assert_eq!(snap.santa["ok"], true);
    assert_eq!(snap.santa["enabled"], true);

    // 4. Built-in mode: switching without imported config is rejected (`E_NO_BUILTIN_CONFIG`),
    //    and once imported, switching + `authorize` starts managed helper & pushes `0x10 ApplyManagedConfigBytes`!
    let gen0 = service.backend().current_generation();
    let bad_mode = console
        .request(json!({
            "action": "proxy.set_mode",
            "expected_generation": gen0,
            "mode": "builtin_app_only",
            "acknowledge_experimental": true
        }))
        .await;
    assert_eq!(bad_mode["ok"], false);
    assert_eq!(bad_mode["code"], "E_NO_BUILTIN_CONFIG");

    // Import valid local VLESS YAML -> preview -> commit -> switch mode -> authorize!
    let yaml = r#"
proxies:
  - name: Tokyo-01
    type: vless
    server: 198.51.100.20
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: edge.example.com
    udp: false
proxy-groups:
  - name: Claude
    type: select
    proxies:
      - Tokyo-01
"#;
    let prev = console
        .request(json!({
            "action": "proxy.import_preview",
            "source_kind": "local_yaml",
            "content": yaml
        }))
        .await;
    assert_eq!(prev["ok"], true, "{prev}");
    let commit = console
        .request(json!({
            "action": "proxy.import_commit",
            "expected_generation": service.backend().current_generation(),
            "preview_token": prev["data"]["preview_token"],
            "expected_digest": prev["data"]["config_digest_v2"]
        }))
        .await;
    assert_eq!(commit["ok"], true, "{commit}");

    let set_builtin = console
        .request(json!({
            "action": "proxy.set_mode",
            "expected_generation": service.backend().current_generation(),
            "mode": "builtin_app_only",
            "acknowledge_experimental": true
        }))
        .await;
    assert_eq!(set_builtin["ok"], true, "{set_builtin}");
    assert_eq!(service.backend().current_mode(), ProxyMode::BuiltinAppOnly);

    launcher.managed_pf_ok.store(false, Ordering::Release);
    let bad_pf = console.request(json!({ "action": "authorize" })).await;
    assert_eq!(bad_pf["ok"], false);
    assert!(!launcher.managed_apply.load(Ordering::Acquire));
    assert_eq!(service.gate().phase(), FencePhase::Blocked);

    // Even a valid config and a positive heartbeat must agree about the core PID.
    launcher.managed_pf_ok.store(true, Ordering::Release);
    launcher.mismatched_core.store(true, Ordering::Release);
    let wrong_pid = console.request(json!({ "action": "authorize" })).await;
    assert_eq!(wrong_pid["ok"], false, "{wrong_pid}");
    assert!(launcher.managed_apply.swap(false, Ordering::AcqRel));
    assert_eq!(service.gate().phase(), FencePhase::Blocked);
    assert!(!service.backend().status_snapshot().await.firewall);

    launcher.mismatched_core.store(false, Ordering::Release);
    let auth_managed = console.request(json!({ "action": "authorize" })).await;
    assert!(launcher.managed_apply.load(Ordering::Acquire), "cold start never delivered configuration: {auth_managed}");
    // A healthy core alone cannot grant access without the VPN and proxy checks.
    assert_eq!(service.gate().phase(), FencePhase::Blocked);
    assert_eq!(auth_managed["ok"], true, "managed authorize failed: {auth_managed}");
    let calls_managed = launcher.recorded_calls();
    assert_eq!(flag_value(calls_managed.last().unwrap(), "--mode"), Some("managed"));

    // Wait briefly for the managed Mihomo heartbeat emitted right after 0x10 ApplyManagedConfigBytes.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if service.backend().status_snapshot().await.proxy.controller_ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        service.backend().status_snapshot().await.proxy.controller_ok,
        "managed authorize must push ApplyManagedConfigBytes and receive live Mihomo heartbeat"
    );

    drop(console);
    service.shutdown().await.expect("shutdown");

    // 5. Cancelled admin prompt fails closed immediately and leaves zero stale rendezvous dirs!
    let tmp2 = tempfile::Builder::new()
        .prefix("cm-p01-cancel-")
        .tempdir_in("/private/tmp")
        .expect("tempdir2");
    let clock2 = Arc::new(VirtualClock::from_secs(6_000));
    let mut cfg2 = ServiceConfig::for_tests(tmp2.path())
        .expect("for_tests2")
        .with_clock(Arc::clone(&clock2) as Arc<dyn Clock>);
    let launcher2 = MockPrivilegedLauncher::new(cfg2.rendezvous_root.clone(), Arc::clone(&clock2));
    *launcher2.fail_prepare_with.lock().unwrap() = Some("User canceled. (-128)".to_string());
    cfg2.helper_binary = Some(make_fake_helper_binary(tmp2.path()));
    cfg2.privileged_launcher = Arc::clone(&launcher2) as Arc<dyn PrivilegedLauncher>;

    let service2 = GatewayService::start(cfg2.clone()).await.expect("start2");
    let mut console2 = TestConsoleClient::connect_and_hello(service2.console_socket_path()).await;
    let cancel_res = console2.request(json!({ "action": "auto-authorize" })).await;
    assert_eq!(cancel_res["ok"], false, "cancelled prompt must fail closed");
    assert_eq!(service2.gate().phase(), FencePhase::Blocked);
    let leftover: Vec<_> = fs::read_dir(&cfg2.rendezvous_root)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        leftover.is_empty(),
        "rendezvous directory must be cleaned immediately on cancelled prompt"
    );
    drop(console2);
    service2.shutdown().await.expect("shutdown2");
}

// ---------------------------------------------------------------------------
// P0-2: Protected Launch (Claude & Chrome), Confirm Desktop, and Code Channel
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_p0_2_launch_claude_chrome_confirm_desktop_and_code_channel() {
    let tmp = tempfile::Builder::new()
        .prefix("cm-p02-")
        .tempdir_in("/private/tmp")
        .expect("tempdir");
    let clock = Arc::new(VirtualClock::from_secs(7_000));
    let mut cfg = ServiceConfig::for_tests(tmp.path())
        .expect("for_tests")
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let launcher = MockPrivilegedLauncher::new(cfg.rendezvous_root.clone(), Arc::clone(&clock));
    launcher.enable_santa_in_hb.store(true, Ordering::Release);
    cfg.helper_binary = Some(make_fake_helper_binary(tmp.path()));
    cfg.privileged_launcher = Arc::clone(&launcher) as Arc<dyn PrivilegedLauncher>;
    cfg.desktop_verifier = Arc::new(StubDesktopVerifier);

    // Seed DesktopUpdates: current=1.1.0, pending=1.2.0 so launching Claude 1.2.0
    // triggers automatic post-launch `confirm_claude_desktop`!
    fs::create_dir_all(&cfg.support_dir).unwrap();
    fs::set_permissions(&cfg.support_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let desktop_root = desktop_storage(&cfg.support_dir).expect("desktop_storage");
    let verifier = StubDesktopVerifier;
    for (ver, zip) in [("1.1.0", build_desktop_zip("1.1.0")), ("1.2.0", build_desktop_zip("1.2.0"))]
    {
        let st = tempfile::Builder::new()
            .prefix("stage-")
            .tempdir_in(&desktop_root)
            .unwrap();
        fs::write(st.path().join("Claude.zip"), zip).unwrap();
        publish_claude_desktop(&desktop_root, st.path(), ver, &verifier).unwrap();
    }
    assert_eq!(
        read_desktop_receipt(&desktop_root, "pending", false)
            .unwrap()
            .unwrap()
            .version,
        "1.2.0"
    );

    let service = GatewayService::start(cfg.clone()).await.expect("start");
    let mut console = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

    // 1. Launching while Gate is Blocked MUST fail closed without calling helper.
    let blocked_launch = console
        .request(json!({ "action": "launch", "target": "claude" }))
        .await;
    assert_eq!(blocked_launch["ok"], false);
    assert_eq!(blocked_launch["code"], "E_UNAUTHORIZED");
    assert!(launcher.recorded_calls().is_empty());

    // 2. Authorize with Santa + admit Gate -> Gate becomes Permitted.
    let auth = console.request(json!({ "action": "santa" })).await;
    assert_eq!(auth["ok"], true, "{auth}");
    admit_gate_external(&service);

    // 3. Launch Claude -> calls `cm-helper launch --target claude`, spawns live child,
    //    returns ok=true + real pid + desktop_version="1.2.0", and status reflects live child!
    let lc = console
        .request(json!({ "action": "launch", "target": "claude" }))
        .await;
    assert_eq!(lc["ok"], true, "launch claude failed: {lc}");
    let claude_pid = lc["data"]["data"]["pid"].as_u64().unwrap() as u32;
    assert!(claude_pid > 1);
    assert_eq!(lc["data"]["data"]["desktop_version"], "1.2.0");
    let snap_c = service.backend().status_snapshot().await;
    assert!(snap_c.claude, "status.claude must be true");
    assert_eq!(snap_c.claude_pid, claude_pid);

    // 4. Post-launch `confirm_desktop` automatically rotates pending 1.2.0 -> current,
    //    moves 1.1.0 -> previous, and cleans up `pending`!
    let conf_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while desktop_root.join("pending").exists() && tokio::time::Instant::now() < conf_deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !desktop_root.join("pending").exists(),
        "confirm_desktop must promote pending and clean up pending dir"
    );
    assert_eq!(
        read_desktop_receipt(&desktop_root, "current", false)
            .unwrap()
            .unwrap()
            .version,
        "1.2.0"
    );
    assert_eq!(
        read_desktop_receipt(&desktop_root, "previous", false)
            .unwrap()
            .unwrap()
            .version,
        "1.1.0"
    );

    // 5. Repeat `launch claude` while alive returns ok=true WITHOUT re-invoking helper!
    let calls_before_repeat = launcher.recorded_calls().len();
    let repeat_lc = console
        .request(json!({ "action": "launch", "target": "claude" }))
        .await;
    assert_eq!(repeat_lc["ok"], true, "{repeat_lc}");
    assert_eq!(launcher.recorded_calls().len(), calls_before_repeat);

    // 6. Launch Chrome -> invokes `cm-helper launch --target chrome`, returns real pid!
    let lch = console
        .request(json!({ "action": "launch", "target": "chrome" }))
        .await;
    assert_eq!(lch["ok"], true, "launch chrome failed: {lch}");
    let chrome_pid = lch["data"]["data"]["pid"].as_u64().unwrap() as u32;
    assert!(chrome_pid > 1 && chrome_pid != claude_pid);
    let snap_ch = service.backend().status_snapshot().await;
    assert!(snap_ch.chrome, "status.chrome must be true");
    assert_eq!(snap_ch.chrome_pid, chrome_pid);

    // 7. Full Claude Code CLI `proxy-panel.sock` chain: code-listen -> code-status -> code-start!
    let panel_sock = service.panel_socket_path().to_path_buf();
    let mut listener_stream = UnixStream::connect(&panel_sock).await.expect("code-listen");
    listener_stream.write_all(b"code-listen\n").await.unwrap();
    // Give registration a brief tick.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut status_stream = UnixStream::connect(&panel_sock).await.expect("code-status");
    status_stream.write_all(b"code-status\n").await.unwrap();
    let mut line = String::new();
    BufReader::new(status_stream).read_line(&mut line).await.unwrap();
    let code_status: Value = serde_json::from_str(&line).expect("code-status json");
    assert_eq!(code_status["ok"], true, "code-status must be ready: {code_status}");
    assert_eq!(code_status["pid"], std::process::id());
    assert_eq!(code_status["port"], service.app_port());

    let mut session_stream = UnixStream::connect(&panel_sock).await.expect("code-start");
    session_stream
        .write_all(format!("code-start {}\n", std::process::id()).as_bytes())
        .await
        .unwrap();
    let (s_read, _s_write) = session_stream.into_split();
    let mut s_reader = BufReader::new(s_read);
    let mut start_line = String::new();
    s_reader.read_line(&mut start_line).await.unwrap();
    let start_resp: Value = serde_json::from_str(&start_line).expect("code-start json");
    assert_eq!(start_resp["ok"], true, "code-start failed: {start_resp}");
    assert_eq!(service.backend().status_snapshot().await.code_sessions, 1);
    drop(s_reader);
    drop(_s_write);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(service.backend().status_snapshot().await.code_sessions, 0);
    drop(listener_stream);

    // A transient exit lookup with four valid checks preserves a current lease.
    // Keep one real loopback stream for the transient and definitive failures.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let original = service.gate().snapshot_fence();
    *launcher.fail_launch_vpn.lock().unwrap() = Some(json!({
        "backend": "rust", "device": "utun5", "ok": false, "retryable": true,
        "checks": [
            {"key":"tun","ok":true}, {"key":"dns","ok":true},
            {"key":"api_route","ok":true}, {"key":"proxy","ok":true},
            {"key":"exit","ok":false}
        ],
        "exit": {"ok":false,"state":"unavailable"},
        "reason":"出口查询暂时超时"
    }));
    let transient = console.request(json!({"action":"launch","target":"chromium"})).await;
    assert_eq!(transient["ok"], false);
    let preserved = service.gate().snapshot_fence();
    assert_eq!(preserved.generation, original.generation);
    assert_eq!(preserved.valid_until_ns, original.valid_until_ns);
    client.writable().await.unwrap();
    assert!(matches!(
        service.gate().fenced_try_write(original.generation, Direction::Upload, &client, b"a"),
        FencedWriteOutcome::Written(1)
    ));
    assert_eq!(server.read_u8().await.unwrap(), b'a');

    // The next result explicitly identifies an unsafe exit and must revoke both directions.
    *launcher.fail_launch_vpn.lock().unwrap() = Some(json!({
        "ok": false,
        "checks": [],
        "exit": {},
        "reason": "出口落在受限区域"
    }));
    assert_eq!(service.gate().phase(), FencePhase::Permitted);
    let permitted_generation = service.gate().generation();
    let fail_chromium = console
        .request(json!({ "action": "launch", "target": "chromium" }))
        .await;
    assert_eq!(fail_chromium["error"], "出口必检未通过，拒绝启动");
    assert_eq!(fail_chromium["ok"], false);
    assert_eq!(service.gate().phase(), FencePhase::Blocked);
    assert_ne!(service.gate().generation(), permitted_generation);
    assert!(service.gate().snapshot_fence().last_reason.contains("出口落在受限区域"));
    for direction in [Direction::Upload, Direction::Download] {
        assert!(matches!(
            service.gate().fenced_try_write(original.generation, direction, &client, b"b"),
            FencedWriteOutcome::Revoked
        ));
    }
    assert_eq!(server.try_read(&mut [0; 1]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);

    drop(console);
    service.shutdown().await.expect("shutdown");
}

// ---------------------------------------------------------------------------
// P0-3: Claude Desktop Rollback (Fail-Closed Empty/Corrupt + Real Rotation)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_p0_3_desktop_rollback_fail_closed_and_real_slots() {
    let tmp = TempDir::new().expect("tempdir");
    let mut cfg = ServiceConfig::for_tests(tmp.path()).expect("for_tests");
    cfg.desktop_verifier = Arc::new(StubDesktopVerifier);

    let service = GatewayService::start(cfg.clone()).await.expect("start");
    let mut console = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

    // 1. Empty DesktopUpdates MUST return ok=false (reproduces independent review P0-3!).
    let empty_rb = console
        .request(json!({ "action": "desktop-rollback" }))
        .await;
    assert_eq!(
        empty_rb["ok"], false,
        "empty desktop-rollback MUST fail closed, not return fake ok=true: {empty_rb}"
    );
    assert_eq!(
        service.backend().status_snapshot().await.desktop_update["phase"],
        "failed"
    );

    // 2. Seed real current=1.2.0 and previous=1.1.0.
    let root = desktop_storage(&cfg.support_dir).unwrap();
    let verifier = StubDesktopVerifier;
    let st1 = tempfile::Builder::new().prefix("s1-").tempdir_in(&root).unwrap();
    fs::write(st1.path().join("Claude.zip"), build_desktop_zip("1.1.0")).unwrap();
    publish_claude_desktop(&root, st1.path(), "1.1.0", &verifier).unwrap();

    let st2 = tempfile::Builder::new().prefix("s2-").tempdir_in(&root).unwrap();
    fs::write(st2.path().join("Claude.zip"), build_desktop_zip("1.2.0")).unwrap();
    publish_claude_desktop(&root, st2.path(), "1.2.0", &verifier).unwrap();
    assert!(confirm_claude_desktop(&cfg.support_dir, "1.2.0").unwrap());

    // 3. Corrupt previous/Claude.zip -> desktop-rollback MUST fail closed!
    let prev_zip = root.join("previous/Claude.zip");
    let saved = fs::read(&prev_zip).unwrap();
    fs::write(&prev_zip, b"corrupt-bytes").unwrap();
    let corrupt_rb = console
        .request(json!({ "action": "desktop-rollback" }))
        .await;
    assert_eq!(corrupt_rb["ok"], false, "corrupt previous must fail closed");
    fs::write(&prev_zip, &saved).unwrap();

    // 4. Valid rollback -> returns ok=true, queues pending with rollbackFrom == current.sha256!
    let ok_rb = console
        .request(json!({ "action": "desktop-rollback" }))
        .await;
    assert_eq!(ok_rb["ok"], true, "valid rollback failed: {ok_rb}");
    assert_eq!(ok_rb["data"]["data"]["phase"], "prepared");
    assert_eq!(ok_rb["data"]["data"]["cached"], "1.1.0");
    assert_eq!(ok_rb["data"]["data"]["rollback_pending"], true);

    let cur = read_desktop_receipt(&root, "current", false).unwrap().unwrap();
    let pend = read_desktop_receipt(&root, "pending", false).unwrap().unwrap();
    assert_eq!(pend.version, "1.1.0");
    assert_eq!(pend.rollback_from.as_deref(), Some(cur.sha256.as_str()));

    // 5. Confirming launched 1.1.0 completes rollback rotation & cleans pending.
    assert!(confirm_claude_desktop(&cfg.support_dir, "1.1.0").unwrap());
    let summary = inspect_desktop_slots(&cfg.support_dir, None).unwrap();
    assert_eq!(summary.original.as_deref(), Some("1.1.0"));
    assert_eq!(summary.previous.as_deref(), Some("1.2.0"));
    assert_eq!(summary.cached, None);

    drop(console);
    service.shutdown().await.expect("shutdown");
}

// ---------------------------------------------------------------------------
// P0-4: Monitor Handoff (Manual Gate, Timeout Rollback, ConsoleReady Commit)
//       & Santa Install Tamper Rejection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_p0_4_monitor_handoff_console_ready_rollback_and_santa_install() {
    let tmp = tempfile::Builder::new()
        .prefix("cm-p04-")
        .tempdir_in("/private/tmp")
        .expect("tempdir");
    let macho = make_signed_tiny_arm64_macho(tmp.path());
    let apps_dir = tmp.path().join("Applications");
    fs::create_dir_all(&apps_dir).unwrap();
    populate_monitor_apps(&apps_dir, "0.7.0", &macho, BUNDLED_RELEASE_SIGNERS);

    let mut cfg = ServiceConfig::for_tests(tmp.path()).expect("for_tests");
    let opener = MockAppOpener::new();
    cfg.app_opener = Arc::clone(&opener) as Arc<dyn AppOpener>;
    cfg.apps_dir_override = Some(apps_dir.clone());
    cfg.handoff_confirm_timeout_ms = 350;

    let service = GatewayService::start(cfg.clone()).await.expect("start");
    let mut console1 = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;

    let updates_dir = cfg.support_dir.join("Updates");
    fs::create_dir_all(&updates_dir).unwrap();

    // 1. Incompatible resident_fingerprint change -> `manual_required`, live 0.7.0 untouched!
    let incompat_zip = build_monitor_zip("0.7.1", &macho, b"different-signers", b"ui-v2");
    fs::write(updates_dir.join("staged-release.zip"), &incompat_zip).unwrap();
    fs::write(updates_dir.join("staged-version.txt"), "0.7.1").unwrap();
    let res_manual = console1.request(json!({ "action": "monitor-apply" })).await;
    assert_eq!(res_manual["ok"], true, "{res_manual}");
    assert_eq!(res_manual["data"]["data"]["phase"], "manual_required");
    assert!(opener.opened_apps.lock().unwrap().is_empty());
    assert_eq!(
        read_info_plist_strings(&apps_dir.join(MAIN_APP).join("Contents/Info.plist"))
            .unwrap()
            .get("CFBundleShortVersionString")
            .map(String::as_str),
        Some("0.7.0")
    );

    // 2. Compatible upgrade WITHOUT `console-ready` -> times out & rolls back to 0.7.0!
    let compat_zip = build_monitor_zip("0.7.1", &macho, BUNDLED_RELEASE_SIGNERS, b"ui-071");
    fs::write(updates_dir.join("staged-release.zip"), &compat_zip).unwrap();
    fs::write(updates_dir.join("staged-version.txt"), "0.7.1").unwrap();
    let res_to = console1.request(json!({ "action": "monitor-apply" })).await;
    assert_eq!(res_to["ok"], true, "{res_to}");
    assert_eq!(res_to["data"]["data"]["phase"], "activating");
    assert_eq!(opener.opened_apps.lock().unwrap().len(), 1);

    // Wait past handoff_confirm_timeout_ms for automatic rollback.
    let rb_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < rb_deadline {
        if service.backend().status_snapshot().await.monitor_update["phase"] == "failed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(
        service.backend().status_snapshot().await.monitor_update["phase"],
        "failed"
    );
    assert_eq!(
        read_info_plist_strings(&apps_dir.join(MAIN_APP).join("Contents/Info.plist"))
            .unwrap()
            .get("CFBundleShortVersionString")
            .map(String::as_str),
        Some("0.7.0"),
        "apps_dir must roll back atomically to 0.7.0 on ConsoleReady timeout"
    );

    // 3. Compatible upgrade WITH Console 2 sending `auto-authorize` + `console-ready` ->
    //    commits backup, prunes redundant 0.6.9 backups, emits `replace` event, leaves 0.7.1!
    let backups_dir = cfg.support_dir.join("backups");
    fs::create_dir_all(&backups_dir).unwrap();
    fs::set_permissions(&backups_dir, fs::Permissions::from_mode(0o700)).unwrap();
    for old in ["20250101-000001-install", "20250102-000001-install"] {
        let bdir = backups_dir.join(old);
        fs::create_dir_all(&bdir).unwrap();
        populate_monitor_apps(&bdir, "0.6.9", &macho, BUNDLED_RELEASE_SIGNERS);
    }

    let res_ok = console1.request(json!({ "action": "monitor-apply" })).await;
    assert_eq!(res_ok["ok"], true, "{res_ok}");
    assert_eq!(res_ok["data"]["data"]["phase"], "activating");

    // Replacement console connects to the same gateway!
    let mut console2 = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;
    // `auto-authorize` during handoff MUST succeed immediately without invoking admin launcher!
    let c2_auth = console2.request(json!({ "action": "auto-authorize" })).await;
    assert_eq!(c2_auth["ok"], true, "{c2_auth}");
    assert_eq!(c2_auth["data"]["authorized"], true);

    // Replacement console sends `console-ready` -> commits swap + emits `replace`!
    let c2_ready = console2
        .request(json!({ "action": "console-ready", "target": "0.7.1" }))
        .await;
    assert_eq!(c2_ready["ok"], true, "{c2_ready}");
    assert_eq!(c2_ready["data"]["data"]["confirmed"], true);

    let replace_evt = console1
        .wait_for_event("replace", Duration::from_secs(2))
        .await
        .expect("Console 1 must receive ConsoleEvent::Replace");
    assert_eq!(replace_evt["version"], "0.7.1");
    assert_eq!(
        service.backend().status_snapshot().await.monitor_update["phase"],
        "applied"
    );
    assert_eq!(
        read_info_plist_strings(&apps_dir.join(MAIN_APP).join("Contents/Info.plist"))
            .unwrap()
            .get("CFBundleShortVersionString")
            .map(String::as_str),
        Some("0.7.1")
    );
    // Both redundant 0.6.9 backups must have been pruned, leaving only the new 0.7.0 backup!
    let remaining_backups: Vec<_> = fs::read_dir(&backups_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with("-install"))
        .collect();
    assert_eq!(
        remaining_backups.len(),
        1,
        "only the newest displaced 0.7.0 backup should remain after prune"
    );

    // 4. `santa-install` rejects tampered local Santa pkg BEFORE opening installer!
    fs::write(cfg.support_dir.join(SANTA_FILE), b"tampered-pkg-bytes").unwrap();
    let bad_santa = console2
        .request(json!({ "action": "santa-install" }))
        .await;
    assert_eq!(
        bad_santa["ok"], false,
        "tampered Santa pkg must be rejected"
    );
    assert!(
        opener.opened_installers.lock().unwrap().is_empty(),
        "tampered Santa pkg must never be opened"
    );

    drop(console2);
    drop(console1);
    service.shutdown().await.expect("shutdown");
}

// A fresh managed helper cannot report a healthy proxy before it receives 0x10.
fn set_inactive(hb: &mut HelperHeartbeat) {
    hb.ok = false;
    hb.reason = Some("内置 Mihomo 当前未运行 (state=stopped)".into());
    hb.mihomo = Some(HelperMihomoHeartbeat {
        active: false,
        state: "stopped".into(),
        pid: None,
        birth_us: None,
        listener_owned: false,
        config_digest: None,
        route_epoch: None,
        entry_group: None,
        active_chain: vec![],
        tun_disabled: true,
        mode_global: true,
        restart_count: 0,
    });
}

#[tokio::test]
async fn delayed_admin_prompt_outlives_old_15s_rendezvous_without_granting_network() {
    let tmp = tempfile::Builder::new().prefix("cm-slow-").tempdir_in("/private/tmp").unwrap();
    let clock = Arc::new(VirtualClock::from_secs(5000));
    let mut cfg = ServiceConfig::for_tests(tmp.path()).unwrap()
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    cfg.verify_isolation = true;
    cfg.helper_prepare_timeout_ms = 15_000;
    cfg.helper_binary = Some(make_fake_helper_binary(tmp.path()));
    let launcher = MockPrivilegedLauncher::new(cfg.rendezvous_root.clone(), clock);
    *launcher.prepare_delay.lock().unwrap() = Duration::from_secs(16);
    cfg.privileged_launcher = launcher.clone();
    let service = GatewayService::start(cfg.clone()).await.unwrap();
    let mut console = TestConsoleClient::connect_and_hello(service.console_socket_path()).await;
    console.read_timeout = Duration::from_secs(25);
    let (res, ()) = tokio::join!(
        console.request(json!({"action": "authorize"})),
        async {
            tokio::time::sleep(Duration::from_millis(15_200)).await;
            assert_eq!(service.gate().phase(), FencePhase::Blocked);
        }
    );
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(service.gate().phase(), FencePhase::Blocked);
    assert_eq!(fs::read_dir(&cfg.rendezvous_root).unwrap().count(), 0);
    let reused = console.request(json!({"action": "auto-authorize"})).await;
    assert_eq!(reused["ok"], true);
    assert_eq!(launcher.recorded_calls().len(), 1);
    drop(console);
    service.shutdown().await.unwrap();
}

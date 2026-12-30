//! End-to-end binary tests for `cfc-cli` (`env!("CARGO_BIN_EXE_cfc-cli")`).
//!
//! All tests run against isolated `/tmp` home directories with cleared/minimal
//! environments so they never touch the host user's `~/Library/Application Support`
//! or running Clash Monitor / Claude Desktop processes, and verify zero-Python
//! execution.

use cfc_gateway::console::native_messaging::{
    compute_panel_extension_id, run_proxy_panel_bridge_io, NativePanelBridgeConfig,
    NativePanelIdentity, PROXY_PANEL_DENIED_MSG, PROXY_PANEL_TOO_LARGE_MSG,
};
use cfc_gateway::console::{CodeStatusResponse, PROXY_PANEL_SOCKET_NAME};
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Cursor, ErrorKind, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::{Builder, TempDir};

const CFC_CLI_BIN: &str = env!("CARGO_BIN_EXE_cfc-cli");
const MAX_PANEL_MESSAGE_BYTES: usize = 48 * 1024;
const SUPPORT_REL: &str = "Library/Application Support/ClashForClaude";

/// Create a short-path isolated `$HOME` under `/tmp` so Unix domain sockets stay
/// well within macOS's 104-byte `sun_path` limit.
fn temp_home() -> TempDir {
    Builder::new()
        .prefix("cfc-m3-")
        .tempdir_in("/tmp")
        .expect("create isolated tempdir in /tmp")
}

/// Build a clean `cfc-cli` invocation with `HOME` redirected and `PATH` cleared
/// to guarantee zero-Python, self-contained execution.
fn isolated_cli_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(CFC_CLI_BIN);
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", "")
        .env("LC_ALL", "C");
    cmd
}

fn encode_native_messaging_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn decode_native_messaging_frame(raw: &[u8]) -> Value {
    assert!(
        raw.len() >= 4,
        "expected >= 4 bytes for NativeMessagingHost frame, got {} bytes",
        raw.len()
    );
    let len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    assert_eq!(
        raw.len(),
        4 + len,
        "NativeMessagingHost frame length prefix mismatch (declared {len}, total {})",
        raw.len()
    );
    serde_json::from_slice(&raw[4..]).expect("NativeMessagingHost response payload must be JSON")
}

/// Stage the bundled `ProxyPanel/manifest.json` inside the isolated `$HOME`
/// so origin checks exercise the real extension manifest without touching `~`.
fn stage_proxy_panel_manifest(home: &Path) {
    let src_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("gateway-rs has repo parent")
        .join("Sources/ProxyPanel/manifest.json");
    let dst_dir = home.join("Applications/Clash Chromium.app/Contents/Resources/ProxyPanel");
    fs::create_dir_all(&dst_dir).expect("create staged ProxyPanel dir");
    fs::copy(&src_manifest, dst_dir.join("manifest.json")).expect("copy manifest.json");
}

fn run_proxy_panel_with_frame(
    home: &Path,
    args: &[&str],
    frame_bytes: Vec<u8>,
) -> (ExitStatus, Value, String) {
    let mut child = isolated_cli_cmd(home)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cfc-cli --proxy-panel");

    let mut stdin = child.stdin.take().expect("piped stdin");
    let writer = thread::spawn(move || {
        // Ignore BrokenPipe when cfc-cli rejects early (e.g. GID/origin/header > 48 KiB)
        // before draining the payload.
        if let Err(err) = stdin.write_all(&frame_bytes) {
            assert_eq!(
                err.kind(),
                ErrorKind::BrokenPipe,
                "unexpected stdin write error: {err}"
            );
        }
        let _ = stdin.flush();
    });

    let output = child
        .wait_with_output()
        .expect("wait for cfc-cli --proxy-panel");
    writer.join().expect("stdin writer thread");

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let json = decode_native_messaging_frame(&output.stdout);
    (output.status, json, stderr)
}

#[test]
fn version_and_help_succeed_zero_python() {
    let home = temp_home();

    for flag in ["--version", "-V"] {
        let out = isolated_cli_cmd(home.path())
            .arg(flag)
            .output()
            .expect("run cfc-cli version");
        assert!(out.status.success(), "{flag} failed: {:?}", out.status);
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
        assert!(
            stdout.starts_with("cfc-cli "),
            "unexpected {flag} stdout: {stdout:?}"
        );
        assert!(stderr.is_empty(), "unexpected {flag} stderr: {stderr:?}");
        assert!(!stdout.to_ascii_lowercase().contains("python"));
    }

    for flag in ["--help", "-h"] {
        let out = isolated_cli_cmd(home.path())
            .arg(flag)
            .output()
            .expect("run cfc-cli help");
        assert!(out.status.success(), "{flag} failed: {:?}", out.status);
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
        for expected in [
            "Usage:",
            "claude-guard",
            "--proxy-panel",
            "--connect-claude",
            "--serve-code",
            "--version",
            "--help",
        ] {
            assert!(
                stdout.contains(expected),
                "{flag} help missing `{expected}` in {stdout:?}"
            );
        }
        assert!(stderr.is_empty(), "unexpected {flag} stderr: {stderr:?}");
    }

    // `--connect-claude status` on a clean home must also run cleanly without Python.
    let status_out = isolated_cli_cmd(home.path())
        .args(["--connect-claude", "status"])
        .output()
        .expect("run cfc-cli --connect-claude status");
    assert!(status_out.status.success());
    let status_stdout = String::from_utf8(status_out.stdout).expect("utf8 stdout");
    assert!(status_stdout.contains("未设置本机接入"));
}

#[test]
fn missing_proxy_panel_socket_exits_125() {
    let home = temp_home();

    // 1. Default invocation (`cfc-cli`), explicit `claude-guard`, and wrapper env forwarding.
    for (args, extra_env) in [
        (vec![], None),
        (vec!["claude-guard"], None),
        (vec!["--version"], Some("claude-guard")),
        (vec!["--help"], Some("Claude Code.command")),
    ] {
        let mut cmd = isolated_cli_cmd(home.path());
        cmd.args(&args);
        if let Some(invoked) = extra_env {
            cmd.env("CFC_CLI_INVOKED_AS", invoked);
        }
        let out = cmd.output().expect("run cfc-cli guard fail-closed");
        assert_eq!(
            out.status.code(),
            Some(125),
            "expected exit 125 for args={args:?} env={extra_env:?}, got {:?} (stdout={}, stderr={})",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "expected empty stdout on fail-closed");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("claude-guard") && stderr.contains("Clash Monitor"),
            "unexpected stderr: {stderr:?}"
        );
    }

    // 2. When `proxy-panel.sock` exists and returns `ok: false`, it still exits 125 fail-closed.
    let support_dir = home.path().join(SUPPORT_REL);
    fs::create_dir_all(&support_dir).expect("create isolated support dir");
    let sock_path = support_dir.join(PROXY_PANEL_SOCKET_NAME);
    let listener = UnixListener::bind(&sock_path).expect("bind mock proxy-panel.sock");

    let server = thread::spawn(move || {
        listener
            .set_nonblocking(true)
            .expect("set mock proxy-panel.sock nonblocking");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut conn = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for cfc-cli to connect to proxy-panel.sock"
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("accept failed on mock proxy-panel.sock: {err}"),
            }
        };
        let _ = conn.set_nonblocking(false);
        let _ = conn.set_read_timeout(Some(Duration::from_secs(3)));
        let mut line = String::new();
        BufReader::new(conn.try_clone().expect("clone unix stream"))
            .read_line(&mut line)
            .expect("read code-status line");
        assert_eq!(line, "code-status\n");
        let mut reply = serde_json::to_vec(&CodeStatusResponse::unavailable("测试网关阻断"))
            .expect("serialize reply");
        reply.push(b'\n');
        conn.write_all(&reply).expect("write reply");
        let _ = conn.flush();
    });

    let out = isolated_cli_cmd(home.path())
        .output()
        .expect("run cfc-cli with unavailable proxy-panel.sock");
    server.join().expect("mock panel thread");
    assert_eq!(out.status.code(), Some(125));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("测试网关阻断"),
        "expected gateway refusal message in stderr, got {stderr:?}"
    );
}

#[test]
fn proxy_panel_bad_origin_returns_clean_json_error() {
    let home = temp_home();
    stage_proxy_panel_manifest(home.path());
    let ext_dir = home
        .path()
        .join("Applications/Clash Chromium.app/Contents/Resources/ProxyPanel");
    let expected_ext_id = compute_panel_extension_id(&ext_dir).expect("derive extension id");
    let valid_origin = format!("chrome-extension://{expected_ext_id}/");
    let valid_payload = encode_native_messaging_frame(br#"{"action":"status"}"#);

    // Bind a live mock `proxy-panel.sock` so we verify unauthorized callers NEVER touch it
    // and valid protected-GID + valid-origin callers DO round-trip through it!
    let support_dir = home.path().join(SUPPORT_REL);
    fs::create_dir_all(&support_dir).expect("create isolated support dir");
    let sock_path = support_dir.join(PROXY_PANEL_SOCKET_NAME);
    let listener = UnixListener::bind(&sock_path).expect("bind mock proxy-panel.sock");
    listener.set_nonblocking(true).expect("set nonblocking");
    let accepted = Arc::new(AtomicUsize::new(0));
    let stop_server = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let accepted_srv = Arc::clone(&accepted);
    let stop_srv = Arc::clone(&stop_server);
    let server = thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    accepted_srv.fetch_add(1, Ordering::AcqRel);
                    let _ = conn.set_nonblocking(false);
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut line = String::new();
                    let _ = BufReader::new(conn.try_clone().unwrap()).read_line(&mut line);
                    let _ = conn.write_all(b"{\"ok\":true,\"ready\":true}\n");
                    let _ = conn.flush();
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 1. Compiled `cfc-cli` binary at ordinary GID rejects EVEN valid origin before touching socket.
    let (status, json, stderr) = run_proxy_panel_with_frame(
        home.path(),
        &["--proxy-panel", &valid_origin],
        valid_payload.clone(),
    );
    assert!(status.success(), "expected exit 0, got {status:?} (stderr={stderr:?})");
    assert!(stderr.is_empty());
    assert_eq!(json["ok"], Value::Bool(false));
    assert_eq!(json["error"], Value::String(PROXY_PANEL_DENIED_MSG.to_string()));
    assert_eq!(
        accepted.load(Ordering::Acquire),
        0,
        "ordinary-GID compiled binary must never connect to proxy-panel.sock"
    );

    // 2. Shared bridge with synthetic protected GID (`60000 + uid`) passes GID gate and
    //    genuinely exercises origin validation: bad/missing origins fail with exact
    //    `PROXY_PANEL_DENIED_MSG` and 0 socket connections, while valid origin succeeds!
    let uid = unsafe { libc::getuid() };
    let protected_cfg = NativePanelBridgeConfig {
        extension_dir: ext_dir,
        panel_socket: sock_path,
        identity: NativePanelIdentity {
            uid,
            euid: uid,
            gid: 60_000 + uid,
            egid: 60_000 + uid,
        },
        require_protected_gid: true,
        forbid_protected_server_gid: true,
    };

    for bad_origin in [
        None,
        Some("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"),
        Some("https://evil.example/"),
    ] {
        let mut out = Vec::new();
        run_proxy_panel_bridge_io(
            bad_origin,
            &protected_cfg,
            &mut Cursor::new(valid_payload.clone()),
            &mut out,
        )
        .expect("bridge write");
        let resp = decode_native_messaging_frame(&out);
        assert_eq!(resp["ok"], Value::Bool(false), "origin {bad_origin:?}: {resp}");
        assert_eq!(
            resp["error"],
            Value::String(PROXY_PANEL_DENIED_MSG.to_string()),
            "origin {bad_origin:?} must fail with PROXY_PANEL_DENIED_MSG"
        );
    }
    assert_eq!(
        accepted.load(Ordering::Acquire),
        0,
        "bad origins must be rejected before connecting to proxy-panel.sock"
    );

    // Positive control: valid protected GID + valid origin reaches live mock socket!
    let mut ok_out = Vec::new();
    run_proxy_panel_bridge_io(
        Some(&valid_origin),
        &protected_cfg,
        &mut Cursor::new(valid_payload),
        &mut ok_out,
    )
    .expect("bridge ok write");
    let ok_resp = decode_native_messaging_frame(&ok_out);
    assert_eq!(ok_resp["ok"], Value::Bool(true), "valid origin must pass: {ok_resp}");
    assert_eq!(accepted.load(Ordering::Acquire), 1);

    stop_server.store(true, Ordering::Release);
    server.join().expect("mock panel thread");
}

#[test]
fn proxy_panel_oversize_frame_over_48_kib_returns_clean_json_error() {
    let home = temp_home();
    stage_proxy_panel_manifest(home.path());
    let ext_dir = home
        .path()
        .join("Applications/Clash Chromium.app/Contents/Resources/ProxyPanel");
    let expected_ext_id = compute_panel_extension_id(&ext_dir).expect("derive extension id");
    let valid_origin = format!("chrome-extension://{expected_ext_id}/");

    // 1. Exact > 48 KiB frame (49,153 bytes) with valid JSON structure.
    let mut oversize_payload = Vec::with_capacity(MAX_PANEL_MESSAGE_BYTES + 1);
    oversize_payload.extend_from_slice(br#"{"action":"status","pad":""#);
    while oversize_payload.len() < MAX_PANEL_MESSAGE_BYTES - 1 {
        oversize_payload.push(b'a');
    }
    oversize_payload.extend_from_slice(br#""}"#);
    assert!(oversize_payload.len() > MAX_PANEL_MESSAGE_BYTES);

    // 2. Oversize declared length header (> 48 KiB) without full body, and zero-length header.
    let header_only_oversize = ((MAX_PANEL_MESSAGE_BYTES + 1024) as u32)
        .to_le_bytes()
        .to_vec();
    let zero_len_frame = 0u32.to_le_bytes().to_vec();

    let uid = unsafe { libc::getuid() };
    let protected_cfg = NativePanelBridgeConfig {
        extension_dir: ext_dir,
        panel_socket: home.path().join(SUPPORT_REL).join(PROXY_PANEL_SOCKET_NAME),
        identity: NativePanelIdentity {
            uid,
            euid: uid,
            gid: 60_000 + uid,
            egid: 60_000 + uid,
        },
        require_protected_gid: true,
        forbid_protected_server_gid: true,
    };

    // Exercises the actual NativeMessagingHost > 48 KiB reader past BOTH GID and origin checks,
    // asserting the distinct `PROXY_PANEL_TOO_LARGE_MSG` (never the GID/origin denied message!).
    assert_ne!(PROXY_PANEL_TOO_LARGE_MSG, PROXY_PANEL_DENIED_MSG);
    for frame in [
        encode_native_messaging_frame(&oversize_payload),
        header_only_oversize,
        zero_len_frame,
    ] {
        let mut out = Vec::new();
        run_proxy_panel_bridge_io(
            Some(&valid_origin),
            &protected_cfg,
            &mut Cursor::new(frame),
            &mut out,
        )
        .expect("bridge oversize write");
        let json = decode_native_messaging_frame(&out);
        assert_eq!(json["ok"], Value::Bool(false), "expected ok=false: {json}");
        assert_eq!(
            json["error"],
            Value::String(PROXY_PANEL_TOO_LARGE_MSG.to_string()),
            "must reach >48 KiB frame reader and return PROXY_PANEL_TOO_LARGE_MSG: {json}"
        );
    }
}

#[test]
fn invalid_cli_flags_exit_2_without_crashing() {
    let home = temp_home();

    for args in [
        vec!["--connect-claude", "bogus"],
        vec!["--serve-code"],
        vec!["--code-worker"],
    ] {
        let out = isolated_cli_cmd(home.path())
            .args(&args)
            .output()
            .expect("run cfc-cli with invalid flags");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?}",
            out.status
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.starts_with("error:"),
            "expected `error:` prefix in stderr for {args:?}, got {stderr:?}"
        );
    }
}

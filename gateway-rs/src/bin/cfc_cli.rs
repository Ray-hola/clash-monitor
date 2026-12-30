//! Zero-Python native CLI (`cfc-cli`) for Claude Monitor 0.7.0.
//!
//! Replaces `Sources/Claude Code.command`, `Sources/claude_cli.py`,
//! `Sources/proxy_panel.py`, and `scripts/connect-claude.py` with a single
//! offline-compiled Rust binary:
//!
//! - Default / `claude-guard`: connects to `proxy-panel.sock` (`code-status`),
//!   exits `125` fail-closed if protection is unavailable, connects to the
//!   protected `code-<pid>.sock` launcher (verifying `uid == self`,
//!   `gid == 60000 + uid`, `LOCAL_PEERPID == pid`), relays terminal PTY/pipes
//!   and signals, and returns Claude Code's exit code.
//! - `--serve-code --gateway-pid <pid> --port <port>` (invoked by `cm-helper _code`
//!   after `launchctl asuser` + `drop_identity(uid, 60000+uid)`) and internal
//!   `--code-worker`: runs the protected Claude Code session broker/worker,
//!   verifying Anthropic code signature (`Q6L2SF6YDW` / `com.anthropic.claude-code`)
//!   with anti-TOCTOU file fingerprinting, optional Santa/protected-directory
//!   cloning, live `code-start <launcher>` lease confirmation immediately before
//!   exec, and forced `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` + `NO_PROXY=""`.
//! - `--proxy-panel [origin]`: Chrome NativeMessagingHost stdio bridge (`u32` LE
//!   length-prefixed JSON, `MAX_MESSAGE = 48 KiB`), verifies extension origin
//!   and `gid == 60000 + uid`, and forwards ONLY `status`/`block`/`resume`/
//!   `list`/`select` over restricted `proxy-panel.sock` (never connects directly
//!   to Clash/Mihomo).
//! - `--connect-claude <status|schedule|restore>`: opt-in Guixu Claude symlink
//!   binding manager using atomic `renamex_np(RENAME_SWAP)` via
//!   `cfc_gateway::setup::ClaudeBinding`.
//! - `--version` / `--help`.

#[cfg(test)]
use base64::Engine as _;
use cfc_gateway::clock::monotonic_now_ns;
use cfc_gateway::console::{
    proc_pidpath_for_pid, CodeStatusResponse, CONSOLE_V2_SOCKET_NAME, PROXY_PANEL_SOCKET_NAME,
};
#[cfg(test)]
use cfc_gateway::digest::parse_strict_json_bytes;
use cfc_gateway::setup::ClaudeBinding;
use cfc_gateway::types::NS_PER_SEC;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::compiler_fence;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::ffi::{CStr, CString, OsStr};
use std::fmt;
#[cfg(test)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::mem::{size_of, MaybeUninit};
use std::os::unix::ffi::OsStrExt;
#[cfg(test)]
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Canonical Constants
// ---------------------------------------------------------------------------

/// Anthropic Apple Developer Team ID (`Sources/claude_runtime.py::TEAM`).
const ANTHROPIC_TEAM_ID: &str = "Q6L2SF6YDW";

/// Official Claude Code CLI signing identifier (`Sources/claude_runtime.py::CLI`).
const CLAUDE_CLI_IDENTIFIER: &str = "com.anthropic.claude-code";

fn claude_cli_codesign_requirement() -> String {
    format!(
        r#"anchor apple generic and certificate leaf[subject.OU] = "{ANTHROPIC_TEAM_ID}" and identifier "{CLAUDE_CLI_IDENTIFIER}""#
    )
}

/// Protected GID offset (`60000 + uid`).
const PROTECTED_GID_OFFSET: u32 = 60_000;

/// Fail-closed exit status matching `Sources/Claude Code.command`.
const EXIT_FAIL_CLOSED: u8 = 125;

/// Strict NativeMessagingHost incoming request ceiling (`48 KiB`, `proxy_panel.py`).
#[cfg(test)]
const MAX_PANEL_MESSAGE_BYTES: usize = 48 * 1024;

/// Strict NativeMessagingHost / `proxy-panel.sock` response ceiling (`1 MiB`).
const MAX_PANEL_RESPONSE_BYTES: usize = 1024 * 1024;

/// Strict `manifest.json` size limit (`64 KiB`).
#[cfg(test)]
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

/// Strict `code-worker` terminal request line ceiling (`1 MiB`, `claude_cli.py`).
const MAX_CODE_REQUEST_BYTES: usize = 1024 * 1024;

/// Strict `proxy-panel.sock` control reply line ceiling (`4 KiB`, `claude_cli.py`).
const MAX_CONTROL_LINE_BYTES: usize = 4096;

/// Maximum group/node identifier length on `--proxy-panel` (`128` bytes).
#[cfg(test)]
const MAX_PANEL_IDENTIFIER_BYTES: usize = 128;

/// Internal environment variable set by `Sources/Claude Code.command` wrapper
/// (always stripped before launching Claude Code).
const ENV_INVOKED_AS: &str = "CFC_CLI_INVOKED_AS";

/// Relative path to npm-installed native Claude binary (`claude_published.py::NATIVE`).
const GUIXU_NATIVE_REL: &str =
    ".quixu/cli-packages/claude/node_modules/@anthropic-ai/claude-code/bin/claude.exe";

/// Default user-facing message when protection is unavailable.
const UNAVAILABLE_MSG: &str =
    "请打开 Clash Monitor，启用系统保护并等待检测通过。未启动 Claude Code。";

const PROXY_PANEL_DENIED_MSG: &str = "请从受保护的 Clash Chromium 进入代理面板";
#[cfg(test)]
const PROXY_PANEL_TOO_LARGE_MSG: &str = "代理面板请求超过大小限制";
#[cfg(test)]
const PROXY_PANEL_UNSUPPORTED_MSG: &str = "不支持的代理面板操作";
const PROXY_PANEL_RESPONSE_TOO_LARGE_JSON: &str =
    r#"{"ok":false,"error":"Proxy group list exceeds the panel size limit"}"#;

const CODESIGN_TIMEOUT_NS: u64 = 5 * NS_PER_SEC;
const SNAPSHOT_VERIFY_TIMEOUT_NS: u64 = 20 * NS_PER_SEC;
const SNAPSHOT_COPY_TIMEOUT_NS: u64 = 25 * NS_PER_SEC;
const PUBLISHED_WAIT_TIMEOUT_NS: u64 = 10 * NS_PER_SEC;

const FORWARDED_SIGNALS: [libc::c_int; 4] = [
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
];

/// Signal-handler shared socket FD for async-signal-safe 1-byte signal forwarding.
static SIGNAL_CHANNEL_FD: AtomicI32 = AtomicI32::new(-1);
/// Signal-handler shared self-pipe write FD for `SIGWINCH`.
static WINCH_PIPE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Refused {
    message: String,
    /// When `false`, represents an internal OS/protocol failure whose raw details
    /// must not leak private paths/args over the worker socket.
    safe_user_message: bool,
}

impl Refused {
    fn user(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            safe_user_message: true,
        }
    }

    fn unavailable() -> Self {
        Self::user(UNAVAILABLE_MSG)
    }

    fn internal(kind: &str) -> Self {
        Self {
            message: format!("启动失败 ({kind})"),
            safe_user_message: false,
        }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refused {}

// ---------------------------------------------------------------------------
// CLI Parsing & Entrypoint
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectClaudeOp {
    Status,
    Schedule,
    Restore,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliCommand {
    Help,
    Version,
    ProxyPanel {
        origin: Option<String>,
    },
    ConnectClaude(ConnectClaudeOp),
    ServeCode {
        gateway_pid: u32,
        port: u16,
    },
    CodeWorker {
        gateway_pid: u32,
        launcher_pid: u32,
        port: u16,
    },
    ClaudeGuard {
        args: Vec<String>,
        chdir_home: bool,
    },
    ConsoleRpc {
        subcommand: String,
        args: Vec<String>,
    },
}

fn usage() -> &'static str {
    "Usage:\n  \
     cfc-cli [claude-guard] [CLAUDE_ARGS...]\n  \
     cfc-cli slots <list|create|update|delete|start|stop|revoke|browser-policy> [ARGS...]\n  \
     cfc-cli chain <list|import|delete|probe> [ARGS...]\n  \
     cfc-cli egress-pin <get|set|evaluate> [ARGS...]\n  \
     cfc-cli ip-hygiene <list|probe-geo-drift|quarantine|release|dossier|record-submission> [ARGS...]\n  \
     cfc-cli shield <status|set-level> [ARGS...]\n  \
     cfc-cli policy-packs <list|apply> [ARGS...]\n  \
     cfc-cli browser-policy <slot_id> [--socket <path>]\n  \
     cfc-cli --proxy-panel <chrome-extension://ID/>\n  \
     cfc-cli --connect-claude <status|schedule|restore>\n  \
     cfc-cli --serve-code --gateway-pid <PID> --port <PORT>\n  \
     cfc-cli --version | --help"
}

fn is_chrome_extension_origin(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("chrome-extension://") else {
        return false;
    };
    let Some(id) = rest.strip_suffix('/') else {
        return false;
    };
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

fn parse_connect_op(raw: &str) -> Result<ConnectClaudeOp, String> {
    match raw {
        "status" => Ok(ConnectClaudeOp::Status),
        "schedule" => Ok(ConnectClaudeOp::Schedule),
        "restore" => Ok(ConnectClaudeOp::Restore),
        other => Err(format!(
            "`--connect-claude` expects `status`, `schedule`, or `restore` (got `{other}`)"
        )),
    }
}

fn parse_serve_code_args(args: &[String]) -> Result<(u32, u16), String> {
    let mut gateway_pid: Option<u32> = None;
    let mut port: Option<u16> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--gateway-pid" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "`--gateway-pid` requires a value".to_string())?;
                let parsed: u32 = val
                    .parse()
                    .map_err(|_| "invalid `--gateway-pid` value".to_string())?;
                if parsed <= 1 {
                    return Err("`--gateway-pid` must be > 1".to_string());
                }
                gateway_pid = Some(parsed);
                i += 2;
            }
            "--port" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "`--port` requires a value".to_string())?;
                let parsed: u16 = val
                    .parse()
                    .map_err(|_| "invalid `--port` value".to_string())?;
                if parsed == 0 {
                    return Err("`--port` must be in 1..=65535".to_string());
                }
                port = Some(parsed);
                i += 2;
            }
            other => return Err(format!("unknown flag for `--serve-code`: `{other}`")),
        }
    }
    let gateway_pid = gateway_pid.ok_or_else(|| "missing `--gateway-pid`".to_string())?;
    let port = port.ok_or_else(|| "missing `--port`".to_string())?;
    Ok((gateway_pid, port))
}

fn parse_code_worker_args(args: &[String]) -> Result<(u32, u32, u16), String> {
    let mut gateway_pid: Option<u32> = None;
    let mut launcher_pid: Option<u32> = None;
    let mut port: Option<u16> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--gateway-pid" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "`--gateway-pid` requires a value".to_string())?;
                let parsed: u32 = val
                    .parse()
                    .map_err(|_| "invalid `--gateway-pid` value".to_string())?;
                if parsed <= 1 {
                    return Err("`--gateway-pid` must be > 1".to_string());
                }
                gateway_pid = Some(parsed);
                i += 2;
            }
            "--launcher-pid" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "`--launcher-pid` requires a value".to_string())?;
                let parsed: u32 = val
                    .parse()
                    .map_err(|_| "invalid `--launcher-pid` value".to_string())?;
                if parsed <= 1 {
                    return Err("`--launcher-pid` must be > 1".to_string());
                }
                launcher_pid = Some(parsed);
                i += 2;
            }
            "--port" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "`--port` requires a value".to_string())?;
                let parsed: u16 = val
                    .parse()
                    .map_err(|_| "invalid `--port` value".to_string())?;
                if parsed == 0 {
                    return Err("`--port` must be in 1..=65535".to_string());
                }
                port = Some(parsed);
                i += 2;
            }
            other => return Err(format!("unknown flag for `--code-worker`: `{other}`")),
        }
    }
    let gateway_pid = gateway_pid.ok_or_else(|| "missing `--gateway-pid`".to_string())?;
    let launcher_pid = launcher_pid.ok_or_else(|| "missing `--launcher-pid`".to_string())?;
    let port = port.ok_or_else(|| "missing `--port`".to_string())?;
    Ok((gateway_pid, launcher_pid, port))
}

fn parse_cli_args(
    argv0: &str,
    args: &[String],
    invoked_as_env: Option<&str>,
    is_protected_group: bool,
) -> Result<CliCommand, String> {
    let base0 = Path::new(argv0)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(argv0);

    // When invoked through `Claude Code.command` (or `~/.local/bin/claude-guard`
    // / bound `~/.local/bin/claude`), every argument — including `--help` or
    // `--version` — belongs to Claude Code itself.
    if let Some(invoked) = invoked_as_env.filter(|s| !s.is_empty()) {
        return Ok(CliCommand::ClaudeGuard {
            args: args.to_vec(),
            chdir_home: invoked == "Claude Code.command",
        });
    }
    if base0 == "Claude Code.command" || base0 == "claude-guard" {
        return Ok(CliCommand::ClaudeGuard {
            args: args.to_vec(),
            chdir_home: base0 == "Claude Code.command",
        });
    }

    let Some(first) = args.first().map(String::as_str) else {
        return Ok(CliCommand::ClaudeGuard {
            args: Vec::new(),
            chdir_home: false,
        });
    };

    match first {
        "-h" | "--help" if args.len() == 1 => Ok(CliCommand::Help),
        "-V" | "--version" if args.len() == 1 => Ok(CliCommand::Version),
        "claude-guard" => Ok(CliCommand::ClaudeGuard {
            args: args[1..].to_vec(),
            chdir_home: false,
        }),
        "slots" | "chain" | "egress-pin" | "ip-hygiene" | "shield" | "policy-packs"
        | "browser-policy" => Ok(CliCommand::ConsoleRpc {
            subcommand: first.to_string(),
            args: args[1..].to_vec(),
        }),
        "--proxy-panel" => Ok(CliCommand::ProxyPanel {
            origin: args.get(1).cloned(),
        }),
        "--connect-claude" => {
            if args.len() != 2 {
                return Err("`--connect-claude` requires exactly one operation: status|schedule|restore".to_string());
            }
            Ok(CliCommand::ConnectClaude(parse_connect_op(&args[1])?))
        }
        s if s.starts_with("--connect-claude=") => {
            if args.len() != 1 {
                return Err("unexpected extra arguments after `--connect-claude=<op>`".to_string());
            }
            let op = &s["--connect-claude=".len()..];
            Ok(CliCommand::ConnectClaude(parse_connect_op(op)?))
        }
        "--serve-code" => {
            let (gateway_pid, port) = parse_serve_code_args(&args[1..])?;
            Ok(CliCommand::ServeCode { gateway_pid, port })
        }
        "--code-worker" => {
            let (gateway_pid, launcher_pid, port) = parse_code_worker_args(&args[1..])?;
            Ok(CliCommand::CodeWorker {
                gateway_pid,
                launcher_pid,
                port,
            })
        }
        // Direct Chrome NativeMessagingHost invocation (`<path>/cfc-cli chrome-extension://<id>/`)
        // when running under protected Chromium (`gid == 60000 + uid`).
        s if is_protected_group && is_chrome_extension_origin(s) => Ok(CliCommand::ProxyPanel {
            origin: Some(s.to_string()),
        }),
        _ => Ok(CliCommand::ClaudeGuard {
            args: args.to_vec(),
            chdir_home: false,
        }),
    }
}

fn main() -> ExitCode {
    let mut raw_args = env::args();
    let argv0 = raw_args.next().unwrap_or_else(|| "cfc-cli".to_string());
    let args: Vec<String> = raw_args.collect();
    let invoked_as = env::var(ENV_INVOKED_AS).ok();
    let is_protected = current_process_is_protected();

    let cmd = match parse_cli_args(&argv0, &args, invoked_as.as_deref(), is_protected) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}\n{}", usage());
            return ExitCode::from(2);
        }
    };

    match cmd {
        CliCommand::Help => {
            println!("{}", usage());
            ExitCode::SUCCESS
        }
        CliCommand::Version => {
            println!("cfc-cli {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        CliCommand::ProxyPanel { origin } => run_proxy_panel_cli(origin.as_deref()),
        CliCommand::ConnectClaude(op) => run_connect_claude_cli(op),
        CliCommand::ServeCode { gateway_pid, port } => run_serve_code_cli(gateway_pid, port),
        CliCommand::CodeWorker {
            gateway_pid,
            launcher_pid,
            port,
        } => run_code_worker_cli(gateway_pid, launcher_pid, port),
        CliCommand::ClaudeGuard { args, chdir_home } => run_claude_guard_cli(&args, chdir_home),
        CliCommand::ConsoleRpc { subcommand, args } => run_console_rpc_cli(&subcommand, &args),
    }
}

// ---------------------------------------------------------------------------
// Console v2 Subcommand Client (`slots`, `chain`, `egress-pin`, `ip-hygiene`,
// `shield`, `policy-packs`, `browser-policy`)
// ---------------------------------------------------------------------------

const MAX_CONSOLE_CLI_READ_BYTES: usize = 512 * 1024;
const MAX_CONSOLE_CLI_REPLY_BYTES: usize = 512 * 1024;

#[inline(never)]
fn volatile_zeroize_vec(vec: &mut Vec<u8>) {
    let cap = vec.capacity();
    if cap > 0 {
        let ptr = vec.as_mut_ptr();
        for i in 0..cap {
            // SAFETY: `0..cap` lies strictly inside `vec`'s owned byte allocation.
            unsafe {
                std::ptr::write_volatile(ptr.add(i), 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
    vec.clear();
}

#[inline(never)]
fn volatile_zeroize_string(s: &mut String) {
    // SAFETY: `volatile_zeroize_vec` zeroes `0..capacity` and clears length to 0 (valid UTF-8).
    let vec = unsafe { s.as_mut_vec() };
    volatile_zeroize_vec(vec);
}

fn console_subcommand_usage(sub: &str) -> &'static str {
    match sub {
        "slots" => {
            "Usage: cfc-cli slots [--socket <path>] <action>\n  \
             list\n  \
             create (--file <json> | --stdin | <json> | --id <slug> --name <name> [--tier standard|high_risk_clean|quarantine] [--port <u16>] [--node <name>] [--pack <id>] [--anti-location off|standard|paranoid] [--no-auth]) [--egress-ip <ip>]\n  \
             update (--file <json> | --stdin | <json>) [--egress-ip <ip>]\n  \
             delete <slot_id>\n  \
             start <slot_id> [--egress-ip <ip>]\n  \
             stop <slot_id> [--reason <text>]\n  \
             revoke <slot_id> [--reason <text>]\n  \
             browser-policy <slot_id>"
        }
        "chain" => {
            "Usage: cfc-cli chain [--socket <path>] <action>\n  \
             list\n  \
             import [--merge] (--file <path> | --stdin | <uri-or-json>)\n  \
             delete [<name>]\n  \
             probe <name> [--timeout-ms <ms>]"
        }
        "egress-pin" => {
            "Usage: cfc-cli egress-pin [--socket <path>] <action>\n  \
             get [--slot <slot_id>]\n  \
             set [--slot <slot_id>] (--file <json> | --stdin | <json>)\n  \
             evaluate [--slot <slot_id>] (--file <json> | --stdin | <json>)"
        }
        "ip-hygiene" => {
            "Usage: cfc-cli ip-hygiene [--socket <path>] <action>\n  \
             list [--ip <ip>]\n  \
             probe-geo-drift [--slot <slot_id>] [--expected-country <CC>] [--port <u16>]\n  \
             quarantine <ip> --reason <text> [--cooldown-days <days>]\n  \
             release <ip>\n  \
             dossier <ip> --expected-country <CC> [--expected-city <city>]\n  \
             record-submission <ip> --provider <name> --note <text>"
        }
        "shield" => {
            "Usage: cfc-cli shield [--socket <path>] <action>\n  \
             status [--slot <slot_id>]\n  \
             set-level <off|standard|paranoid> [--slot <slot_id>]"
        }
        "policy-packs" => {
            "Usage: cfc-cli policy-packs [--socket <path>] <action>\n  \
             list\n  \
             apply <pack_id> [--slot <slot_id>] [--file <custom_pack.json>]"
        }
        "browser-policy" => {
            "Usage: cfc-cli browser-policy [--socket <path>] <slot_id>"
        }
        _ => usage(),
    }
}

struct BuiltConsoleRpc {
    action: String,
    payload: serde_json::Map<String, Value>,
    timeout_secs: u64,
    contains_secrets: bool,
}

fn volatile_zeroize_json_value(v: &mut Value) {
    match v {
        Value::String(ref mut s) => volatile_zeroize_string(s),
        Value::Array(ref mut arr) => {
            for item in arr.iter_mut() {
                volatile_zeroize_json_value(item);
            }
        }
        Value::Object(ref mut map) => {
            for (_, val) in map.iter_mut() {
                volatile_zeroize_json_value(val);
            }
        }
        _ => {}
    }
}

impl Drop for BuiltConsoleRpc {
    fn drop(&mut self) {
        if self.contains_secrets {
            for (_, val) in self.payload.iter_mut() {
                volatile_zeroize_json_value(val);
            }
        }
    }
}

fn extract_socket_override(args: &[String]) -> Result<(Option<PathBuf>, Vec<String>), String> {
    let mut socket: Option<PathBuf> = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--socket" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "`--socket` requires a path".to_string())?;
            if val.is_empty() {
                return Err("`--socket` path must not be empty".to_string());
            }
            socket = Some(PathBuf::from(val));
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    Ok((socket, rest))
}

fn read_bounded_text_source(
    file_path: Option<&str>,
    from_stdin: bool,
    inline: Option<&str>,
) -> Result<String, String> {
    if let Some(path) = file_path {
        let f = File::open(path).map_err(|e| format!("failed to open `{path}`: {e}"))?;
        let mut buf = Vec::new();
        f.take((MAX_CONSOLE_CLI_READ_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read `{path}`: {e}"))?;
        if buf.len() > MAX_CONSOLE_CLI_READ_BYTES {
            volatile_zeroize_vec(&mut buf);
            return Err(format!("input exceeds {MAX_CONSOLE_CLI_READ_BYTES} byte cap"));
        }
        String::from_utf8(buf).map_err(|e| {
            let mut raw = e.into_bytes();
            volatile_zeroize_vec(&mut raw);
            "input file is not valid UTF-8".to_string()
        })
    } else if from_stdin {
        let mut buf = Vec::new();
        io::stdin()
            .take((MAX_CONSOLE_CLI_READ_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        if buf.len() > MAX_CONSOLE_CLI_READ_BYTES {
            volatile_zeroize_vec(&mut buf);
            return Err(format!("stdin exceeds {MAX_CONSOLE_CLI_READ_BYTES} byte cap"));
        }
        String::from_utf8(buf).map_err(|e| {
            let mut raw = e.into_bytes();
            volatile_zeroize_vec(&mut raw);
            "stdin is not valid UTF-8".to_string()
        })
    } else if let Some(s) = inline {
        if s.len() > MAX_CONSOLE_CLI_READ_BYTES {
            return Err(format!("inline argument exceeds {MAX_CONSOLE_CLI_READ_BYTES} byte cap"));
        }
        Ok(s.to_string())
    } else {
        Err("missing input: pass `--file <path>`, `--stdin`, or an inline argument".to_string())
    }
}

fn build_console_rpc(subcommand: &str, args: &[String]) -> Result<BuiltConsoleRpc, String> {
    let mut payload = serde_json::Map::new();
    match subcommand {
        "browser-policy" => {
            if args.len() != 1 {
                return Err("`browser-policy` requires exactly one <slot_id>".to_string());
            }
            payload.insert("slot_id".into(), Value::String(args[0].clone()));
            Ok(BuiltConsoleRpc {
                action: "slots.browser_policy".into(),
                payload,
                timeout_secs: 15,
                contains_secrets: false,
            })
        }
        "slots" => {
            let sub = args
                .first()
                .map(String::as_str)
                .ok_or_else(|| "missing `slots` subcommand".to_string())?;
            let tail = &args[1..];
            match sub {
                "list" => {
                    if !tail.is_empty() {
                        return Err("`slots list` takes no extra arguments".to_string());
                    }
                    Ok(BuiltConsoleRpc {
                        action: "slots.list".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "create" | "update" => {
                    let mut file_path: Option<String> = None;
                    let mut from_stdin = false;
                    let mut inline_json: Option<String> = None;
                    let mut egress_ip: Option<String> = None;
                    let mut id_flag: Option<String> = None;
                    let mut name_flag: Option<String> = None;
                    let mut tier_flag: Option<String> = None;
                    let mut port_flag: Option<u16> = None;
                    let mut node_flag: Option<String> = None;
                    let mut pack_flag: Option<String> = None;
                    let mut anti_loc_flag: Option<String> = None;
                    let mut no_auth = false;
                    let mut i = 0usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--file" => {
                                file_path = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--file` requires a path".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--stdin" => {
                                from_stdin = true;
                                i += 1;
                            }
                            "--egress-ip" => {
                                egress_ip = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--egress-ip` requires an IP".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--id" => {
                                id_flag = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--id` requires a slot_id".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--name" => {
                                name_flag = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--name` requires a display name".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--tier" => {
                                tier_flag = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--tier` requires a tier".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--port" => {
                                let raw = tail
                                    .get(i + 1)
                                    .ok_or_else(|| "`--port` requires a port number".to_string())?;
                                port_flag = Some(
                                    raw.parse::<u16>()
                                        .map_err(|_| "invalid `--port` value".to_string())?,
                                );
                                i += 2;
                            }
                            "--node" => {
                                node_flag = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--node` requires a node/chain name".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--pack" => {
                                pack_flag = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--pack` requires a policy_pack_id".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--anti-location" => {
                                anti_loc_flag = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--anti-location` requires a level".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--no-auth" => {
                                no_auth = true;
                                i += 1;
                            }
                            other if !other.starts_with('-') && inline_json.is_none() => {
                                inline_json = Some(other.to_string());
                                i += 1;
                            }
                            other => return Err(format!("unknown argument `{other}`")),
                        }
                    }

                    let config_val: Value = if file_path.is_some()
                        || from_stdin
                        || inline_json.is_some()
                    {
                        let raw = read_bounded_text_source(
                            file_path.as_deref(),
                            from_stdin,
                            inline_json.as_deref(),
                        )?;
                        serde_json::from_str(&raw)
                            .map_err(|e| format!("invalid slot config JSON: {e}"))?
                    } else if let (Some(slot_id), Some(name)) = (id_flag, name_flag) {
                        let mut cfg_obj = serde_json::Map::new();
                        cfg_obj.insert("slot_id".into(), Value::String(slot_id));
                        cfg_obj.insert("name".into(), Value::String(name));
                        if let Some(t) = tier_flag {
                            cfg_obj.insert("tier".into(), Value::String(t));
                        }
                        if let Some(p) = port_flag {
                            cfg_obj.insert("listen_port".into(), Value::from(p));
                        }
                        if let Some(n) = node_flag {
                            cfg_obj.insert("node_or_chain_id".into(), Value::String(n));
                        }
                        if let Some(pk) = pack_flag {
                            cfg_obj.insert("policy_pack_id".into(), Value::String(pk));
                        }
                        if let Some(al) = anti_loc_flag {
                            cfg_obj.insert("anti_location_level".into(), Value::String(al));
                        }
                        if no_auth {
                            cfg_obj.insert("require_proxy_auth".into(), Value::Bool(false));
                        }
                        Value::Object(cfg_obj)
                    } else {
                        return Err(
                            "provide slot config JSON (`--file`/`--stdin`/<json>) or `--id <slug> --name <name>`"
                                .to_string(),
                        );
                    };

                    payload.insert("config".into(), config_val);
                    if let Some(ip) = egress_ip {
                        payload.insert("egress_ip".into(), Value::String(ip));
                    }
                    Ok(BuiltConsoleRpc {
                        action: format!("slots.{sub}"),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "delete" | "browser-policy" => {
                    if tail.len() != 1 {
                        return Err(format!("`slots {sub}` requires exactly one <slot_id>"));
                    }
                    payload.insert("slot_id".into(), Value::String(tail[0].clone()));
                    let action = if sub == "delete" {
                        "slots.delete"
                    } else {
                        "slots.browser_policy"
                    };
                    Ok(BuiltConsoleRpc {
                        action: action.into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "start" => {
                    let slot_id = tail
                        .first()
                        .ok_or_else(|| "`slots start` requires <slot_id>".to_string())?
                        .clone();
                    payload.insert("slot_id".into(), Value::String(slot_id));
                    let mut i = 1usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--egress-ip" => {
                                let ip = tail
                                    .get(i + 1)
                                    .ok_or_else(|| "`--egress-ip` requires an IP".to_string())?;
                                payload.insert("egress_ip".into(), Value::String(ip.clone()));
                                i += 2;
                            }
                            other => return Err(format!("unknown flag `{other}` for `slots start`")),
                        }
                    }
                    Ok(BuiltConsoleRpc {
                        action: "slots.start".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "stop" | "revoke" => {
                    let slot_id = tail
                        .first()
                        .ok_or_else(|| format!("`slots {sub}` requires <slot_id>"))?
                        .clone();
                    payload.insert("slot_id".into(), Value::String(slot_id));
                    let mut i = 1usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--reason" => {
                                let r = tail
                                    .get(i + 1)
                                    .ok_or_else(|| "`--reason` requires text".to_string())?;
                                payload.insert("reason".into(), Value::String(r.clone()));
                                i += 2;
                            }
                            other => {
                                return Err(format!("unknown flag `{other}` for `slots {sub}`"));
                            }
                        }
                    }
                    Ok(BuiltConsoleRpc {
                        action: format!("slots.{sub}"),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                other => Err(format!("unknown `slots` subcommand `{other}`")),
            }
        }
        "chain" => {
            let sub = args
                .first()
                .map(String::as_str)
                .ok_or_else(|| "missing `chain` subcommand".to_string())?;
            let tail = &args[1..];
            match sub {
                "list" => {
                    if !tail.is_empty() {
                        return Err("`chain list` takes no extra arguments".to_string());
                    }
                    Ok(BuiltConsoleRpc {
                        action: "chain.list".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "import" => {
                    let mut merge = false;
                    let mut file_path: Option<String> = None;
                    let mut from_stdin = false;
                    let mut inline: Option<String> = None;
                    let mut i = 0usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--merge" => {
                                merge = true;
                                i += 1;
                            }
                            "--file" => {
                                file_path = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--file` requires a path".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--stdin" => {
                                from_stdin = true;
                                i += 1;
                            }
                            other if !other.starts_with('-') && inline.is_none() => {
                                inline = Some(other.to_string());
                                i += 1;
                            }
                            other => {
                                return Err(format!("unknown flag `{other}` for `chain import`"));
                            }
                        }
                    }
                    let content = read_bounded_text_source(
                        file_path.as_deref(),
                        from_stdin,
                        inline.as_deref(),
                    )?;
                    payload.insert("content".into(), Value::String(content));
                    payload.insert("merge".into(), Value::Bool(merge));
                    Ok(BuiltConsoleRpc {
                        action: "chain.import".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: true,
                    })
                }
                "import-yaml" => {
                    let mut merge = false;
                    let mut file_path: Option<String> = None;
                    let mut from_stdin = false;
                    let mut i = 0usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--merge" => {
                                merge = true;
                                i += 1;
                            }
                            "--file" => {
                                file_path = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--file` requires a path".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--stdin" => {
                                from_stdin = true;
                                i += 1;
                            }
                            other => {
                                return Err(format!(
                                    "unknown flag `{other}` for `chain import-yaml`"
                                ));
                            }
                        }
                    }
                    let content = read_bounded_text_source(file_path.as_deref(), from_stdin, None)?;
                    payload.insert("content".into(), Value::String(content));
                    payload.insert("merge".into(), Value::Bool(merge));
                    Ok(BuiltConsoleRpc {
                        action: "chain.import_mihomo_yaml".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: true,
                    })
                }
                "delete" => {
                    if tail.len() > 1 {
                        return Err("`chain delete` takes at most one <name>".to_string());
                    }
                    if let Some(name) = tail.first() {
                        payload.insert("name".into(), Value::String(name.clone()));
                    }
                    Ok(BuiltConsoleRpc {
                        action: "chain.delete".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "probe" => {
                    let name = tail
                        .first()
                        .ok_or_else(|| "`chain probe` requires <name>".to_string())?
                        .clone();
                    payload.insert("name".into(), Value::String(name));
                    let mut i = 1usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--timeout-ms" => {
                                let raw = tail.get(i + 1).ok_or_else(|| {
                                    "`--timeout-ms` requires milliseconds".to_string()
                                })?;
                                let ms: u64 = raw
                                    .parse()
                                    .map_err(|_| "invalid `--timeout-ms` value".to_string())?;
                                payload.insert("timeout_ms".into(), Value::from(ms));
                                i += 2;
                            }
                            other => return Err(format!("unknown flag `{other}` for `chain probe`")),
                        }
                    }
                    Ok(BuiltConsoleRpc {
                        action: "chain.probe".into(),
                        payload,
                        timeout_secs: 35,
                        contains_secrets: false,
                    })
                }
                other => Err(format!("unknown `chain` subcommand `{other}`")),
            }
        }
        "egress-pin" => {
            let sub = args
                .first()
                .map(String::as_str)
                .ok_or_else(|| "missing `egress-pin` subcommand".to_string())?;
            let tail = &args[1..];
            match sub {
                "get" => {
                    let mut i = 0usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--slot" => {
                                let s = tail
                                    .get(i + 1)
                                    .ok_or_else(|| "`--slot` requires <slot_id>".to_string())?;
                                payload.insert("slot_id".into(), Value::String(s.clone()));
                                i += 2;
                            }
                            other => return Err(format!("unknown flag `{other}`")),
                        }
                    }
                    Ok(BuiltConsoleRpc {
                        action: "egress.pin_get".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "set" | "evaluate" => {
                    let mut file_path: Option<String> = None;
                    let mut from_stdin = false;
                    let mut inline: Option<String> = None;
                    let mut i = 0usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--slot" => {
                                let s = tail
                                    .get(i + 1)
                                    .ok_or_else(|| "`--slot` requires <slot_id>".to_string())?;
                                payload.insert("slot_id".into(), Value::String(s.clone()));
                                i += 2;
                            }
                            "--file" => {
                                file_path = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--file` requires a path".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--stdin" => {
                                from_stdin = true;
                                i += 1;
                            }
                            other if !other.starts_with('-') && inline.is_none() => {
                                inline = Some(other.to_string());
                                i += 1;
                            }
                            other => return Err(format!("unknown flag `{other}`")),
                        }
                    }
                    let raw = read_bounded_text_source(
                        file_path.as_deref(),
                        from_stdin,
                        inline.as_deref(),
                    )?;
                    let val: Value =
                        serde_json::from_str(&raw).map_err(|e| format!("invalid JSON: {e}"))?;
                    if sub == "set" {
                        payload.insert("policy".into(), val);
                        Ok(BuiltConsoleRpc {
                            action: "egress.pin_set".into(),
                            payload,
                            timeout_secs: 15,
                            contains_secrets: false,
                        })
                    } else {
                        payload.insert("observation".into(), val);
                        Ok(BuiltConsoleRpc {
                            action: "egress.evaluate".into(),
                            payload,
                            timeout_secs: 15,
                            contains_secrets: false,
                        })
                    }
                }
                other => Err(format!("unknown `egress-pin` subcommand `{other}`")),
            }
        }
        "ip-hygiene" => {
            let sub = args
                .first()
                .map(String::as_str)
                .ok_or_else(|| "missing `ip-hygiene` subcommand".to_string())?;
            let tail = &args[1..];
            match sub {
                "list" => {
                    let mut i = 0usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--ip" => {
                                let ip = tail
                                    .get(i + 1)
                                    .ok_or_else(|| "`--ip` requires an IP".to_string())?;
                                payload.insert("ip".into(), Value::String(ip.clone()));
                                i += 2;
                            }
                            other => return Err(format!("unknown flag `{other}`")),
                        }
                    }
                    Ok(BuiltConsoleRpc {
                        action: "ip_hygiene.list".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "probe-geo-drift" => {
                    let mut i = 0usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--slot" => {
                                let s = tail
                                    .get(i + 1)
                                    .ok_or_else(|| "`--slot` requires <slot_id>".to_string())?;
                                payload.insert("slot_id".into(), Value::String(s.clone()));
                                i += 2;
                            }
                            "--expected-country" => {
                                let cc = tail.get(i + 1).ok_or_else(|| {
                                    "`--expected-country` requires a country code".to_string()
                                })?;
                                payload
                                    .insert("expected_country".into(), Value::String(cc.clone()));
                                i += 2;
                            }
                            "--port" => {
                                let raw = tail
                                    .get(i + 1)
                                    .ok_or_else(|| "`--port` requires a port".to_string())?;
                                let p: u16 = raw
                                    .parse()
                                    .map_err(|_| "invalid `--port` value".to_string())?;
                                payload.insert("proxy_port".into(), Value::from(p));
                                i += 2;
                            }
                            other => return Err(format!("unknown flag `{other}`")),
                        }
                    }
                    Ok(BuiltConsoleRpc {
                        action: "ip_hygiene.probe_geo_drift".into(),
                        payload,
                        timeout_secs: 30,
                        contains_secrets: false,
                    })
                }
                "quarantine" => {
                    let ip = tail
                        .first()
                        .ok_or_else(|| "`ip-hygiene quarantine` requires <ip>".to_string())?
                        .clone();
                    payload.insert("ip".into(), Value::String(ip));
                    let mut reason: Option<String> = None;
                    let mut i = 1usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--reason" => {
                                reason = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--reason` requires text".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--cooldown-days" => {
                                let raw = tail.get(i + 1).ok_or_else(|| {
                                    "`--cooldown-days` requires integer days".to_string()
                                })?;
                                let days: u32 = raw
                                    .parse()
                                    .map_err(|_| "invalid `--cooldown-days`".to_string())?;
                                payload.insert("cooldown_days".into(), Value::from(days));
                                i += 2;
                            }
                            other => return Err(format!("unknown flag `{other}`")),
                        }
                    }
                    let reason = reason.ok_or_else(|| {
                        "`ip-hygiene quarantine` requires `--reason <text>`".to_string()
                    })?;
                    payload.insert("reason".into(), Value::String(reason));
                    Ok(BuiltConsoleRpc {
                        action: "ip_hygiene.quarantine".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "release" => {
                    if tail.len() != 1 {
                        return Err("`ip-hygiene release` requires exactly one <ip>".to_string());
                    }
                    payload.insert("ip".into(), Value::String(tail[0].clone()));
                    Ok(BuiltConsoleRpc {
                        action: "ip_hygiene.release_quarantine".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "dossier" => {
                    let ip = tail
                        .first()
                        .ok_or_else(|| "`ip-hygiene dossier` requires <ip>".to_string())?
                        .clone();
                    payload.insert("ip".into(), Value::String(ip));
                    let mut expected_country: Option<String> = None;
                    let mut i = 1usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--expected-country" => {
                                expected_country = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| {
                                            "`--expected-country` requires a country code"
                                                .to_string()
                                        })?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--expected-city" => {
                                let city = tail.get(i + 1).ok_or_else(|| {
                                    "`--expected-city` requires a city name".to_string()
                                })?;
                                payload.insert("expected_city".into(), Value::String(city.clone()));
                                i += 2;
                            }
                            other => return Err(format!("unknown flag `{other}`")),
                        }
                    }
                    let cc = expected_country.ok_or_else(|| {
                        "`ip-hygiene dossier` requires `--expected-country <CC>`".to_string()
                    })?;
                    payload.insert("expected_country".into(), Value::String(cc));
                    Ok(BuiltConsoleRpc {
                        action: "ip_hygiene.correction_dossier".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "record-submission" => {
                    let ip = tail
                        .first()
                        .ok_or_else(|| "`ip-hygiene record-submission` requires <ip>".to_string())?
                        .clone();
                    payload.insert("ip".into(), Value::String(ip));
                    let mut provider: Option<String> = None;
                    let mut note: Option<String> = None;
                    let mut i = 1usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--provider" => {
                                provider = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--provider` requires a value".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--note" => {
                                note = Some(
                                    tail.get(i + 1)
                                        .ok_or_else(|| "`--note` requires a value".to_string())?
                                        .clone(),
                                );
                                i += 2;
                            }
                            other => return Err(format!("unknown flag `{other}`")),
                        }
                    }
                    let provider = provider.ok_or_else(|| {
                        "`ip-hygiene record-submission` requires `--provider <name>`".to_string()
                    })?;
                    let note = note.ok_or_else(|| {
                        "`ip-hygiene record-submission` requires `--note <text>`".to_string()
                    })?;
                    payload.insert("provider".into(), Value::String(provider));
                    payload.insert("reference_note".into(), Value::String(note));
                    Ok(BuiltConsoleRpc {
                        action: "ip_hygiene.record_submission".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                other => Err(format!("unknown `ip-hygiene` subcommand `{other}`")),
            }
        }
        "shield" => {
            let sub = args
                .first()
                .map(String::as_str)
                .ok_or_else(|| "missing `shield` subcommand".to_string())?;
            let tail = &args[1..];
            match sub {
                "status" => {
                    let mut i = 0usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--slot" => {
                                let s = tail
                                    .get(i + 1)
                                    .ok_or_else(|| "`--slot` requires <slot_id>".to_string())?;
                                payload.insert("slot_id".into(), Value::String(s.clone()));
                                i += 2;
                            }
                            other => return Err(format!("unknown flag `{other}`")),
                        }
                    }
                    Ok(BuiltConsoleRpc {
                        action: "shield.status".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "set-level" => {
                    let level = tail
                        .first()
                        .ok_or_else(|| {
                            "`shield set-level` requires <off|standard|paranoid>".to_string()
                        })?
                        .clone();
                    if !matches!(level.as_str(), "off" | "standard" | "paranoid") {
                        return Err(format!(
                            "invalid shield level `{level}` (expected off|standard|paranoid)"
                        ));
                    }
                    payload.insert("level".into(), Value::String(level));
                    let mut i = 1usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--slot" => {
                                let s = tail
                                    .get(i + 1)
                                    .ok_or_else(|| "`--slot` requires <slot_id>".to_string())?;
                                payload.insert("slot_id".into(), Value::String(s.clone()));
                                i += 2;
                            }
                            other => return Err(format!("unknown flag `{other}`")),
                        }
                    }
                    Ok(BuiltConsoleRpc {
                        action: "shield.set_level".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                other => Err(format!("unknown `shield` subcommand `{other}`")),
            }
        }
        "policy-packs" => {
            let sub = args
                .first()
                .map(String::as_str)
                .ok_or_else(|| "missing `policy-packs` subcommand".to_string())?;
            let tail = &args[1..];
            match sub {
                "list" => {
                    if !tail.is_empty() {
                        return Err("`policy-packs list` takes no extra arguments".to_string());
                    }
                    Ok(BuiltConsoleRpc {
                        action: "policy_packs.list".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                "apply" => {
                    let pack_id = tail
                        .first()
                        .ok_or_else(|| "`policy-packs apply` requires <pack_id>".to_string())?
                        .clone();
                    payload.insert("pack_id".into(), Value::String(pack_id));
                    let mut i = 1usize;
                    while i < tail.len() {
                        match tail[i].as_str() {
                            "--slot" => {
                                let s = tail
                                    .get(i + 1)
                                    .ok_or_else(|| "`--slot` requires <slot_id>".to_string())?;
                                payload.insert("slot_id".into(), Value::String(s.clone()));
                                i += 2;
                            }
                            "--file" => {
                                let p = tail
                                    .get(i + 1)
                                    .ok_or_else(|| "`--file` requires a JSON path".to_string())?;
                                let raw = read_bounded_text_source(Some(p), false, None)?;
                                let custom: Value = serde_json::from_str(&raw)
                                    .map_err(|e| format!("invalid custom policy pack JSON: {e}"))?;
                                payload.insert("custom_pack".into(), custom);
                                i += 2;
                            }
                            other => return Err(format!("unknown flag `{other}`")),
                        }
                    }
                    Ok(BuiltConsoleRpc {
                        action: "policy_packs.apply".into(),
                        payload,
                        timeout_secs: 15,
                        contains_secrets: false,
                    })
                }
                other => Err(format!("unknown `policy-packs` subcommand `{other}`")),
            }
        }
        other => Err(format!("unsupported subcommand `{other}`")),
    }
}

fn resolve_console_socket_path(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    if let Some(env_sock) = env::var_os("CFC_CONSOLE_SOCKET").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(env_sock));
    }
    let (_, support) = resolve_home_and_support().map_err(|e| e.message)?;
    Ok(support.join(CONSOLE_V2_SOCKET_NAME))
}

fn execute_console_v2_rpc(
    sock_path: &Path,
    mut rpc: BuiltConsoleRpc,
) -> Result<(bool, Value), String> {
    let mut stream = UnixStream::connect(sock_path).map_err(|e| {
        format!(
            "failed to connect to console-v2 socket `{}`: {e}",
            sock_path.display()
        )
    })?;
    let timeout = Duration::from_secs(rpc.timeout_secs);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    // 1. Complete `hello` handshake.
    let hello = json!({
        "v": 2,
        "id": 1,
        "action": "hello",
        "console_version": concat!("cfc-cli/", env!("CARGO_PKG_VERSION")),
        "capabilities": []
    });
    let mut hello_bytes =
        serde_json::to_vec(&hello).map_err(|e| format!("serialize hello failed: {e}"))?;
    hello_bytes.push(b'\n');
    stream
        .write_all(&hello_bytes)
        .map_err(|e| format!("write hello failed: {e}"))?;

    let mut session_id = String::new();
    for _ in 0..32 {
        let line = recv_bounded_line(&stream, MAX_CONSOLE_CLI_REPLY_BYTES)
            .map_err(|_| "failed to read hello reply from console-v2.sock".to_string())?;
        let val: Value = serde_json::from_slice(&line)
            .map_err(|e| format!("invalid JSON during hello handshake: {e}"))?;
        let evt = val.get("event").and_then(Value::as_str).unwrap_or("");
        if evt == "attached" {
            session_id = val
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing session_id in attached event".to_string())?
                .to_string();
            break;
        }
        if evt == "reply" || evt == "error" {
            let msg = val
                .pointer("/error/message")
                .or_else(|| val.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("console-v2 handshake rejected");
            return Err(msg.to_string());
        }
    }
    if session_id.is_empty() {
        return Err("console-v2 handshake did not return attached event".to_string());
    }

    // 2. Send actual RPC request with id=2 and verified session_id.
    let mut req_obj = serde_json::Map::new();
    req_obj.insert("v".into(), Value::from(2));
    req_obj.insert("id".into(), Value::from(2));
    req_obj.insert("action".into(), Value::String(rpc.action.clone()));
    req_obj.insert("session_id".into(), Value::String(session_id.clone()));
    for (k, v) in std::mem::take(&mut rpc.payload) {
        req_obj.insert(k, v);
    }
    let mut req_val = Value::Object(req_obj);
    let ser_res = serde_json::to_vec(&req_val).map_err(|e| format!("serialize rpc failed: {e}"));
    if rpc.contains_secrets {
        volatile_zeroize_json_value(&mut req_val);
    }
    let mut req_bytes = ser_res?;
    req_bytes.push(b'\n');
    let write_res = stream.write_all(&req_bytes);
    if rpc.contains_secrets {
        volatile_zeroize_vec(&mut req_bytes);
    }
    volatile_zeroize_string(&mut session_id);
    write_res.map_err(|e| format!("write RPC request failed: {e}"))?;

    // 3. Read reply for id == 2 (skipping periodic status broadcasts).
    for _ in 0..64 {
        let line = recv_bounded_line(&stream, MAX_CONSOLE_CLI_REPLY_BYTES)
            .map_err(|_| "failed to read RPC reply from console-v2.sock".to_string())?;
        let val: Value = serde_json::from_slice(&line)
            .map_err(|e| format!("invalid JSON reply from console-v2.sock: {e}"))?;
        let evt = val.get("event").and_then(Value::as_str).unwrap_or("");
        if evt == "reply" && val.get("id").and_then(Value::as_u64) == Some(2) {
            let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(false);
            if ok {
                return Ok((true, val.get("data").cloned().unwrap_or(Value::Null)));
            }
            return Ok((false, val.get("error").cloned().unwrap_or(val)));
        }
        if evt == "error" {
            return Ok((false, val));
        }
    }
    Err("timed out waiting for console-v2 reply".to_string())
}

fn run_console_rpc_cli(subcommand: &str, args: &[String]) -> ExitCode {
    if args.is_empty()
        || args.iter().any(|a| a == "-h" || a == "--help")
        || args.first().map(String::as_str) == Some("help")
    {
        println!("{}", console_subcommand_usage(subcommand));
        return ExitCode::SUCCESS;
    }

    let (sock_override, rest) = match extract_socket_override(args) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("error: {err}\n{}", console_subcommand_usage(subcommand));
            return ExitCode::from(2);
        }
    };
    if rest.is_empty() {
        println!("{}", console_subcommand_usage(subcommand));
        return ExitCode::SUCCESS;
    }

    let rpc = match build_console_rpc(subcommand, &rest) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}\n{}", console_subcommand_usage(subcommand));
            return ExitCode::from(2);
        }
    };

    let sock_path = match resolve_console_socket_path(sock_override) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("{}", json!({"ok": false, "error": err}));
            return ExitCode::from(1);
        }
    };

    match execute_console_v2_rpc(&sock_path, rpc) {
        Ok((true, data)) => {
            match serde_json::to_string_pretty(&data) {
                Ok(out) => println!("{out}"),
                Err(_) => println!("{data}"),
            }
            ExitCode::SUCCESS
        }
        Ok((false, err_val)) => {
            match serde_json::to_string_pretty(&err_val) {
                Ok(out) => eprintln!("{out}"),
                Err(_) => eprintln!("{err_val}"),
            }
            ExitCode::from(1)
        }
        Err(err) => {
            eprintln!("{}", json!({"ok": false, "error": err}));
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------------------
// Process Identity, Peer Authentication & Home/Support Discovery
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcessIdentity {
    uid: u32,
    euid: u32,
    gid: u32,
    egid: u32,
}

fn current_identity() -> ProcessIdentity {
    // SAFETY: Standard POSIX getters with no preconditions.
    unsafe {
        ProcessIdentity {
            uid: libc::getuid(),
            euid: libc::geteuid(),
            gid: libc::getgid(),
            egid: libc::getegid(),
        }
    }
}

fn protected_gid_for_uid(uid: u32) -> Result<u32, Refused> {
    if uid == 0 {
        return Err(Refused::user("Claude Code 进程身份不符合保护要求"));
    }
    uid.checked_add(PROTECTED_GID_OFFSET)
        .ok_or_else(|| Refused::user("Claude Code 进程身份不符合保护要求"))
}

fn verify_protected_identity(id: ProcessIdentity) -> Result<(), Refused> {
    let expected_gid = protected_gid_for_uid(id.uid)?;
    if id.euid != id.uid || id.gid != expected_gid || id.egid != expected_gid {
        return Err(Refused::user("Claude Code 进程身份不符合保护要求"));
    }
    Ok(())
}

fn current_process_is_protected() -> bool {
    verify_protected_identity(current_identity()).is_ok()
}

fn resolve_home_and_support() -> Result<(PathBuf, PathBuf), Refused> {
    if let Some(raw) = env::var_os("HOME") {
        let p = PathBuf::from(raw);
        if p.is_absolute() && !p.as_os_str().is_empty() {
            let support = p.join("Library/Application Support/ClashForClaude");
            return Ok((p, support));
        }
    }
    let uid = current_identity().uid;
    // SAFETY: `getpwuid` returns a pointer to static libc memory or NULL; we copy
    // immediately before any other passwd calls on this thread.
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        return Err(Refused::unavailable());
    }
    let dir_ptr = unsafe { (*pw).pw_dir };
    if dir_ptr.is_null() {
        return Err(Refused::unavailable());
    }
    let dir_bytes = unsafe { CStr::from_ptr(dir_ptr) }.to_bytes();
    let home = PathBuf::from(OsStr::from_bytes(dir_bytes));
    if !home.is_absolute() {
        return Err(Refused::unavailable());
    }
    let support = home.join("Library/Application Support/ClashForClaude");
    Ok((home, support))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeerIds {
    uid: u32,
    gid: u32,
    pid: u32,
}

fn inspect_unix_peer_ids(fd: RawFd) -> Result<PeerIds, Refused> {
    if fd < 0 {
        return Err(Refused::user("无法验证本地网关或启动器身份"));
    }
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: Valid aligned pointers for `getpeereid`.
    if unsafe { libc::getpeereid(fd, &mut euid, &mut egid) } != 0 {
        return Err(Refused::user("无法验证本地网关或启动器身份"));
    }

    let mut pid: libc::pid_t = 0;
    let mut pid_len = size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `pid` is writable for `pid_len` bytes on Darwin `SOL_LOCAL/LOCAL_PEERPID`.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut pid_len,
        )
    } != 0
        || pid_len as usize != size_of::<libc::pid_t>()
        || pid <= 1
    {
        return Err(Refused::user("无法验证本地网关或启动器身份"));
    }

    Ok(PeerIds {
        uid: euid,
        gid: egid,
        pid: pid as u32,
    })
}

fn check_unix_peer(
    fd: RawFd,
    expected_uid: u32,
    expected_pid: Option<u32>,
    expected_gid: Option<u32>,
    forbid_gid: Option<u32>,
) -> Result<PeerIds, Refused> {
    let peer = inspect_unix_peer_ids(fd)?;
    if peer.uid != expected_uid {
        return Err(Refused::user("无法验证本地网关或启动器身份"));
    }
    if let Some(gid) = expected_gid {
        if peer.gid != gid {
            return Err(Refused::user("无法验证本地网关或启动器身份"));
        }
    }
    if let Some(bad_gid) = forbid_gid {
        if peer.gid == bad_gid {
            return Err(Refused::user("无法验证本地网关或启动器身份"));
        }
    }
    if let Some(pid) = expected_pid {
        if peer.pid != pid {
            return Err(Refused::user("无法验证本地网关或启动器身份"));
        }
    }
    Ok(peer)
}

/// Read a single bounded `\n`-terminated line from a connected `AF_UNIX` stream
/// using `MSG_PEEK` + exact `read` so ZERO bytes past `\n` are consumed into
/// userspace buffers (critical when binary signal bytes follow JSON on the same socket).
fn recv_bounded_line(stream: &UnixStream, max_bytes: usize) -> Result<Vec<u8>, Refused> {
    let fd = stream.as_raw_fd();
    let mut out = Vec::new();
    let mut peek_buf = [0u8; 4096];

    loop {
        let remaining_budget = max_bytes.saturating_add(1).saturating_sub(out.len());
        if remaining_budget == 0 {
            return Err(Refused::unavailable());
        }
        let want = peek_buf.len().min(remaining_budget);
        let peeked = loop {
            // SAFETY: `peek_buf` is valid for `want` bytes.
            let n = unsafe {
                libc::recv(
                    fd,
                    peek_buf.as_mut_ptr().cast::<libc::c_void>(),
                    want,
                    libc::MSG_PEEK,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(Refused::unavailable());
            }
            break n as usize;
        };

        if peeked == 0 {
            return Err(Refused::unavailable());
        }

        let newline_pos = peek_buf[..peeked].iter().position(|&b| b == b'\n');
        let consume_len = match newline_pos {
            Some(pos) => pos + 1,
            None => peeked,
        };

        if out.len() + consume_len > max_bytes + 1 {
            return Err(Refused::unavailable());
        }

        let start = out.len();
        out.resize(start + consume_len, 0);
        let mut filled = 0usize;
        while filled < consume_len {
            // SAFETY: Slice `&mut out[start + filled..start + consume_len]` is valid.
            let n = unsafe {
                libc::recv(
                    fd,
                    out[start + filled..].as_mut_ptr().cast::<libc::c_void>(),
                    consume_len - filled,
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(Refused::unavailable());
            }
            if n == 0 {
                return Err(Refused::unavailable());
            }
            filled += n as usize;
        }

        if newline_pos.is_some() {
            // Strip trailing `\n` (and optional `\r`).
            if out.last() == Some(&b'\n') {
                out.pop();
            }
            if out.len() > max_bytes {
                return Err(Refused::unavailable());
            }
            return Ok(out);
        }

        if out.len() > max_bytes {
            return Err(Refused::unavailable());
        }
    }
}

fn write_all_eintr(stream: &mut UnixStream, mut data: &[u8]) -> Result<(), Refused> {
    while !data.is_empty() {
        match stream.write(data) {
            Ok(0) => return Err(Refused::unavailable()),
            Ok(n) => data = &data[n..],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Refused::unavailable()),
        }
    }
    let _ = stream.flush();
    Ok(())
}

fn send_json_line<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<(), Refused> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| Refused::internal("Serialize"))?;
    bytes.push(b'\n');
    write_all_eintr(stream, &bytes)
}

// ---------------------------------------------------------------------------
// Section A: `--proxy-panel` Chrome NativeMessagingHost Bridge
// ---------------------------------------------------------------------------

/// Strictly closed 5-action allowlist for `--proxy-panel` (§2.3).
/// Any other action (`import`, `set_mode`, `rollback`, `trust_failover`,
/// `code-listen`, `code-start`, etc.) or unknown field is rejected locally
/// before touching `proxy-panel.sock`.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", deny_unknown_fields)]
enum PanelBridgeCommand {
    #[serde(rename = "status")]
    Status {},
    #[serde(rename = "block")]
    Block {},
    #[serde(rename = "resume")]
    Resume {},
    #[serde(rename = "list")]
    List {},
    #[serde(rename = "select")]
    Select { group: String, node: String },
}

#[cfg(test)]
fn validate_panel_identifier(field: &str, value: &str) -> Result<(), Refused> {
    if value.is_empty() || value.len() > MAX_PANEL_IDENTIFIER_BYTES {
        return Err(Refused::user(format!("无效的代理组或节点 ({field})")));
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Refused::user(format!("无效的代理组或节点 ({field})")));
    }
    Ok(())
}

/// Strictly parse incoming NativeMessagingHost JSON payload and enforce the
/// 5-primitive allowlist (`status`, `block`, `resume`, `list`, `select`).
#[cfg(test)]
fn parse_panel_native_request(raw: &[u8]) -> Result<PanelBridgeCommand, Refused> {
    if raw.is_empty() || raw.len() > MAX_PANEL_MESSAGE_BYTES {
        return Err(Refused::user(PROXY_PANEL_TOO_LARGE_MSG));
    }
    let canonical = parse_strict_json_bytes(raw)
        .map_err(|_| Refused::user(PROXY_PANEL_UNSUPPORTED_MSG))?;
    let val = canonical
        .to_json_value()
        .map_err(|_| Refused::user(PROXY_PANEL_UNSUPPORTED_MSG))?;

    let action = val
        .as_object()
        .and_then(|m| m.get("action"))
        .and_then(Value::as_str);
    match action {
        Some("status" | "block" | "resume" | "list" | "select") => {}
        _ => return Err(Refused::user(PROXY_PANEL_UNSUPPORTED_MSG)),
    }

    let cmd: PanelBridgeCommand = serde_json::from_value(val)
        .map_err(|_| Refused::user(PROXY_PANEL_UNSUPPORTED_MSG))?;
    if let PanelBridgeCommand::Select {
        ref group,
        ref node,
    } = cmd
    {
        validate_panel_identifier("group", group)?;
        validate_panel_identifier("node", node)?;
    }
    Ok(cmd)
}

/// Derive Chromium's deterministic 32-char `a..p` extension ID from
/// `ProxyPanel/manifest.json`'s base64-encoded public `"key"` (matching
/// `Sources/proxy_panel.py::extension_id`).
#[cfg(test)]
fn compute_extension_id(extension_dir: &Path) -> Result<String, Refused> {
    let manifest_path = extension_dir.join("manifest.json");
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&manifest_path)
        .map_err(|_| Refused::user(PROXY_PANEL_DENIED_MSG))?;
    let meta = file
        .metadata()
        .map_err(|_| Refused::user(PROXY_PANEL_DENIED_MSG))?;
    if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > MAX_MANIFEST_BYTES {
        return Err(Refused::user(PROXY_PANEL_DENIED_MSG));
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut raw)
        .map_err(|_| Refused::user(PROXY_PANEL_DENIED_MSG))?;

    let parsed: Value =
        serde_json::from_slice(&raw).map_err(|_| Refused::user(PROXY_PANEL_DENIED_MSG))?;
    let key_b64 = parsed
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| Refused::user(PROXY_PANEL_DENIED_MSG))?;
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(key_b64)
        .map_err(|_| Refused::user(PROXY_PANEL_DENIED_MSG))?;

    let digest = Sha256::digest(&key_bytes);
    let mut id = String::with_capacity(32);
    for byte in &digest[..16] {
        id.push((b'a' + (byte >> 4)) as char);
        id.push((b'a' + (byte & 0x0f)) as char);
    }
    Ok(id)
}

fn default_proxy_panel_extension_dir(home: &Path) -> PathBuf {
    home.join("Applications/Clash Chromium.app/Contents/Resources/ProxyPanel")
}

/// Write one Chrome NativeMessagingHost frame: `[len: u32 LE][payload <= 1 MiB]`.
fn write_native_messaging_frame(writer: &mut dyn Write, payload: &[u8]) -> io::Result<()> {
    let final_bytes = if payload.len() > MAX_PANEL_RESPONSE_BYTES {
        PROXY_PANEL_RESPONSE_TOO_LARGE_JSON.as_bytes()
    } else {
        payload
    };
    let len_le = (final_bytes.len() as u32).to_le_bytes();
    writer.write_all(&len_le)?;
    writer.write_all(final_bytes)?;
    writer.flush()
}

fn panel_error_json_bytes(message: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "ok": false,
        "error": message,
    }))
    .unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"internal error\"}".to_vec())
}

#[derive(Debug, Clone)]
struct ProxyPanelConfig {
    extension_dir: PathBuf,
    panel_socket: PathBuf,
    identity: ProcessIdentity,
    require_protected_gid: bool,
    forbid_protected_server_gid: bool,
}

fn run_proxy_panel_io(
    origin_arg: Option<&str>,
    cfg: &ProxyPanelConfig,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
) -> io::Result<()> {
    let bridge_cfg = cfc_gateway::console::native_messaging::NativePanelBridgeConfig {
        extension_dir: cfg.extension_dir.clone(),
        panel_socket: cfg.panel_socket.clone(),
        identity: cfc_gateway::console::native_messaging::NativePanelIdentity {
            uid: cfg.identity.uid,
            euid: cfg.identity.euid,
            gid: cfg.identity.gid,
            egid: cfg.identity.egid,
        },
        require_protected_gid: cfg.require_protected_gid,
        forbid_protected_server_gid: cfg.forbid_protected_server_gid,
    };
    cfc_gateway::console::native_messaging::run_proxy_panel_bridge_io(
        origin_arg,
        &bridge_cfg,
        stdin,
        stdout,
    )
}

fn run_proxy_panel_cli(origin_arg: Option<&str>) -> ExitCode {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();

    let Ok((home, support)) = resolve_home_and_support() else {
        let _ = write_native_messaging_frame(&mut stdout, &panel_error_json_bytes(PROXY_PANEL_DENIED_MSG));
        return ExitCode::SUCCESS;
    };

    let cfg = ProxyPanelConfig {
        extension_dir: default_proxy_panel_extension_dir(&home),
        panel_socket: support.join(PROXY_PANEL_SOCKET_NAME),
        identity: current_identity(),
        require_protected_gid: true,
        forbid_protected_server_gid: true,
    };

    match run_proxy_panel_io(origin_arg, &cfg, &mut stdin, &mut stdout) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}

// ---------------------------------------------------------------------------
// Section B: `--connect-claude` (`status` / `schedule` / `restore`)
// ---------------------------------------------------------------------------

fn installed_bundle_supports_binding(binding: &ClaudeBinding) -> bool {
    let Some(resources_dir) = binding.command.parent() else {
        return false;
    };
    let command_ok = fs::symlink_metadata(&binding.command)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
        && path_is_executable(&binding.command);
    if !command_ok {
        return false;
    }
    let native_cli = resources_dir
        .parent()
        .map(|contents| contents.join("MacOS/cfc-cli"))
        .map(|p| {
            fs::symlink_metadata(&p)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
                && path_is_executable(&p)
        })
        .unwrap_or(false);
    let legacy_py = resources_dir.join("claude_binding.py").is_file();
    native_cli || legacy_py
}

fn run_connect_claude_with<F>(
    op: ConnectClaudeOp,
    home: &Path,
    support: &Path,
    euid: u32,
    verify_binary: F,
    out: &mut dyn Write,
) -> Result<(), Refused>
where
    F: Fn(&Path) -> Result<PathBuf, Refused>,
{
    if euid == 0 {
        return Err(Refused::user("请使用当前登录用户运行"));
    }
    let binding = ClaudeBinding::new(home, support);

    match op {
        ConnectClaudeOp::Restore => {
            if binding.requested() {
                binding
                    .apply(true)
                    .map_err(|e| Refused::user(e.to_string()))?;
            }
            let _ = writeln!(out, "已取消本机 Claude Code 接入，普通入口不会自动获得保护");
            return Ok(());
        }
        ConnectClaudeOp::Schedule => {
            if !installed_bundle_supports_binding(&binding) {
                return Err(Refused::user("请先安装支持本机接入的 Clash Monitor"));
            }
            let target = binding.binary();
            let verified = verify_binary(&target)?;
            let _ = writeln!(out, "已验证 Anthropic 签名 {}", verified.display());
            binding
                .schedule()
                .map_err(|e| Refused::user(e.to_string()))?;
        }
        ConnectClaudeOp::Status => {}
    }

    if !binding.requested() {
        let _ = writeln!(out, "未设置本机接入");
        return Ok(());
    }

    binding
        .check_receipt()
        .map_err(|e| Refused::user(e.to_string()))?;
    binding
        .validate(false)
        .map_err(|e| Refused::user(e.to_string()))?;

    let state_line = if binding.connected() {
        "本机命令已指向保护入口"
    } else {
        "等待下次手动启动 Clash Monitor 时接入"
    };
    let _ = writeln!(out, "{state_line}");
    let _ = writeln!(out, "原始链接记录 {}", binding.record.display());
    Ok(())
}

fn run_connect_claude_cli(op: ConnectClaudeOp) -> ExitCode {
    let Ok((home, support)) = resolve_home_and_support() else {
        eprintln!("无法确定当前用户主目录");
        return ExitCode::from(1);
    };
    let euid = current_identity().euid;
    let mut stdout = io::stdout().lock();
    match run_connect_claude_with(
        op,
        &home,
        &support,
        euid,
        |binary| resolve_verified_executable(&home, &support, "", Some(binary), verify_codesign_cli),
        &mut stdout,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------------------
// Section C: Anthropic Signature Verification, Candidate Discovery & Snapshot
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

fn file_fingerprint(path: &Path) -> Result<FileFingerprint, Refused> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| Refused::user("拒绝重定向或具有特殊权限的 Claude 可执行文件"))?;
    let mode = meta.mode();
    let is_reg = (mode & libc::S_IFMT as u32) == libc::S_IFREG as u32;
    let has_special_bits = (mode & (libc::S_ISUID as u32 | libc::S_ISGID as u32)) != 0;
    if !is_reg || has_special_bits {
        return Err(Refused::user("拒绝重定向或具有特殊权限的 Claude 可执行文件"));
    }
    Ok(FileFingerprint {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.size(),
        mtime: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        ctime: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
    })
}

fn path_is_executable(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated string.
    unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
}

fn run_bounded_tool(
    program: &str,
    args: &[&OsStr],
    timeout_ns: u64,
) -> Result<bool, Refused> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Refused::internal("ToolSpawn"))?;

    let deadline = monotonic_now_ns().saturating_add(timeout_ns);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status.success()),
            Ok(None) => {
                if monotonic_now_ns() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(false);
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(false);
            }
        }
    }
}

fn verify_codesign_with_timeout(path: &Path, timeout_ns: u64) -> Result<bool, Refused> {
    let req_arg = format!("-R={}", claude_cli_codesign_requirement());
    let args: [&OsStr; 4] = [
        OsStr::new("--verify"),
        OsStr::new("--strict"),
        OsStr::new(&req_arg),
        path.as_os_str(),
    ];
    run_bounded_tool("/usr/bin/codesign", &args, timeout_ns)
}

fn verify_codesign_cli(path: &Path) -> Result<bool, Refused> {
    verify_codesign_with_timeout(path, CODESIGN_TIMEOUT_NS)
}

fn parse_semver_triple(name: &str) -> Option<(u64, u64, u64)> {
    let mut parts = name.split('.');
    let a = parts.next()?;
    let b = parts.next()?;
    let c = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if [a, b, c]
        .iter()
        .any(|seg| seg.is_empty() || !seg.bytes().all(|ch| ch.is_ascii_digit()))
    {
        return None;
    }
    Some((a.parse().ok()?, b.parse().ok()?, c.parse().ok()?))
}

fn which_claude(path_env: &str) -> Option<PathBuf> {
    for dir in env::split_paths(path_env) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join("claude");
        if candidate.is_file() && path_is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Discover Claude Code CLI candidate binaries in exact `Sources/claude_cli.py` order.
fn discover_claude_candidates(
    home: &Path,
    support: &Path,
    path_env: &str,
) -> Result<Vec<PathBuf>, Refused> {
    let binding = ClaudeBinding::new(home, support);
    if binding.requested() {
        binding
            .check_receipt()
            .map_err(|e| Refused::user(e.to_string()))?;
        // Bound install: follow the original npm link across updates and NEVER
        // silently switch to Desktop or PATH.
        return Ok(vec![binding.binary()]);
    }

    let mut out = Vec::new();
    if let Some(found) = which_claude(path_env) {
        out.push(found);
    }
    for prefix in [
        home.join(".local"),
        home.join("homebrew"),
        PathBuf::from("/opt/homebrew"),
        PathBuf::from("/usr/local"),
    ] {
        out.push(prefix.join("bin/claude"));
    }

    let desktop_root = home.join("Library/Application Support/Claude/claude-code");
    if let Ok(entries) = fs::read_dir(&desktop_root) {
        let mut versions: Vec<((u64, u64, u64), PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            if let Some(name_str) = file_name.to_str() {
                if let Some(ver) = parse_semver_triple(name_str) {
                    versions.push((ver, entry.path()));
                }
            }
        }
        versions.sort_by(|a, b| b.0.cmp(&a.0));
        for (_, version_dir) in versions {
            if let Ok(builds) = fs::read_dir(&version_dir) {
                let mut build_paths: Vec<PathBuf> = builds
                    .flatten()
                    .map(|e| e.path().join("claude.app/Contents/MacOS/claude"))
                    .collect();
                build_paths.sort();
                out.extend(build_paths);
            }
        }
    }

    Ok(out)
}

fn resolve_verified_executable<F>(
    home: &Path,
    support: &Path,
    path_env: &str,
    explicit_source: Option<&Path>,
    mut verifier: F,
) -> Result<PathBuf, Refused>
where
    F: FnMut(&Path) -> Result<bool, Refused>,
{
    let candidates = match explicit_source {
        Some(src) => vec![src.to_path_buf()],
        None => discover_claude_candidates(home, support, path_env)?,
    };

    let mut seen: HashSet<PathBuf> = HashSet::new();
    for item in candidates {
        let Ok(binary) = fs::canonicalize(&item) else {
            continue;
        };
        if !seen.insert(binary.clone()) {
            continue;
        }
        if !binary.is_file() || !path_is_executable(&binary) {
            continue;
        }
        let Ok(before) = file_fingerprint(&binary) else {
            continue;
        };
        let verified = match verifier(&binary) {
            Ok(ok) => ok,
            Err(_) => continue,
        };
        if verified {
            let after = file_fingerprint(&binary)?;
            if before != after {
                return Err(Refused::user("Claude Code 验证期间发生更新，已拒绝启动"));
            }
            return Ok(binary);
        }
    }

    Err(Refused::user(
        "未找到通过 Anthropic 签名验证的原生 Claude Code，请安装官方 CLI。",
    ))
}

fn select_claude_command<F>(
    home: &Path,
    support: &Path,
    path_env: &str,
    args: &[String],
    verifier: F,
) -> Result<(PathBuf, Vec<String>), Refused>
where
    F: FnMut(&Path) -> Result<bool, Refused>,
{
    if args.first().map(String::as_str) != Some("--cm-executable") {
        let binary = resolve_verified_executable(home, support, path_env, None, verifier)?;
        return Ok((binary, args.to_vec()));
    }
    let Some(custom) = args.get(1) else {
        return Err(Refused::user("--cm-executable 需要 Claude Code 原生程序的绝对路径"));
    };
    let custom_path = Path::new(custom);
    if !custom_path.is_absolute() {
        return Err(Refused::user("--cm-executable 需要 Claude Code 原生程序的绝对路径"));
    }
    let binary = resolve_verified_executable(home, support, "", Some(custom_path), verifier)?;
    Ok((binary, args[2..].to_vec()))
}

/// Build the child process environment enforcing local loopback proxy routing
/// and stripping all preexisting `*_proxy` variables (`vpn_check.py`).
fn build_application_environment(
    source: &BTreeMap<String, String>,
    port: u16,
    home: &Path,
) -> Result<BTreeMap<String, String>, Refused> {
    if port == 0 {
        return Err(Refused::user("无效的网关端口"));
    }
    let mut env_out = BTreeMap::new();
    for (k, v) in source {
        if k.to_ascii_lowercase().ends_with("_proxy") || k == ENV_INVOKED_AS {
            continue;
        }
        env_out.insert(k.clone(), v.clone());
    }
    let proxy = format!("http://127.0.0.1:{port}");
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        env_out.insert(key.to_string(), proxy.clone());
    }
    env_out.insert("NO_PROXY".to_string(), String::new());
    env_out.insert("no_proxy".to_string(), String::new());
    env_out.insert("HOME".to_string(), home.to_string_lossy().into_owned());
    Ok(env_out)
}

// ---------------------------------------------------------------------------
// Protected Execution Directory & Published CLI Snapshot (`claude_runtime.py`)
// ---------------------------------------------------------------------------

fn santa_root_path(uid: u32) -> Result<PathBuf, Refused> {
    if !(500..2500).contains(&uid) {
        return Err(Refused::user("用户编号异常"));
    }
    Ok(PathBuf::from(format!("/private/var/ClashMonitor-{uid}")))
}

fn santa_public_path(uid: u32) -> Result<PathBuf, Refused> {
    if !(500..2500).contains(&uid) {
        return Err(Refused::user("用户编号异常"));
    }
    Ok(PathBuf::from(format!(
        "/private/var/ClashMonitor-{uid}-verified-cli"
    )))
}

fn is_restricted_dir(folder: &Path, uid: u32) -> bool {
    let Ok(expected_gid) = protected_gid_for_uid(uid) else {
        return false;
    };
    let Ok(meta) = fs::symlink_metadata(folder) else {
        return false;
    };
    meta.file_type().is_dir()
        && meta.uid() == 0
        && meta.gid() == expected_gid
        && (meta.mode() & 0o7777) == 0o770
}

fn validate_santa_root(uid: u32) -> Result<PathBuf, Refused> {
    let folder = santa_root_path(uid)?;
    if !is_restricted_dir(&folder, uid) || fs::canonicalize(&folder).ok().as_deref() != Some(&folder)
    {
        return Err(Refused::user("Santa 专用目录权限异常"));
    }
    Ok(folder)
}

fn validate_santa_public(uid: u32) -> Result<PathBuf, Refused> {
    let folder = santa_public_path(uid)?;
    let meta = fs::symlink_metadata(&folder).map_err(|_| Refused::user("只读 CLI 目录权限异常"))?;
    if !meta.file_type().is_dir()
        || meta.uid() != 0
        || (meta.mode() & 0o7777) != 0o755
        || fs::canonicalize(&folder).ok().as_deref() != Some(&folder)
    {
        return Err(Refused::user("只读 CLI 目录权限异常"));
    }
    Ok(folder)
}

fn protected_directory(home: &Path, id: ProcessIdentity) -> Result<Option<PathBuf>, Refused> {
    let santa_configured = santa_root_path(id.uid)
        .map(|p| fs::symlink_metadata(&p).is_ok())
        .unwrap_or(false);
    let folder = if santa_configured {
        validate_santa_root(id.uid)?
    } else {
        let desktop_cache = home.join("Library/Application Support/Claude/claude-code");
        if !is_restricted_dir(&desktop_cache, id.uid) {
            return Ok(None);
        }
        desktop_cache
    };

    verify_protected_identity(id)?;
    if fs::canonicalize(&folder).ok().as_deref() != Some(&folder) {
        return Err(Refused::user("Claude 专用执行目录或进程身份异常，已拒绝启动"));
    }
    Ok(Some(folder))
}

fn sha256_file_hex(path: &Path) -> Result<String, Refused> {
    let mut f = File::open(path).map_err(|_| Refused::internal("OpenBinary"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|_| Refused::internal("ReadBinary"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn is_app_bundle_executable(source: &Path) -> Option<PathBuf> {
    let comps: Vec<&OsStr> = source
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    if comps.len() < 3 {
        return None;
    }
    let n = comps.len();
    if comps[n - 3] != OsStr::new("Contents") || comps[n - 2] != OsStr::new("MacOS") {
        return None;
    }
    let bundle = source.parent()?.parent()?.parent()?;
    if bundle.extension() == Some(OsStr::new("app")) {
        Some(bundle.to_path_buf())
    } else {
        None
    }
}

fn validate_published_binary(binary: &Path, uid: u32) -> Result<PathBuf, Refused> {
    let root = validate_santa_public(uid)?;
    let expected_gid = protected_gid_for_uid(uid)?;
    let meta = fs::symlink_metadata(binary)
        .map_err(|_| Refused::user("CLI 签名副本的执行权限不符合专用组限制"))?;
    if !meta.file_type().is_file()
        || meta.uid() != 0
        || meta.gid() != expected_gid
        || (meta.mode() & 0o7777) != 0o754
        || !binary.starts_with(&root)
        || fs::canonicalize(binary).ok().as_deref() != Some(binary)
    {
        return Err(Refused::user("CLI 签名副本的执行权限不符合专用组限制"));
    }
    let mut cur = binary.parent();
    while let Some(parent) = cur {
        let pmeta = fs::symlink_metadata(parent)
            .map_err(|_| Refused::user("CLI 签名副本的目录权限异常"))?;
        if pmeta.uid() != 0 || (pmeta.mode() & 0o7777) != 0o755 {
            return Err(Refused::user("CLI 签名副本的目录权限异常"));
        }
        if parent == root {
            break;
        }
        cur = parent.parent();
    }
    Ok(binary.to_path_buf())
}

fn lookup_published_cli(source: &Path, home: &Path, uid: u32) -> Result<Option<PathBuf>, Refused> {
    let Ok(root_marker) = santa_root_path(uid) else {
        return Ok(None);
    };
    let Ok(pub_marker) = santa_public_path(uid) else {
        return Ok(None);
    };
    if fs::symlink_metadata(&root_marker).is_err() || !pub_marker.exists() {
        return Ok(None);
    }
    let root = validate_santa_public(uid)?;
    let rel = if is_app_bundle_executable(source).is_some() {
        PathBuf::from("claude.app/Contents/MacOS/claude")
    } else {
        PathBuf::from("claude.exe")
    };

    let before = fs::metadata(source).map_err(|_| Refused::internal("StatSource"))?;
    let digest = sha256_file_hex(source)?;
    let target = root.join(&digest).join(rel);

    let managed_native = source == home.join(GUIXU_NATIVE_REL);
    let wait_ns = if managed_native {
        PUBLISHED_WAIT_TIMEOUT_NS
    } else {
        0
    };
    let deadline = monotonic_now_ns().saturating_add(wait_ns);
    while wait_ns > 0 && !target.is_file() && monotonic_now_ns() < deadline {
        thread::sleep(Duration::from_millis(150));
    }

    let after = fs::metadata(source).map_err(|_| Refused::internal("StatSource"))?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err(Refused::user("CLI 在复核过程中发生变化"));
    }

    if target.is_file() {
        let validated = validate_published_binary(&target, uid)?;
        if !verify_codesign_with_timeout(&validated, SNAPSHOT_VERIFY_TIMEOUT_NS)? {
            return Err(Refused::user(
                "Claude 副本未通过 Anthropic 签名与标识验证，已拒绝启动",
            ));
        }
        return Ok(Some(validated));
    }
    if managed_native {
        return Err(Refused::user("新版 CLI 仍在安全复核中，请稍后重试"));
    }
    Ok(None)
}

fn random_hex_12() -> Result<String, Refused> {
    let mut bytes = [0u8; 12];
    // SAFETY: `arc4random_buf` fills `bytes` with CSPRNG bytes on macOS.
    unsafe {
        libc::arc4random_buf(bytes.as_mut_ptr().cast::<libc::c_void>(), bytes.len());
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(24);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

struct CliSnapshot {
    executable: PathBuf,
    temp_dir: Option<PathBuf>,
}

impl CliSnapshot {
    fn path(&self) -> &Path {
        &self.executable
    }
}

impl Drop for CliSnapshot {
    fn drop(&mut self) {
        if let Some(ref dir) = self.temp_dir {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn prepare_cli_snapshot(
    binary: &Path,
    home: &Path,
    id: ProcessIdentity,
    allow_protected_snapshot: bool,
) -> Result<CliSnapshot, Refused> {
    if !allow_protected_snapshot {
        return Ok(CliSnapshot {
            executable: binary.to_path_buf(),
            temp_dir: None,
        });
    }
    let Some(directory) = protected_directory(home, id)? else {
        return Ok(CliSnapshot {
            executable: binary.to_path_buf(),
            temp_dir: None,
        });
    };

    if let Some(published) = lookup_published_cli(binary, home, id.uid)? {
        return Ok(CliSnapshot {
            executable: published,
            temp_dir: None,
        });
    }

    let stage = directory.join(format!(".cm-download-{}", random_hex_12()?));
    fs::create_dir(&stage).map_err(|_| Refused::internal("CreateSnapshotDir"))?;
    let _ = fs::set_permissions(&stage, fs::Permissions::from_mode(0o700));

    let guard_cleanup = |dir: &Path| {
        let _ = fs::remove_dir_all(dir);
    };

    let (target, copy_ok) = if let Some(bundle) = is_app_bundle_executable(binary) {
        let rel = binary
            .strip_prefix(&bundle)
            .map_err(|_| {
                guard_cleanup(&stage);
                Refused::user("Claude Code 副本路径异常")
            })?;
        let dest_bundle = stage.join("claude.app");
        let target = dest_bundle.join(rel);
        let ok = run_bounded_tool(
            "/bin/cp",
            &[
                OsStr::new("-cRP"),
                bundle.as_os_str(),
                dest_bundle.as_os_str(),
            ],
            SNAPSHOT_COPY_TIMEOUT_NS,
        )?;
        (target, ok)
    } else {
        let target = stage.join("claude");
        let ok = run_bounded_tool(
            "/bin/cp",
            &[OsStr::new("-c"), binary.as_os_str(), target.as_os_str()],
            SNAPSHOT_COPY_TIMEOUT_NS,
        )?;
        (target, ok)
    };

    if !copy_ok {
        guard_cleanup(&stage);
        return Err(Refused::internal("CloneSnapshot"));
    }
    if fs::canonicalize(&target).ok().as_deref() != Some(target.as_path())
        || !path_is_executable(&target)
    {
        guard_cleanup(&stage);
        return Err(Refused::user("Claude Code 副本路径异常"));
    }
    if file_fingerprint(&target).is_err() {
        guard_cleanup(&stage);
        return Err(Refused::user("拒绝重定向或具有特殊权限的 Claude 可执行文件"));
    }
    if !verify_codesign_with_timeout(&target, SNAPSHOT_VERIFY_TIMEOUT_NS)? {
        guard_cleanup(&stage);
        return Err(Refused::user(
            "Claude 副本未通过 Anthropic 签名与标识验证，已拒绝启动",
        ));
    }

    Ok(CliSnapshot {
        executable: target,
        temp_dir: Some(stage),
    })
}

// ---------------------------------------------------------------------------
// Section D: SCM_RIGHTS FD Passing, Terminal Client, Broker & Worker
// ---------------------------------------------------------------------------

#[repr(C, align(8))]
struct AlignedCmsgBuf([u8; 64]);

/// Send 1-byte marker and 3 file descriptors over a Darwin `AF_UNIX` stream.
fn send_fds(sock_fd: RawFd, marker: u8, fds: [RawFd; 3]) -> Result<(), Refused> {
    let mut marker_byte = [marker];
    let mut iov = libc::iovec {
        iov_base: marker_byte.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: 1,
    };

    let payload_len = (fds.len() * size_of::<RawFd>()) as u32;
    // SAFETY: `CMSG_SPACE` computes required aligned buffer bytes for 3 `RawFd`s.
    let space = unsafe { libc::CMSG_SPACE(payload_len) } as usize;
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 64]);
    assert!(space <= cmsg_buf.0.len(), "cmsg buffer too small");

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = space as libc::socklen_t;

    // SAFETY: `msg_control` is properly aligned and sized via `CMSG_SPACE`.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(Refused::user("无法接入终端"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(payload_len) as libc::socklen_t;
        let data_ptr = libc::CMSG_DATA(cmsg);
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), data_ptr, payload_len as usize);
    }

    loop {
        // SAFETY: `msg` and its pointed-to buffers are valid for the duration of `sendmsg`.
        let rc = unsafe { libc::sendmsg(sock_fd, &msg, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Refused::user("无法接入终端"));
        }
        if rc != 1 {
            return Err(Refused::user("无法接入终端"));
        }
        return Ok(());
    }
}

/// Receive 1-byte marker (`b'C'`) and 3 file descriptors over a Darwin `AF_UNIX`
/// stream, immediately setting `FD_CLOEXEC` and rejecting non-`AF_UNIX` sockets.
fn recv_fds(sock_fd: RawFd) -> Result<(u8, [OwnedFd; 3]), Refused> {
    let mut marker_byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: marker_byte.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: 1,
    };

    let payload_len = (3 * size_of::<RawFd>()) as u32;
    // SAFETY: `CMSG_SPACE` computes aligned buffer bytes.
    let space = unsafe { libc::CMSG_SPACE(payload_len) } as usize;
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 64]);
    assert!(space <= cmsg_buf.0.len(), "cmsg buffer too small");

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = space as libc::socklen_t;

    let rc = loop {
        // SAFETY: `msg` and pointed-to buffers remain valid for the duration of `recvmsg`.
        let n = unsafe { libc::recvmsg(sock_fd, &mut msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Refused::user("无法接入终端"));
        }
        break n;
    };

    // Collect EVERY received FD immediately into `OwnedFd` so no FD can leak on error.
    let mut owned: Vec<OwnedFd> = Vec::new();
    // SAFETY: Walk Darwin cmsg chain strictly within `msg_control`/`msg_controllen`.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let header_len = libc::CMSG_LEN(0) as usize;
                let total_len = (*cmsg).cmsg_len as usize;
                if total_len >= header_len {
                    let data_bytes = total_len - header_len;
                    let fd_count = data_bytes / size_of::<RawFd>();
                    let data_ptr = libc::CMSG_DATA(cmsg);
                    for i in 0..fd_count {
                        let mut raw_fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            data_ptr.add(i * size_of::<RawFd>()),
                            (&mut raw_fd as *mut RawFd).cast::<u8>(),
                            size_of::<RawFd>(),
                        );
                        if raw_fd >= 0 {
                            let flags = libc::fcntl(raw_fd, libc::F_GETFD);
                            if flags >= 0 {
                                let _ = libc::fcntl(raw_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                            }
                            owned.push(OwnedFd::from_raw_fd(raw_fd));
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    if rc != 1 || marker_byte[0] != b'C' || (msg.msg_flags & libc::MSG_CTRUNC) != 0 || owned.len() != 3 {
        return Err(Refused::user("无法接入终端"));
    }

    // Reject network sockets passed as stdin/stdout/stderr (only local AF_UNIX socketpairs allowed).
    for fd in &owned {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(Refused::user("无法接入终端"));
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK {
            let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut addr_len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let ok = unsafe {
                libc::getsockname(
                    fd.as_raw_fd(),
                    (&mut addr as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
                    &mut addr_len,
                )
            };
            if ok != 0 || addr.ss_family as libc::c_int != libc::AF_UNIX {
                return Err(Refused::user("不接受网络套接字作为标准输入或输出"));
            }
        }
    }

    let mut iter = owned.into_iter();
    let f0 = iter.next().unwrap();
    let f1 = iter.next().unwrap();
    let f2 = iter.next().unwrap();
    Ok((marker_byte[0], [f0, f1, f2]))
}

fn default_umask() -> u32 {
    0o077
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CodeSessionRequest {
    cwd: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    #[serde(default)]
    pty: bool,
    #[serde(default = "default_umask")]
    mask: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CodeSessionResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn code_endpoint_path(support: &Path, pid: u32) -> PathBuf {
    support.join(format!("code-{pid}.sock"))
}

// ---------------------------------------------------------------------------
// Async-Signal-Safe Handlers & Terminal PTY RAII Guard
// ---------------------------------------------------------------------------

extern "C" fn forward_signal_handler(sig: libc::c_int) {
    let fd = SIGNAL_CHANNEL_FD.load(Ordering::Acquire);
    if fd >= 0 && (1..=255).contains(&sig) {
        let byte = sig as u8;
        // SAFETY: `send` with `MSG_DONTWAIT` is POSIX async-signal-safe.
        unsafe {
            let _ = libc::send(
                fd,
                (&byte as *const u8).cast::<libc::c_void>(),
                1,
                libc::MSG_DONTWAIT,
            );
        }
    }
}

extern "C" fn winch_signal_handler(_sig: libc::c_int) {
    let fd = WINCH_PIPE_WRITE_FD.load(Ordering::Acquire);
    if fd >= 0 {
        let byte: u8 = 1;
        // SAFETY: `write` on a non-blocking pipe is POSIX async-signal-safe.
        unsafe {
            let _ = libc::write(fd, (&byte as *const u8).cast::<libc::c_void>(), 1);
        }
    }
}

fn install_signal_handler(
    sig: libc::c_int,
    handler: extern "C" fn(libc::c_int),
) -> io::Result<libc::sigaction> {
    let mut new_act: libc::sigaction = unsafe { std::mem::zeroed() };
    new_act.sa_sigaction = handler as usize;
    new_act.sa_flags = libc::SA_RESTART;
    unsafe {
        libc::sigemptyset(&mut new_act.sa_mask);
    }
    let mut old_act: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::sigaction(sig, &new_act, &mut old_act) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(old_act)
}

fn sync_pty_winsize(tty_fd: RawFd, master_fd: RawFd) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: Standard Darwin `TIOCGWINSZ` / `TIOCSWINSZ` ioctls with `winsize`.
    unsafe {
        if libc::ioctl(tty_fd, libc::TIOCGWINSZ, &mut ws) == 0 {
            let _ = libc::ioctl(master_fd, libc::TIOCSWINSZ, &ws);
        }
    }
}

struct TerminalGuard {
    prev_signals: Vec<(libc::c_int, libc::sigaction)>,
    prev_termios: Option<libc::termios>,
    master: Option<OwnedFd>,
    /// Kept open for the lifetime of the terminal session so the PTY slave does
    /// not emit premature EOF before the worker spawns the child.
    _slave: Option<OwnedFd>,
    winch_read: Option<OwnedFd>,
    /// Kept open so the `SIGWINCH` self-pipe write FD remains valid while installed.
    _winch_write: Option<OwnedFd>,
    fds_to_send: [RawFd; 3],
}

impl TerminalGuard {
    fn setup(channel_fd: RawFd) -> Result<Self, Refused> {
        SIGNAL_CHANNEL_FD.store(channel_fd, Ordering::Release);
        let mut prev_signals = Vec::with_capacity(5);
        for sig in FORWARDED_SIGNALS {
            if let Ok(old) = install_signal_handler(sig, forward_signal_handler) {
                prev_signals.push((sig, old));
            }
        }

        let stdin_tty = unsafe { libc::isatty(0) == 1 };
        let stdout_tty = unsafe { libc::isatty(1) == 1 };
        let stderr_tty = unsafe { libc::isatty(2) == 1 };

        if !stdin_tty || (!stdout_tty && !stderr_tty) {
            return Ok(Self {
                prev_signals,
                prev_termios: None,
                master: None,
                _slave: None,
                winch_read: None,
                _winch_write: None,
                fds_to_send: [0, 1, 2],
            });
        }

        let mut master_raw: RawFd = -1;
        let mut slave_raw: RawFd = -1;
        // SAFETY: `openpty` allocates a new Darwin pseudo-terminal pair.
        if unsafe {
            libc::openpty(
                &mut master_raw,
                &mut slave_raw,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } != 0
        {
            return Err(Refused::internal("OpenPty"));
        }
        // SAFETY: `openpty` succeeded and returned exclusively owned FDs.
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
        let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

        let mut attrs = MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(0, attrs.as_mut_ptr()) } != 0 {
            return Err(Refused::internal("TcGetAttr"));
        }
        let orig_attrs = unsafe { attrs.assume_init() };
        if unsafe { libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &orig_attrs) } != 0 {
            return Err(Refused::internal("TcSetAttrSlave"));
        }

        sync_pty_winsize(0, master.as_raw_fd());

        // Self-pipe for async-signal-safe `SIGWINCH` forwarding.
        let mut pipe_fds = [-1 as RawFd; 2];
        let (winch_read, winch_write) = if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } == 0 {
            for &fd in &pipe_fds {
                let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                if fl >= 0 {
                    let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) };
                }
                let fdfl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                if fdfl >= 0 {
                    let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, fdfl | libc::FD_CLOEXEC) };
                }
            }
            let r = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
            let w = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
            WINCH_PIPE_WRITE_FD.store(w.as_raw_fd(), Ordering::Release);
            if let Ok(old) = install_signal_handler(libc::SIGWINCH, winch_signal_handler) {
                prev_signals.push((libc::SIGWINCH, old));
            }
            (Some(r), Some(w))
        } else {
            (None, None)
        };

        let mut raw_attrs = orig_attrs;
        unsafe {
            libc::cfmakeraw(&mut raw_attrs);
            let _ = libc::tcsetattr(0, libc::TCSANOW, &raw_attrs);
        }

        let sfd = slave.as_raw_fd();
        let fds_to_send = [
            if stdin_tty { sfd } else { 0 },
            if stdout_tty { sfd } else { 1 },
            if stderr_tty { sfd } else { 2 },
        ];

        Ok(Self {
            prev_signals,
            prev_termios: Some(orig_attrs),
            master: Some(master),
            _slave: Some(slave),
            winch_read,
            _winch_write: winch_write,
            fds_to_send,
        })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        SIGNAL_CHANNEL_FD.store(-1, Ordering::Release);
        WINCH_PIPE_WRITE_FD.store(-1, Ordering::Release);
        if let Some(ref orig) = self.prev_termios {
            unsafe {
                let _ = libc::tcsetattr(0, libc::TCSANOW, orig);
            }
        }
        for (sig, old) in self.prev_signals.drain(..).rev() {
            unsafe {
                let _ = libc::sigaction(sig, &old, std::ptr::null_mut());
            }
        }
    }
}

fn copy_fd_chunk(src: RawFd, dst: RawFd) -> Result<bool, Refused> {
    let mut buf = [0u8; 16 * 1024];
    let n = loop {
        let rc = unsafe { libc::read(src, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.raw_os_error() == Some(libc::EIO) {
                return Ok(false);
            }
            return Err(Refused::internal("PtyRead"));
        }
        break rc as usize;
    };
    if n == 0 {
        return Ok(false);
    }
    let mut written = 0usize;
    while written < n {
        let rc = unsafe {
            libc::write(
                dst,
                buf[written..n].as_ptr().cast::<libc::c_void>(),
                n - written,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Refused::internal("PtyWrite"));
        }
        if rc == 0 {
            return Ok(false);
        }
        written += rc as usize;
    }
    Ok(true)
}

fn fd_readable_now(fd: RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        return rc > 0 && (pfd.revents & libc::POLLIN) != 0;
    }
}

fn query_code_status(
    panel_socket: &Path,
    expected_uid: u32,
    forbid_protected_server_gid: bool,
) -> Result<CodeStatusResponse, Refused> {
    let mut stream = UnixStream::connect(panel_socket).map_err(|_| Refused::unavailable())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
    let forbid_gid = if forbid_protected_server_gid {
        protected_gid_for_uid(expected_uid).ok()
    } else {
        None
    };
    check_unix_peer(stream.as_raw_fd(), expected_uid, None, None, forbid_gid)?;
    write_all_eintr(&mut stream, b"code-status\n")?;
    let line = recv_bounded_line(&stream, MAX_CONTROL_LINE_BYTES)?;
    serde_json::from_slice(&line).map_err(|_| Refused::unavailable())
}

#[derive(Debug, Clone)]
struct GuardClientConfig {
    home: PathBuf,
    support: PathBuf,
    uid: u32,
    require_protected_launcher_gid: bool,
    forbid_protected_panel_gid: bool,
}

fn run_claude_guard_with(
    args: &[String],
    chdir_home: bool,
    cfg: &GuardClientConfig,
) -> Result<u8, Refused> {
    if chdir_home {
        env::set_current_dir(&cfg.home).map_err(|_| Refused::unavailable())?;
    }
    let cwd = env::current_dir().map_err(|_| Refused::unavailable())?;

    let panel_socket = cfg.support.join(PROXY_PANEL_SOCKET_NAME);
    let status = query_code_status(&panel_socket, cfg.uid, cfg.forbid_protected_panel_gid)?;
    if !status.ok {
        return Err(Refused::user(
            status.error.unwrap_or_else(|| UNAVAILABLE_MSG.to_string()),
        ));
    }
    let launcher_pid = status.pid.filter(|&p| p > 1).ok_or_else(Refused::unavailable)?;
    let _port = status.port.filter(|&p| p > 0).ok_or_else(Refused::unavailable)?;

    let code_sock = code_endpoint_path(&cfg.support, launcher_pid);
    let mut channel = UnixStream::connect(&code_sock).map_err(|_| Refused::unavailable())?;
    let _ = channel.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = channel.set_write_timeout(Some(Duration::from_secs(5)));

    let expected_gid = if cfg.require_protected_launcher_gid {
        Some(protected_gid_for_uid(cfg.uid)?)
    } else {
        None
    };
    check_unix_peer(
        channel.as_raw_fd(),
        cfg.uid,
        Some(launcher_pid),
        expected_gid,
        None,
    )?;

    let term = TerminalGuard::setup(channel.as_raw_fd())?;
    let mask = unsafe {
        let m = libc::umask(0o077);
        libc::umask(m);
        m as u32
    };

    send_fds(channel.as_raw_fd(), b'C', term.fds_to_send)?;

    let mut env_map: BTreeMap<String, String> = env::vars().collect();
    env_map.remove(ENV_INVOKED_AS);
    if chdir_home {
        env_map.insert("PWD".to_string(), cwd.to_string_lossy().into_owned());
    }

    let req = CodeSessionRequest {
        cwd: cwd.to_string_lossy().into_owned(),
        args: args.to_vec(),
        env: env_map,
        pty: term.master.is_some(),
        mask,
    };
    send_json_line(&mut channel, &req)?;
    let _ = channel.set_read_timeout(None);
    let _ = channel.set_write_timeout(None);

    if let Some(ref master) = term.master {
        let master_fd = master.as_raw_fd();
        let output_fd = if unsafe { libc::isatty(1) == 1 } { 1 } else { 2 };
        let winch_fd = term.winch_read.as_ref().map(AsRawFd::as_raw_fd).unwrap_or(-1);

        loop {
            let mut pfds = [
                libc::pollfd {
                    fd: 0,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: master_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: channel.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: winch_fd,
                    events: if winch_fd >= 0 { libc::POLLIN } else { 0 },
                    revents: 0,
                },
            ];
            let nfds = if winch_fd >= 0 { 4 } else { 3 };
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, -1) };
            if rc < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(Refused::internal("PtyPoll"));
            }

            if winch_fd >= 0 && (pfds[3].revents & libc::POLLIN) != 0 {
                let mut drain = [0u8; 64];
                while unsafe {
                    libc::read(winch_fd, drain.as_mut_ptr().cast::<libc::c_void>(), drain.len())
                } > 0
                {}
                sync_pty_winsize(0, master_fd);
            }

            if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                if !copy_fd_chunk(master_fd, output_fd)? {
                    break;
                }
            }

            if (pfds[2].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                while fd_readable_now(master_fd) {
                    if !copy_fd_chunk(master_fd, output_fd)? {
                        break;
                    }
                }
                break;
            }

            if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                if !copy_fd_chunk(0, master_fd)? {
                    return Err(Refused::user("终端连接已关闭"));
                }
            }
        }
    }

    let line = recv_bounded_line(&channel, MAX_CONTROL_LINE_BYTES)?;
    let resp: CodeSessionResponse =
        serde_json::from_slice(&line).map_err(|_| Refused::unavailable())?;
    drop(term);

    if let Some(err) = resp.error {
        return Err(Refused::user(err));
    }
    let code = resp.exit.ok_or_else(Refused::unavailable)?;
    Ok((code & 0xff) as u8)
}

fn run_claude_guard_cli(args: &[String], chdir_home: bool) -> ExitCode {
    let Ok((home, support)) = resolve_home_and_support() else {
        eprintln!("claude-guard · {UNAVAILABLE_MSG}");
        return ExitCode::from(EXIT_FAIL_CLOSED);
    };
    let cfg = GuardClientConfig {
        home,
        support,
        uid: current_identity().uid,
        require_protected_launcher_gid: true,
        forbid_protected_panel_gid: true,
    };
    match run_claude_guard_with(args, chdir_home, &cfg) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            let msg = if err.safe_user_message {
                err.message.as_str()
            } else {
                UNAVAILABLE_MSG
            };
            eprintln!("claude-guard · {msg}");
            ExitCode::from(EXIT_FAIL_CLOSED)
        }
    }
}

// ---------------------------------------------------------------------------
// Protected Broker (`--serve-code`) & Session Worker (`--code-worker`)
// ---------------------------------------------------------------------------

struct SocketCleanupGuard(PathBuf);

impl Drop for SocketCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn run_serve_code_cli(gateway_pid: u32, port: u16) -> ExitCode {
    let id = current_identity();
    if let Err(err) = verify_protected_identity(id) {
        eprintln!("cfc-cli --serve-code: {err}");
        return ExitCode::from(EXIT_FAIL_CLOSED);
    }
    let Ok((home, support)) = resolve_home_and_support() else {
        return ExitCode::from(EXIT_FAIL_CLOSED);
    };
    let _ = env::set_current_dir(&home);

    // Reap worker children automatically without zombie accumulation.
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_IGN);
    }

    let self_pid = std::process::id();
    let sock_path = code_endpoint_path(&support, self_pid);
    if let Ok(meta) = fs::symlink_metadata(&sock_path) {
        if meta.file_type().is_socket() && meta.uid() == id.uid {
            let _ = fs::remove_file(&sock_path);
        } else {
            return ExitCode::from(1);
        }
    }

    let listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(_) => return ExitCode::from(1),
    };
    let _cleanup = SocketCleanupGuard(sock_path.clone());
    if fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).is_err() {
        return ExitCode::from(1);
    }

    let panel_sock = support.join(PROXY_PANEL_SOCKET_NAME);
    let mut lifetime = match UnixStream::connect(&panel_sock) {
        Ok(s) => s,
        Err(_) => return ExitCode::from(1),
    };
    let _ = lifetime.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = lifetime.set_write_timeout(Some(Duration::from_secs(4)));
    if check_unix_peer(lifetime.as_raw_fd(), id.uid, Some(gateway_pid), None, None).is_err() {
        return ExitCode::from(1);
    }
    if write_all_eintr(&mut lifetime, b"code-listen\n").is_err() {
        return ExitCode::from(1);
    }
    let _ = lifetime.set_read_timeout(None);

    let self_exe = proc_pidpath_for_pid(self_pid)
        .ok()
        .or_else(|| env::current_exe().ok())
        .unwrap_or_else(|| PathBuf::from("cfc-cli"));

    loop {
        let mut pfds = [
            libc::pollfd {
                fd: lifetime.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            // Gateway closed `code-listen` lease; shut down cleanly.
            break;
        }
        if (pfds[1].revents & libc::POLLIN) != 0 {
            if let Ok((client, _)) = listener.accept() {
                if check_unix_peer(client.as_raw_fd(), id.uid, None, None, None).is_err() {
                    continue;
                }
                let client_owned: OwnedFd = client.into();
                let _ = Command::new(&self_exe)
                    .args([
                        "--code-worker",
                        "--gateway-pid",
                        &gateway_pid.to_string(),
                        "--launcher-pid",
                        &self_pid.to_string(),
                        "--port",
                        &port.to_string(),
                    ])
                    .stdin(Stdio::from(client_owned))
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
            }
        }
    }

    ExitCode::SUCCESS
}

struct SessionRuntimeConfig<'a, F> {
    home: &'a Path,
    support: &'a Path,
    identity: ProcessIdentity,
    owner_pid: Option<u32>,
    launcher_pid: u32,
    port: u16,
    require_protected_group: bool,
    allow_protected_snapshot: bool,
    verifier: F,
}

fn run_code_session<F>(
    channel: &mut UnixStream,
    cfg: &SessionRuntimeConfig<'_, F>,
) -> Result<(), Refused>
where
    F: Fn(&Path) -> Result<bool, Refused>,
{
    if cfg.require_protected_group {
        verify_protected_identity(cfg.identity)?;
    }
    check_unix_peer(channel.as_raw_fd(), cfg.identity.uid, None, None, None)?;
    let _ = channel.set_read_timeout(Some(Duration::from_secs(8)));
    let _ = channel.set_write_timeout(Some(Duration::from_secs(8)));

    let (_marker, [fd0, fd1, fd2]) = recv_fds(channel.as_raw_fd())?;
    let req_line = recv_bounded_line(channel, MAX_CODE_REQUEST_BYTES)?;
    let req: CodeSessionRequest =
        serde_json::from_slice(&req_line).map_err(|_| Refused::user("终端请求格式无效"))?;

    if !Path::new(&req.cwd).is_absolute()
        || req.cwd.contains('\0')
        || req.mask > 0o777
        || req.args.iter().any(|a| a.contains('\0'))
        || req.env.iter().any(|(k, v)| k.contains('\0') || v.contains('\0'))
    {
        return Err(Refused::user("终端请求格式无效"));
    }

    let path_env = req.env.get("PATH").map(String::as_str).unwrap_or("");
    let (binary, final_args) =
        select_claude_command(cfg.home, cfg.support, path_env, &req.args, &cfg.verifier)?;
    let child_env = build_application_environment(&req.env, cfg.port, cfg.home)?;

    let snapshot = prepare_cli_snapshot(
        &binary,
        cfg.home,
        cfg.identity,
        cfg.allow_protected_snapshot,
    )?;
    let pre_exec_fp = file_fingerprint(snapshot.path())?;

    // Confirm the live gate *after* signature validation, immediately before exec.
    let panel_sock = cfg.support.join(PROXY_PANEL_SOCKET_NAME);
    let mut lease = UnixStream::connect(&panel_sock).map_err(|_| Refused::unavailable())?;
    let _ = lease.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = lease.set_write_timeout(Some(Duration::from_secs(4)));
    check_unix_peer(lease.as_raw_fd(), cfg.identity.uid, cfg.owner_pid, None, None)?;

    let start_cmd = format!("code-start {}\n", cfg.launcher_pid);
    write_all_eintr(&mut lease, start_cmd.as_bytes())?;
    let status_line = recv_bounded_line(&lease, MAX_CONTROL_LINE_BYTES)?;
    let status: CodeStatusResponse =
        serde_json::from_slice(&status_line).map_err(|_| Refused::unavailable())?;
    if !status.ok || status.pid != Some(cfg.launcher_pid) || status.port != Some(cfg.port) {
        return Err(Refused::unavailable());
    }

    if file_fingerprint(snapshot.path())? != pre_exec_fp {
        return Err(Refused::user("Claude Code 启动前发生更新，已拒绝启动"));
    }

    let _ = channel.set_read_timeout(None);
    let _ = channel.set_write_timeout(None);

    let want_pty = req.pty;
    let umask_val = req.mask as libc::mode_t;
    let mut cmd = Command::new(snapshot.path());
    cmd.args(&final_args)
        .env_clear()
        .envs(&child_env)
        .current_dir(&req.cwd)
        .stdin(Stdio::from(fd0))
        .stdout(Stdio::from(fd1))
        .stderr(Stdio::from(fd2));

    // SAFETY: Async-signal-safe `setsid`, `umask`, and optional `ioctl(0, TIOCSCTTY, 0)`.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            libc::umask(umask_val);
            if want_pty {
                if libc::ioctl(0, libc::TIOCSCTTY as libc::c_ulong, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|_| Refused::internal("SpawnClaude"))?;
    let child_pid = child.id() as libc::pid_t;
    let child_done = Arc::new(AtomicBool::new(false));

    if let Ok(mut sig_chan) = channel.try_clone() {
        let done_flag = Arc::clone(&child_done);
        thread::spawn(move || {
            let mut b = [0u8; 1];
            loop {
                match sig_chan.read(&mut b) {
                    Ok(1) => {
                        let sig = b[0] as libc::c_int;
                        if FORWARDED_SIGNALS.contains(&sig) && !done_flag.load(Ordering::Acquire) {
                            unsafe {
                                let _ = libc::killpg(child_pid, sig);
                            }
                        }
                    }
                    Ok(0) => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                    Ok(_) => break,
                }
            }
            if !done_flag.load(Ordering::Acquire) {
                unsafe {
                    let _ = libc::killpg(child_pid, libc::SIGHUP);
                }
            }
        });
    }

    let exit_status = child.wait().map_err(|_| Refused::internal("WaitClaude"))?;
    child_done.store(true, Ordering::Release);
    let code = exit_status
        .code()
        .unwrap_or_else(|| exit_status.signal().map(|s| 128 + s).unwrap_or(125));

    send_json_line(
        channel,
        &CodeSessionResponse {
            exit: Some(code),
            error: None,
        },
    )?;

    drop(lease);
    drop(snapshot);
    Ok(())
}

fn run_code_worker_cli(gateway_pid: u32, launcher_pid: u32, port: u16) -> ExitCode {
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }
    // SAFETY: `--code-worker` is spawned exclusively by `--serve-code` with the
    // accepted client Unix socket on FD 0.
    let mut channel = unsafe { UnixStream::from_raw_fd(0) };

    let res = (|| -> Result<(), Refused> {
        let (home, support) = resolve_home_and_support()?;
        let cfg = SessionRuntimeConfig {
            home: &home,
            support: &support,
            identity: current_identity(),
            owner_pid: Some(gateway_pid),
            launcher_pid,
            port,
            require_protected_group: true,
            allow_protected_snapshot: true,
            verifier: verify_codesign_cli,
        };
        run_code_session(&mut channel, &cfg)
    })();

    if let Err(err) = res {
        let msg = if err.safe_user_message {
            err.message
        } else {
            "启动失败".to_string()
        };
        let _ = send_json_line(
            &mut channel,
            &CodeSessionResponse {
                exit: None,
                error: Some(msg),
            },
        );
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// Comprehensive Unit & Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tempfile::Builder;

    fn temp_in_tmp(prefix: &str) -> tempfile::TempDir {
        Builder::new()
            .prefix(prefix)
            .tempdir_in("/tmp")
            .expect("create short tempdir in /tmp for unix sockets")
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn encode_nm_frame(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + payload.len());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn decode_nm_frame(bytes: &[u8]) -> Value {
        assert!(bytes.len() >= 4, "native messaging frame too short");
        let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        assert_eq!(bytes.len(), 4 + len, "native messaging length mismatch");
        serde_json::from_slice(&bytes[4..]).expect("valid JSON in native messaging response")
    }

    #[test]
    fn cli_arg_parsing_covers_all_modes_and_wrapper_forwarding() {
        assert_eq!(
            parse_cli_args("cfc-cli", &s(&["--help"]), None, false).unwrap(),
            CliCommand::Help
        );
        assert_eq!(
            parse_cli_args("cfc-cli", &s(&["--version"]), None, false).unwrap(),
            CliCommand::Version
        );
        assert_eq!(
            parse_cli_args("cfc-cli", &s(&[]), None, false).unwrap(),
            CliCommand::ClaudeGuard {
                args: vec![],
                chdir_home: false,
            }
        );
        assert_eq!(
            parse_cli_args("cfc-cli", &s(&["claude-guard", "--version"]), None, false).unwrap(),
            CliCommand::ClaudeGuard {
                args: s(&["--version"]),
                chdir_home: false,
            }
        );
        assert_eq!(
            parse_cli_args(
                "cfc-cli",
                &s(&["--version"]),
                Some("Claude Code.command"),
                false
            )
            .unwrap(),
            CliCommand::ClaudeGuard {
                args: s(&["--version"]),
                chdir_home: true,
            }
        );
        assert_eq!(
            parse_cli_args("cfc-cli", &s(&["--help"]), Some("claude-guard"), false).unwrap(),
            CliCommand::ClaudeGuard {
                args: s(&["--help"]),
                chdir_home: false,
            }
        );
        assert_eq!(
            parse_cli_args(
                "cfc-cli",
                &s(&["--proxy-panel", "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]),
                None,
                false
            )
            .unwrap(),
            CliCommand::ProxyPanel {
                origin: Some("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".to_string()),
            }
        );
        assert_eq!(
            parse_cli_args(
                "cfc-cli",
                &s(&["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]),
                None,
                true
            )
            .unwrap(),
            CliCommand::ProxyPanel {
                origin: Some("chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_string()),
            }
        );
        assert_eq!(
            parse_cli_args("cfc-cli", &s(&["--connect-claude", "status"]), None, false).unwrap(),
            CliCommand::ConnectClaude(ConnectClaudeOp::Status)
        );
        assert_eq!(
            parse_cli_args("cfc-cli", &s(&["--connect-claude=schedule"]), None, false).unwrap(),
            CliCommand::ConnectClaude(ConnectClaudeOp::Schedule)
        );
        assert_eq!(
            parse_cli_args("cfc-cli", &s(&["--connect-claude", "restore"]), None, false).unwrap(),
            CliCommand::ConnectClaude(ConnectClaudeOp::Restore)
        );
        assert!(parse_cli_args("cfc-cli", &s(&["--connect-claude", "bogus"]), None, false).is_err());
        assert_eq!(
            parse_cli_args(
                "cfc-cli",
                &s(&["--serve-code", "--gateway-pid", "4242", "--port", "51234"]),
                None,
                true
            )
            .unwrap(),
            CliCommand::ServeCode {
                gateway_pid: 4242,
                port: 51234,
            }
        );
    }

    #[test]
    fn extension_id_matches_bundled_proxy_panel_manifest() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("Sources/ProxyPanel");
        let ext_id = compute_extension_id(&manifest_dir).expect("derive extension id");
        // Exact match to `Sources/proxy_panel.py::extension_id(Sources/ProxyPanel)`.
        assert_eq!(ext_id, "jfdclkglemacibbobmljmeikdgglcmhn");
    }

    #[test]
    fn proxy_panel_response_over_1mib_is_clamped_to_bounded_error() {
        let huge = vec![b'a'; MAX_PANEL_RESPONSE_BYTES + 16];
        let mut out = Vec::new();
        write_native_messaging_frame(&mut out, &huge).unwrap();
        let parsed = decode_nm_frame(&out);
        assert_eq!(parsed["ok"], false);
        assert!(parsed["error"]
            .as_str()
            .unwrap()
            .contains("exceeds the panel size limit"));
    }

    #[test]
    fn proxy_panel_rejects_wrong_gid_wrong_origin_oversize_and_forbidden_actions() {
        let dir = temp_in_tmp("cfc-panel-");
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("Sources/ProxyPanel");
        let ext_id = compute_extension_id(&manifest_dir).unwrap();
        let valid_origin = format!("chrome-extension://{ext_id}/");
        let id = current_identity();

        // 1. Ordinary GID (not 60000+uid) MUST be rejected when require_protected_gid=true.
        let strict_cfg = ProxyPanelConfig {
            extension_dir: manifest_dir.clone(),
            panel_socket: dir.path().join(PROXY_PANEL_SOCKET_NAME),
            identity: ProcessIdentity {
                uid: 501,
                euid: 501,
                gid: 20,
                egid: 20,
            },
            require_protected_gid: true,
            forbid_protected_server_gid: true,
        };
        let mut out = Vec::new();
        run_proxy_panel_io(
            Some(&valid_origin),
            &strict_cfg,
            &mut Cursor::new(encode_nm_frame(br#"{"action":"status"}"#)),
            &mut out,
        )
        .unwrap();
        let resp = decode_nm_frame(&out);
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["error"], PROXY_PANEL_DENIED_MSG);

        // 2. Wrong origin MUST be rejected even with protected GID.
        let protected_cfg = ProxyPanelConfig {
            identity: ProcessIdentity {
                uid: 501,
                euid: 501,
                gid: 60_501,
                egid: 60_501,
            },
            ..strict_cfg.clone()
        };
        out.clear();
        run_proxy_panel_io(
            Some("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"),
            &protected_cfg,
            &mut Cursor::new(encode_nm_frame(br#"{"action":"status"}"#)),
            &mut out,
        )
        .unwrap();
        let resp = decode_nm_frame(&out);
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["error"], PROXY_PANEL_DENIED_MSG);

        // 3. Oversized frame (> 48 KiB) MUST be rejected before allocation.
        let mut oversize_header = Vec::new();
        oversize_header.extend_from_slice(&((MAX_PANEL_MESSAGE_BYTES + 1) as u32).to_le_bytes());
        out.clear();
        run_proxy_panel_io(
            Some(&valid_origin),
            &protected_cfg,
            &mut Cursor::new(oversize_header),
            &mut out,
        )
        .unwrap();
        let resp = decode_nm_frame(&out);
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["error"], PROXY_PANEL_TOO_LARGE_MSG);

        // 4. Forbidden actions & extra fields MUST be rejected locally.
        for bad in [
            r#"{"action":"import","payload":"x"}"#,
            r#"{"action":"proxy.set_mode","mode":"builtin_app_only"}"#,
            r#"{"action":"rollback"}"#,
            r#"{"action":"trust_failover"}"#,
            r#"{"action":"code-listen"}"#,
            r#"{"action":"code-start 123"}"#,
            r#"{"action":"status","extra":true}"#,
            r#"{"action":"select","group":"G","node":"N","action":"status"}"#,
            r#"{"action":"select","group":"","node":"N"}"#,
        ] {
            assert!(
                parse_panel_native_request(bad.as_bytes()).is_err(),
                "expected rejection for {bad}"
            );
        }

        // 5. All 5 allowed primitives forward cleanly over proxy-panel.sock.
        let sock_path = dir.path().join(PROXY_PANEL_SOCKET_NAME);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let server_thread = thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..5 {
                let (mut conn, _) = listener.accept().unwrap();
                let line = recv_bounded_line(&conn, 8192).unwrap();
                let req: Value = serde_json::from_slice(&line).unwrap();
                let act = req["action"].as_str().unwrap().to_string();
                seen.push(act.clone());
                let reply = match act.as_str() {
                    "list" | "select" => json!({"ok": true, "groups": [{"name": "G", "type": "Selector", "current": "N1", "selectable": true, "nodes": []}]}),
                    _ => json!({"ok": true, "ready": true, "manual": act == "block", "firewall": true, "reason": "ok", "tun": true, "tun_reason": "ok", "vpn": true, "vpn_reason": "ok", "log": [], "managed": false}),
                };
                send_json_line(&mut conn, &reply).unwrap();
            }
            seen
        });

        let test_cfg = ProxyPanelConfig {
            extension_dir: manifest_dir,
            panel_socket: sock_path,
            identity: id,
            require_protected_gid: false,
            forbid_protected_server_gid: false,
        };
        for payload in [
            r#"{"action":"status"}"#,
            r#"{"action":"block"}"#,
            r#"{"action":"resume"}"#,
            r#"{"action":"list"}"#,
            r#"{"action":"select","group":"G","node":"N1"}"#,
        ] {
            let mut out_buf = Vec::new();
            run_proxy_panel_io(
                Some(&valid_origin),
                &test_cfg,
                &mut Cursor::new(encode_nm_frame(payload.as_bytes())),
                &mut out_buf,
            )
            .unwrap();
            let parsed = decode_nm_frame(&out_buf);
            assert_eq!(parsed["ok"], true, "failed for {payload}: {parsed}");
        }
        let seen = server_thread.join().unwrap();
        assert_eq!(seen, vec!["status", "block", "resume", "list", "select"]);
    }

    #[test]
    fn claude_guard_exits_125_fail_closed_when_panel_unavailable_or_not_ok() {
        let dir = temp_in_tmp("cfc-guard-fc-");
        let cfg = GuardClientConfig {
            home: dir.path().to_path_buf(),
            support: dir.path().to_path_buf(),
            uid: current_identity().uid,
            require_protected_launcher_gid: false,
            forbid_protected_panel_gid: false,
        };

        // Missing proxy-panel.sock -> fail closed.
        let err = run_claude_guard_with(&[], false, &cfg).unwrap_err();
        assert_eq!(err.message, UNAVAILABLE_MSG);

        // Panel responds ok=false -> fail closed with gateway reason.
        let panel_sock = dir.path().join(PROXY_PANEL_SOCKET_NAME);
        let listener = UnixListener::bind(&panel_sock).unwrap();
        let t = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let line = recv_bounded_line(&conn, 4096).unwrap();
            assert_eq!(line, b"code-status");
            send_json_line(
                &mut conn,
                &CodeStatusResponse::unavailable("手动断网 · 受保护应用已阻断"),
            )
            .unwrap();
        });
        let err = run_claude_guard_with(&[], false, &cfg).unwrap_err();
        assert_eq!(err.message, "手动断网 · 受保护应用已阻断");
        t.join().unwrap();
    }

    #[test]
    fn version_ordering_cm_executable_and_proxy_env_enforced() {
        let dir = temp_in_tmp("cfc-discover-");
        let home = dir.path();
        let support = home.join("support");
        let cache = home.join("Library/Application Support/Claude/claude-code");
        for ver in ["2.1.100", "2.1.99", "2.1.101-dev"] {
            let bin = cache.join(ver).join("hash/claude.app/Contents/MacOS/claude");
            fs::create_dir_all(bin.parent().unwrap()).unwrap();
            fs::write(&bin, b"#!/bin/sh\n").unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let mut verified_versions = Vec::new();
        let err = resolve_verified_executable(home, &support, "", None, |p| {
            let comps: Vec<String> = p
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            if let Some(pos) = comps.iter().position(|c| c == "claude-code") {
                if let Some(v) = comps.get(pos + 1) {
                    verified_versions.push(v.clone());
                }
            }
            Ok(false)
        })
        .unwrap_err();
        assert!(err.message.contains("Anthropic"));
        assert_eq!(verified_versions, vec!["2.1.100", "2.1.99"]);

        // `--cm-executable` requires absolute path and never falls back.
        for bad_args in [
            s(&["--cm-executable"]),
            s(&["--cm-executable", "../claude"]),
            s(&["--cm-executable", "/nonexistent/claude"]),
        ] {
            assert!(select_claude_command(home, &support, "/usr/bin", &bad_args, |_| Ok(false)).is_err());
        }

        // Proxy environment strips preexisting *_proxy and forces loopback + empty NO_PROXY.
        let mut src = BTreeMap::new();
        src.insert("PATH".to_string(), "/usr/bin".to_string());
        src.insert("no_proxy".to_string(), "*".to_string());
        src.insert("HTTPS_PROXY".to_string(), "http://evil.invalid:9999".to_string());
        src.insert("Custom_Proxy".to_string(), "http://stale:1".to_string());
        src.insert(ENV_INVOKED_AS.to_string(), "claude-guard".to_string());
        let env_out = build_application_environment(&src, 41234, home).unwrap();
        assert_eq!(env_out.get("HTTP_PROXY").map(String::as_str), Some("http://127.0.0.1:41234"));
        assert_eq!(env_out.get("HTTPS_PROXY").map(String::as_str), Some("http://127.0.0.1:41234"));
        assert_eq!(env_out.get("ALL_PROXY").map(String::as_str), Some("http://127.0.0.1:41234"));
        assert_eq!(env_out.get("http_proxy").map(String::as_str), Some("http://127.0.0.1:41234"));
        assert_eq!(env_out.get("https_proxy").map(String::as_str), Some("http://127.0.0.1:41234"));
        assert_eq!(env_out.get("all_proxy").map(String::as_str), Some("http://127.0.0.1:41234"));
        assert_eq!(env_out.get("NO_PROXY").map(String::as_str), Some(""));
        assert_eq!(env_out.get("no_proxy").map(String::as_str), Some(""));
        assert!(!env_out.contains_key("Custom_Proxy"));
        assert!(!env_out.contains_key(ENV_INVOKED_AS));
    }

    #[test]
    fn connect_claude_status_schedule_and_restore_roundtrip() {
        let dir = temp_in_tmp("cfc-bind-");
        let home = fs::canonicalize(dir.path()).unwrap();
        let support = home.join("support");
        let binding = ClaudeBinding::new(&home, &support);

        // Create installed bundle with zero-Python `Claude Code.command` + `MacOS/cfc-cli`.
        fs::create_dir_all(binding.command.parent().unwrap()).unwrap();
        fs::write(&binding.command, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&binding.command, fs::Permissions::from_mode(0o755)).unwrap();
        let macos_cli = binding
            .command
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("MacOS/cfc-cli");
        fs::create_dir_all(macos_cli.parent().unwrap()).unwrap();
        fs::write(&macos_cli, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&macos_cli, fs::Permissions::from_mode(0o755)).unwrap();

        fs::create_dir_all(binding.native.parent().unwrap()).unwrap();
        fs::write(&binding.native, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&binding.native, fs::Permissions::from_mode(0o755)).unwrap();
        for (link, target) in binding.primary_links() {
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();
        }

        // Root user must be refused.
        let mut buf = Vec::new();
        assert!(run_connect_claude_with(
            ConnectClaudeOp::Status,
            &home,
            &support,
            0,
            |p| Ok(p.to_path_buf()),
            &mut buf
        )
        .is_err());

        // Initial status: unrequested.
        buf.clear();
        run_connect_claude_with(
            ConnectClaudeOp::Status,
            &home,
            &support,
            501,
            |p| Ok(p.to_path_buf()),
            &mut buf,
        )
        .unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("未设置本机接入"));

        // Schedule writes 0o600 receipt and verifies binary.
        buf.clear();
        run_connect_claude_with(
            ConnectClaudeOp::Schedule,
            &home,
            &support,
            501,
            |p| Ok(p.to_path_buf()),
            &mut buf,
        )
        .unwrap();
        let scheduled_out = String::from_utf8_lossy(&buf).into_owned();
        assert!(scheduled_out.contains("已验证 Anthropic 签名"));
        assert!(scheduled_out.contains("等待下次手动启动 Clash Monitor 时接入"));
        assert!(binding.requested());

        // Apply binding, check connected status, then restore.
        binding.apply(false).unwrap();
        buf.clear();
        run_connect_claude_with(
            ConnectClaudeOp::Status,
            &home,
            &support,
            501,
            |p| Ok(p.to_path_buf()),
            &mut buf,
        )
        .unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("本机命令已指向保护入口"));

        buf.clear();
        run_connect_claude_with(
            ConnectClaudeOp::Restore,
            &home,
            &support,
            501,
            |p| Ok(p.to_path_buf()),
            &mut buf,
        )
        .unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("已取消本机 Claude Code 接入"));
        assert!(!binding.requested());
        assert!(!binding.connected());
    }

    #[test]
    fn code_session_relays_pipes_proxy_env_and_exit_code_and_rejects_mismatched_port() {
        let dir = temp_in_tmp("cfc-sess-");
        let home = fs::canonicalize(dir.path()).unwrap();
        let support = home.join("support");
        fs::create_dir_all(&support).unwrap();

        // Create a dummy verified script executed in place of Claude Code.
        let fake_claude = home.join("fake-claude");
        fs::write(
            &fake_claude,
            "#!/bin/sh\n\
             read line\n\
             printf '%s|%s|%s|%s|%s|%s\\n' \"$PWD\" \"$1\" \"$line\" \"$HTTP_PROXY\" \"$HTTPS_PROXY\" \"$NO_PROXY\"\n\
             printf 'errline\\n' >&2\n\
             exit 42\n",
        )
        .unwrap();
        fs::set_permissions(&fake_claude, fs::Permissions::from_mode(0o755)).unwrap();

        let panel_sock = support.join(PROXY_PANEL_SOCKET_NAME);
        let panel_listener = UnixListener::bind(&panel_sock).unwrap();
        let launcher_pid = std::process::id();

        let panel_thread = thread::spawn(move || {
            // First session: matching port 42345.
            let (mut c1, _) = panel_listener.accept().unwrap();
            let cmd1 = recv_bounded_line(&c1, 4096).unwrap();
            assert_eq!(cmd1, format!("code-start {launcher_pid}").as_bytes());
            send_json_line(&mut c1, &CodeStatusResponse::ready(launcher_pid, 42345)).unwrap();
            let mut hold = [0u8; 1];
            let _ = c1.read(&mut hold);

            // Second session: mismatched port 42346 -> worker MUST refuse before exec!
            let (mut c2, _) = panel_listener.accept().unwrap();
            let _ = recv_bounded_line(&c2, 4096).unwrap();
            send_json_line(&mut c2, &CodeStatusResponse::ready(launcher_pid, 42346)).unwrap();
        });

        // 1. Happy path pipe session.
        let (mut client, mut worker) = UnixStream::pair().unwrap();
        let work_dir = home.join("work dir");
        fs::create_dir(&work_dir).unwrap();
        let in_file = home.join("in.txt");
        let out_file = home.join("out.txt");
        let err_file = home.join("err.txt");
        fs::write(&in_file, b"pipe input\n").unwrap();

        let f_in = File::open(&in_file).unwrap();
        let f_out = File::create(&out_file).unwrap();
        let f_err = File::create(&err_file).unwrap();

        send_fds(
            client.as_raw_fd(),
            b'C',
            [f_in.as_raw_fd(), f_out.as_raw_fd(), f_err.as_raw_fd()],
        )
        .unwrap();

        let mut env_map = BTreeMap::new();
        env_map.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        env_map.insert("HTTPS_PROXY".to_string(), "http://bad:1".to_string());
        env_map.insert("NO_PROXY".to_string(), "*".to_string());
        let req = CodeSessionRequest {
            cwd: work_dir.to_string_lossy().into_owned(),
            args: s(&["--cm-executable", fake_claude.to_str().unwrap(), "arg 1"]),
            env: env_map.clone(),
            pty: false,
            mask: 0o077,
        };
        send_json_line(&mut client, &req).unwrap();

        let cfg = SessionRuntimeConfig {
            home: &home,
            support: &support,
            identity: current_identity(),
            owner_pid: None,
            launcher_pid,
            port: 42345,
            require_protected_group: false,
            allow_protected_snapshot: false,
            verifier: |p: &Path| Ok(p == fake_claude),
        };
        run_code_session(&mut worker, &cfg).unwrap();

        let resp_line = recv_bounded_line(&client, 4096).unwrap();
        let resp: CodeSessionResponse = serde_json::from_slice(&resp_line).unwrap();
        assert_eq!(resp.exit, Some(42));
        assert_eq!(resp.error, None);
        drop(client);
        drop(worker);

        let stdout_text = fs::read_to_string(&out_file).unwrap();
        assert_eq!(
            stdout_text.trim(),
            format!(
                "{}|arg 1|pipe input|http://127.0.0.1:42345|http://127.0.0.1:42345|",
                work_dir.display()
            )
        );
        assert_eq!(fs::read_to_string(&err_file).unwrap(), "errline\n");

        // 2. Mismatched port from panel MUST fail closed before exec.
        let (mut client2, mut worker2) = UnixStream::pair().unwrap();
        let out_file2 = home.join("out2.txt");
        let f_in2 = File::open(&in_file).unwrap();
        let f_out2 = File::create(&out_file2).unwrap();
        let f_err2 = File::create(&err_file).unwrap();
        send_fds(
            client2.as_raw_fd(),
            b'C',
            [f_in2.as_raw_fd(), f_out2.as_raw_fd(), f_err2.as_raw_fd()],
        )
        .unwrap();
        send_json_line(&mut client2, &req).unwrap();
        let err = run_code_session(&mut worker2, &cfg).unwrap_err();
        assert_eq!(err.message, UNAVAILABLE_MSG);
        assert!(fs::read_to_string(&out_file2).unwrap().is_empty());

        panel_thread.join().unwrap();
    }

    #[test]
    fn recv_fds_rejects_network_sockets_and_detects_toctou_update_during_verify() {
        // 1. Network TCP socket passed over SCM_RIGHTS MUST be rejected.
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (client, worker) = UnixStream::pair().unwrap();
        send_fds(
            client.as_raw_fd(),
            b'C',
            [tcp.as_raw_fd(), tcp.as_raw_fd(), tcp.as_raw_fd()],
        )
        .unwrap();
        let err = recv_fds(worker.as_raw_fd()).unwrap_err();
        assert_eq!(err.message, "不接受网络套接字作为标准输入或输出");

        // 2. Binary modified mid-verification MUST fail closed (anti-TOCTOU).
        let dir = temp_in_tmp("cfc-toctou-");
        let home = fs::canonicalize(dir.path()).unwrap();
        let support = home.join("support");
        let bin = home.join("claude-bin");
        fs::write(&bin, b"#!/bin/sh\necho v1\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

        let err = resolve_verified_executable(&home, &support, "", Some(&bin), |p| {
            // Mutate file size/mtime during verification.
            fs::write(p, b"#!/bin/sh\necho v2-tampered\n").unwrap();
            Ok(true)
        })
        .unwrap_err();
        assert_eq!(err.message, "Claude Code 验证期间发生更新，已拒绝启动");
    }

    #[test]
    fn interactive_pty_session_claims_controlling_tty_and_returns_exit() {
        let dir = temp_in_tmp("cfc-pty-");
        let home = fs::canonicalize(dir.path()).unwrap();
        let support = home.join("support");
        fs::create_dir_all(&support).unwrap();

        let fake_claude = home.join("fake-pty-claude");
        fs::write(
            &fake_claude,
            "#!/bin/sh\n\
             if [ -t 0 ] && [ -t 1 ] && [ -t 2 ] && [ -r /dev/tty ]; then\n\
               printf 'PTY_OK %s\\n' \"$HTTPS_PROXY\"\n\
               exit 19\n\
             fi\n\
             exit 99\n",
        )
        .unwrap();
        fs::set_permissions(&fake_claude, fs::Permissions::from_mode(0o755)).unwrap();

        let panel_sock = support.join(PROXY_PANEL_SOCKET_NAME);
        let panel_listener = UnixListener::bind(&panel_sock).unwrap();
        let launcher_pid = std::process::id();

        let panel_thread = thread::spawn(move || {
            let (mut c, _) = panel_listener.accept().unwrap();
            let _ = recv_bounded_line(&c, 4096).unwrap();
            send_json_line(&mut c, &CodeStatusResponse::ready(launcher_pid, 44321)).unwrap();
            let mut hold = [0u8; 1];
            let _ = c.read(&mut hold);
        });

        let mut master_raw: RawFd = -1;
        let mut slave_raw: RawFd = -1;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master_raw,
                    &mut slave_raw,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
        let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

        let (mut client, mut worker) = UnixStream::pair().unwrap();
        send_fds(
            client.as_raw_fd(),
            b'C',
            [slave.as_raw_fd(), slave.as_raw_fd(), slave.as_raw_fd()],
        )
        .unwrap();
        let req = CodeSessionRequest {
            cwd: home.to_string_lossy().into_owned(),
            args: s(&["--cm-executable", fake_claude.to_str().unwrap()]),
            env: BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]),
            pty: true,
            mask: 0o077,
        };
        send_json_line(&mut client, &req).unwrap();

        let master_fd = master.as_raw_fd();
        let reader_thread = thread::spawn(move || {
            let mut collected = Vec::new();
            let mut buf = [0u8; 256];
            let deadline = monotonic_now_ns() + 5 * NS_PER_SEC;
            while monotonic_now_ns() < deadline {
                if fd_readable_now(master_fd) {
                    let n = unsafe {
                        libc::read(master_fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len())
                    };
                    if n <= 0 {
                        break;
                    }
                    collected.extend_from_slice(&buf[..n as usize]);
                    if collected.windows(6).any(|w| w == b"PTY_OK") {
                        break;
                    }
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            String::from_utf8_lossy(&collected).into_owned()
        });

        let cfg = SessionRuntimeConfig {
            home: &home,
            support: &support,
            identity: current_identity(),
            owner_pid: None,
            launcher_pid,
            port: 44321,
            require_protected_group: false,
            allow_protected_snapshot: false,
            verifier: |p: &Path| Ok(p == fake_claude),
        };
        run_code_session(&mut worker, &cfg).unwrap();

        let resp: CodeSessionResponse =
            serde_json::from_slice(&recv_bounded_line(&client, 4096).unwrap()).unwrap();
        assert_eq!(resp.exit, Some(19));
        drop(slave);
        let pty_output = reader_thread.join().unwrap();
        assert!(
            pty_output.contains("PTY_OK http://127.0.0.1:44321"),
            "unexpected pty output: {pty_output:?}"
        );
        drop(master);
        panel_thread.join().unwrap();
    }

    #[test]
    fn full_guard_client_to_code_endpoint_roundtrip() {
        let dir = temp_in_tmp("cfc-e2e-");
        let home = fs::canonicalize(dir.path()).unwrap();
        let support = home.join("support");
        fs::create_dir_all(&support).unwrap();

        let fake_claude = home.join("fake-e2e-claude");
        fs::write(&fake_claude, "#!/bin/sh\nexit 27\n").unwrap();
        fs::set_permissions(&fake_claude, fs::Permissions::from_mode(0o755)).unwrap();

        let launcher_pid = std::process::id();
        let panel_sock = support.join(PROXY_PANEL_SOCKET_NAME);
        let code_sock = code_endpoint_path(&support, launcher_pid);

        let panel_listener = UnixListener::bind(&panel_sock).unwrap();
        let code_listener = UnixListener::bind(&code_sock).unwrap();

        let panel_thread = thread::spawn(move || {
            // 1. Client `code-status`
            let (mut c1, _) = panel_listener.accept().unwrap();
            assert_eq!(recv_bounded_line(&c1, 4096).unwrap(), b"code-status");
            send_json_line(&mut c1, &CodeStatusResponse::ready(launcher_pid, 45678)).unwrap();
            // 2. Worker `code-start <launcher_pid>`
            let (mut c2, _) = panel_listener.accept().unwrap();
            assert_eq!(
                recv_bounded_line(&c2, 4096).unwrap(),
                format!("code-start {launcher_pid}").as_bytes()
            );
            send_json_line(&mut c2, &CodeStatusResponse::ready(launcher_pid, 45678)).unwrap();
            let mut hold = [0u8; 1];
            let _ = c2.read(&mut hold);
        });

        let home_clone = home.clone();
        let support_clone = support.clone();
        let fake_clone = fake_claude.clone();
        let worker_thread = thread::spawn(move || {
            let (mut conn, _) = code_listener.accept().unwrap();
            let cfg = SessionRuntimeConfig {
                home: &home_clone,
                support: &support_clone,
                identity: current_identity(),
                owner_pid: None,
                launcher_pid,
                port: 45678,
                require_protected_group: false,
                allow_protected_snapshot: false,
                verifier: |p: &Path| Ok(p == fake_clone),
            };
            run_code_session(&mut conn, &cfg).unwrap();
        });

        let client_cfg = GuardClientConfig {
            home: home.clone(),
            support: support.clone(),
            uid: current_identity().uid,
            require_protected_launcher_gid: false,
            forbid_protected_panel_gid: false,
        };
        let exit = run_claude_guard_with(
            &s(&["--cm-executable", fake_claude.to_str().unwrap()]),
            false,
            &client_cfg,
        )
        .unwrap();
        assert_eq!(exit, 27);

        worker_thread.join().unwrap();
        panel_thread.join().unwrap();
    }

    #[test]
    fn bound_install_candidates_never_fall_back_to_path_or_desktop() {
        let dir = temp_in_tmp("cfc-bound-iso-");
        let home = fs::canonicalize(dir.path()).unwrap();
        let support = home.join("support");
        let binding = ClaudeBinding::new(&home, &support);

        fs::create_dir_all(binding.command.parent().unwrap()).unwrap();
        fs::write(&binding.command, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&binding.command, fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir_all(binding.native.parent().unwrap()).unwrap();
        fs::write(&binding.native, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&binding.native, fs::Permissions::from_mode(0o755)).unwrap();
        for (link, target) in binding.primary_links() {
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();
        }

        // Also plant a decoy claude binary in PATH and in Desktop cache.
        let decoy_dir = home.join("decoy-bin");
        fs::create_dir_all(&decoy_dir).unwrap();
        let decoy = decoy_dir.join("claude");
        fs::write(&decoy, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o755)).unwrap();

        binding.schedule().unwrap();
        binding.apply(false).unwrap();

        let candidates =
            discover_claude_candidates(&home, &support, decoy_dir.to_str().unwrap()).unwrap();
        assert_eq!(candidates, vec![binding.native]);
    }

    #[test]
    fn wave2_console_subcommands_parse_cleanly_and_preserve_claude_guard_forwarding() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        // 1. Direct `cfc-cli` routes all 7 new subcommands to ConsoleRpc.
        for sub in [
            "slots",
            "chain",
            "egress-pin",
            "ip-hygiene",
            "shield",
            "policy-packs",
            "browser-policy",
        ] {
            let parsed = parse_cli_args("cfc-cli", &s(&[sub, "list"]), None, false).unwrap();
            assert_eq!(
                parsed,
                CliCommand::ConsoleRpc {
                    subcommand: sub.to_string(),
                    args: s(&["list"]),
                }
            );
        }

        // 2. When invoked as `claude-guard` or `Claude Code.command`, subcommand names
        //    are forwarded unchanged to Claude Code (100% backward compatible).
        let guard_parsed =
            parse_cli_args("claude-guard", &s(&["slots", "list"]), None, false).unwrap();
        assert_eq!(
            guard_parsed,
            CliCommand::ClaudeGuard {
                args: s(&["slots", "list"]),
                chdir_home: false,
            }
        );

        // 3. Verify RPC request builders for each subcommand family.
        let r1 = build_console_rpc(
            "slots",
            &s(&[
                "create",
                "--id",
                "us-shop-1",
                "--name",
                "US Shop 1",
                "--tier",
                "high_risk_clean",
                "--port",
                "18881",
                "--egress-ip",
                "198.51.100.10",
            ]),
        )
        .unwrap();
        assert_eq!(r1.action, "slots.create");
        assert_eq!(r1.payload["config"]["slot_id"], "us-shop-1");
        assert_eq!(r1.payload["config"]["tier"], "high_risk_clean");
        assert_eq!(r1.payload["config"]["listen_port"], 18881);
        assert_eq!(r1.payload["egress_ip"], "198.51.100.10");

        let r2 = build_console_rpc(
            "chain",
            &s(&["import", "--merge", "socks5h://u:supersecret@198.51.100.10:1080#res"]),
        )
        .unwrap();
        assert_eq!(r2.action, "chain.import");
        assert_eq!(r2.payload["merge"], true);
        assert!(r2.contains_secrets);

        let r3 = build_console_rpc(
            "egress-pin",
            &s(&["set", "--slot", "us-shop-1", r#"{"allowed_countries":["US"]}"#]),
        )
        .unwrap();
        assert_eq!(r3.action, "egress.pin_set");
        assert_eq!(r3.payload["slot_id"], "us-shop-1");
        assert_eq!(r3.payload["policy"]["allowed_countries"][0], "US");

        let r4 = build_console_rpc(
            "ip-hygiene",
            &s(&[
                "quarantine",
                "198.51.100.10",
                "--reason",
                "google hk drift",
                "--cooldown-days",
                "14",
            ]),
        )
        .unwrap();
        assert_eq!(r4.action, "ip_hygiene.quarantine");
        assert_eq!(r4.payload["ip"], "198.51.100.10");
        assert_eq!(r4.payload["cooldown_days"], 14);

        let r5 = build_console_rpc("shield", &s(&["set-level", "paranoid", "--slot", "us-shop-1"]))
            .unwrap();
        assert_eq!(r5.action, "shield.set_level");
        assert_eq!(r5.payload["level"], "paranoid");

        let r6 = build_console_rpc(
            "policy-packs",
            &s(&["apply", "cross_border_ecommerce", "--slot", "us-shop-1"]),
        )
        .unwrap();
        assert_eq!(r6.action, "policy_packs.apply");
        assert_eq!(r6.payload["pack_id"], "cross_border_ecommerce");

        let r7 = build_console_rpc("browser-policy", &s(&["us-shop-1"])).unwrap();
        assert_eq!(r7.action, "slots.browser_policy");
        assert_eq!(r7.payload["slot_id"], "us-shop-1");

        // 4. Local `--help` exits 0 without touching any socket.
        assert_eq!(run_console_rpc_cli("slots", &s(&["--help"])), ExitCode::SUCCESS);
        assert_eq!(run_console_rpc_cli("chain", &s(&["--help"])), ExitCode::SUCCESS);
        assert_eq!(run_console_rpc_cli("shield", &s(&["--help"])), ExitCode::SUCCESS);
    }
}

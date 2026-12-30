//! Privileged macOS helper execution (`osascript`), app launching, process
//! birth-time lookup, and unprotected-target detection for `cfc-gateway`.
//!
//! Standalone module (`Wave 1`); `lib.rs` / `service.rs` wire these traits and
//! helpers in Wave 2.

use std::ffi::OsStr;
use std::future::Future;
use std::io::Read;
use std::path::Path;
use std::pin::Pin;
use std::process::{Command as StdCommand, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::process::Command as TokioCommand;

/// Maximum time to wait for `/usr/bin/osascript` authorization & execution.
pub(crate) const OSASCRIPT_TIMEOUT: Duration = Duration::from_secs(90);

/// Maximum time to wait for `/usr/bin/open` to hand off launch to LaunchServices.
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time to wait for `/bin/ps` process inspection.
const PS_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum bytes retained from subprocess stdout/stderr pipes.
const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 1024 * 1024;

/// Maximum trailing characters surfaced in subprocess error messages.
const MAX_ERROR_TAIL_CHARS: usize = 600;

/// Known Darwin dynamic linker variables stripped before spawning child processes.
const KNOWN_DYLD_VARS: &[&str] = &[
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_FRAMEWORK_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_IMAGE_SUFFIX",
    "DYLD_ROOT_PATH",
    "DYLD_SHARED_REGION",
    "DYLD_PRINT_LIBRARIES",
    "DYLD_PRINT_TO_FILE",
    "DYLD_VERSIONED_FRAMEWORK_PATH",
    "DYLD_VERSIONED_LIBRARY_PATH",
];

/// Abstraction over privileged helper invocation (e.g. `osascript` admin prompt).
pub trait PrivilegedLauncher: Send + Sync {
    /// Run `helper_bin` with `args` under administrator privileges and parse its
    /// JSON response.
    fn run_helper<'a>(
        &'a self,
        helper_bin: &'a Path,
        args: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<serde_json::Value, String>> + Send + 'a>>;
}

/// macOS `osascript` implementation of [`PrivilegedLauncher`].
#[derive(Debug, Clone, Copy, Default)]
pub struct OsascriptPrivilegedLauncher;

impl PrivilegedLauncher for OsascriptPrivilegedLauncher {
    fn run_helper<'a>(
        &'a self,
        helper_bin: &'a Path,
        args: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<serde_json::Value, String>> + Send + 'a>> {
        Box::pin(async move {
            let applescript = build_osascript_script(helper_bin, &args)?;

            let mut cmd = TokioCommand::new("/usr/bin/osascript");
            cmd.arg("-e")
                .arg(&applescript)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            strip_dyld_env_tokio(&mut cmd);

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("failed to spawn /usr/bin/osascript: {e}"))?;

            let stdout_pipe = child
                .stdout
                .take()
                .ok_or_else(|| "missing stdout pipe from /usr/bin/osascript".to_string())?;
            let stderr_pipe = child
                .stderr
                .take()
                .ok_or_else(|| "missing stderr pipe from /usr/bin/osascript".to_string())?;

            let wait_and_read = async {
                let (status_res, stdout_res, stderr_res) = tokio::join!(
                    child.wait(),
                    read_bounded_async(stdout_pipe, MAX_SUBPROCESS_OUTPUT_BYTES),
                    read_bounded_async(stderr_pipe, MAX_SUBPROCESS_OUTPUT_BYTES),
                );
                (status_res, stdout_res, stderr_res)
            };

            let (status_res, stdout_res, stderr_res) =
                match tokio::time::timeout(OSASCRIPT_TIMEOUT, wait_and_read).await {
                    Ok(tuple) => tuple,
                    Err(_) => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        return Err("osascript timed out after 90s".to_string());
                    }
                };

            let status = status_res
                .map_err(|e| format!("failed waiting for /usr/bin/osascript: {e}"))?;
            let stdout = stdout_res.unwrap_or_default();
            let stderr = stderr_res.unwrap_or_default();

            parse_osascript_output(status, &stdout, &stderr)
        })
    }
}

/// Abstraction for opening macOS app bundles and `.pkg` installers.
pub trait AppOpener: Send + Sync {
    /// Open an application bundle in the background without stealing focus (`/usr/bin/open -n -g`).
    fn open_app_background(&self, path: &Path) -> Result<(), String>;

    /// Open an installer package or file with its default handler (`/usr/bin/open`).
    fn open_installer(&self, path: &Path) -> Result<(), String>;
}

/// Default macOS `/usr/bin/open` implementation of [`AppOpener`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemAppOpener;

impl AppOpener for SystemAppOpener {
    fn open_app_background(&self, path: &Path) -> Result<(), String> {
        run_open_command(&[OsStr::new("-n"), OsStr::new("-g"), path.as_os_str()])
    }

    fn open_installer(&self, path: &Path) -> Result<(), String> {
        run_open_command(&[path.as_os_str()])
    }
}

/// Strict POSIX single-quote shell escaping (`'` replaced with `'\''`).
pub fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Return the current process start timestamp in microseconds since the Unix epoch
/// via Darwin `proc_pidinfo(getpid(), PROC_PIDTBSDINFO, ...)`.
#[cfg(target_os = "macos")]
pub fn current_process_birth_us() -> Result<u64, String> {
    let pid = unsafe { libc::getpid() };
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let expected_size = std::mem::size_of::<libc::proc_bsdinfo>();
    let expected_len = libc::c_int::try_from(expected_size)
        .map_err(|_| "proc_bsdinfo size overflow".to_string())?;

    // SAFETY: `info` is a stack-allocated `proc_bsdinfo` buffer of `expected_len` bytes,
    // matching Darwin `<sys/proc_info.h>` `PROC_PIDTBSDINFO`.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast::<libc::c_void>(),
            expected_len,
        )
    };
    if written <= 0 || (written as usize) < expected_size {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "proc_pidinfo(PROC_PIDTBSDINFO) failed for pid {pid}: ret={written}, err={err}"
        ));
    }

    // SAFETY: kernel initialized the full `proc_bsdinfo` struct when `written >= expected_size`.
    let info = unsafe { info.assume_init() };
    info.pbi_start_tvsec
        .checked_mul(1_000_000)
        .and_then(|us| us.checked_add(info.pbi_start_tvusec))
        .ok_or_else(|| "process birth timestamp overflow".to_string())
}

#[cfg(not(target_os = "macos"))]
pub fn current_process_birth_us() -> Result<u64, String> {
    Err("proc_pidinfo(PROC_PIDTBSDINFO) is only supported on macOS".to_string())
}

/// Check whether `target` (`"claude"`, `"chrome"`, or `"chromium"`) currently has a
/// running process NOT executing inside `protected_gid` (matching
/// `Sources/guard.py::running_targets`).
pub fn has_unprotected_running_target(target: &str, home: &Path, protected_gid: u32) -> bool {
    match target {
        "claude" | "chromium" => {
            let Ok(output) = run_ps_query("pid=,gid=,rgid=,comm=") else {
                return false;
            };
            match_unprotected_comm_target(target, home, protected_gid, &output)
        }
        "chrome" => {
            let Ok(output) = run_ps_query("pid=,gid=,rgid=,args=") else {
                return false;
            };
            match_unprotected_chrome_args(home, protected_gid, &output)
        }
        _ => false,
    }
}

fn build_osascript_script(helper_bin: &Path, args: &[String]) -> Result<String, String> {
    let helper_str = helper_bin
        .to_str()
        .ok_or_else(|| "helper binary path is not valid UTF-8".to_string())?;
    if helper_str.is_empty() {
        return Err("helper binary path must not be empty".to_string());
    }
    if helper_str.contains('\0') {
        return Err("helper binary path must not contain NUL bytes".to_string());
    }
    for (idx, arg) in args.iter().enumerate() {
        if arg.contains('\0') {
            return Err(format!("helper argument at index {idx} contains NUL byte"));
        }
    }

    let mut command = shell_quote(helper_str);
    for arg in args {
        command.push(' ');
        command.push_str(&shell_quote(arg));
    }

    // Keep the exit code and the complete JSON in one response, independent of
    // AppleScript's localized error formatting. Never evaluate helper output.
    let command = format!("rc=0; result=$({command}) || rc=$?; printf 'CM1:%s:%s' \"$rc\" \"$result\"");
    let json_cmd = serde_json::to_string(&command)
        .map_err(|e| format!("failed to JSON-encode command: {e}"))?;
    Ok(format!(
        "do shell script {json_cmd} with administrator privileges"
    ))
}

// A failed command can report a denial, never success. Accept only a complete
// VPN error from the previous transport, never a JSON substring.
fn legacy_vpn_error(bytes: &[u8]) -> Option<serde_json::Value> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    let body = if text.starts_with('{') {
        text
    } else {
        let (location, message) = text.split_once(": execution error: ")?;
        let (start, end) = location.split_once(':')?;
        start.parse::<u32>().ok()?;
        end.parse::<u32>().ok()?;
        message.strip_suffix(" (1)")?
    };
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    (value["ok"] == false && value["code"] == "E_VPN_PREFLIGHT"
        && value["vpn"]["ok"] == false).then_some(value)
}

/// Decode the osascript boundary for the launcher and its end-to-end tests.
pub fn parse_osascript_output(
    status: ExitStatus,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<serde_json::Value, String> {
    if !status.success() {
        let detail_bytes = if !stderr.is_empty() { stderr } else { stdout };
        if status.code() == Some(1) {
            if let Some(report) = legacy_vpn_error(detail_bytes) {
                return Ok(report);
            }
        }
        let detail = tail_lossy(detail_bytes, MAX_ERROR_TAIL_CHARS);
        let code = status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        if detail.is_empty() {
            return Err(format!(
                "administrator authorization or helper failed (exit {code})"
            ));
        }
        return Err(format!(
            "administrator authorization or helper failed (exit {code}): {detail}"
        ));
    }

    let (exit, body) = match stdout.strip_prefix(b"CM1:") {
        Some(bytes) => {
            let (status, rest) = bytes.split_at(bytes.iter().position(|&b| b == b':')
                .ok_or("missing helper exit status")?);
            let code = std::str::from_utf8(status).ok().and_then(|s| s.parse::<u8>().ok())
                .ok_or("invalid helper exit status")?;
            (code, &rest[1..])
        }
        None => (0, stdout),
    };
    let result: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| format!("osascript helper returned invalid JSON (exit {exit}): {e}"))?;
    if exit != 0 && result.get("ok").and_then(|v| v.as_bool()) != Some(false) {
        return Err(format!("helper exit {exit} contradicts response"));
    }
    Ok(result)
}

fn tail_lossy(bytes: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        return trimmed.to_string();
    }
    trimmed.chars().skip(count - max_chars).collect()
}

fn strip_dyld_env_tokio(cmd: &mut TokioCommand) {
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("DYLD_") {
            cmd.env_remove(&key);
        }
    }
    for key in KNOWN_DYLD_VARS {
        cmd.env_remove(key);
    }
}

fn strip_dyld_env_std(cmd: &mut StdCommand) {
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("DYLD_") {
            cmd.env_remove(&key);
        }
    }
    for key in KNOWN_DYLD_VARS {
        cmd.env_remove(key);
    }
}

async fn read_bounded_async<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader.take(limit as u64).read_to_end(&mut buf).await?;
    Ok(buf)
}

fn read_bounded_sync<R: Read>(reader: R, limit: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = reader.take(limit as u64).read_to_end(&mut buf);
    buf
}

fn run_open_command(args: &[&OsStr]) -> Result<(), String> {
    let mut cmd = StdCommand::new("/usr/bin/open");
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    strip_dyld_env_std(&mut cmd);

    let (status, stdout, stderr) = run_std_command_with_timeout(cmd, OPEN_TIMEOUT, "/usr/bin/open")?;
    if !status.success() {
        let detail_bytes = if !stderr.is_empty() {
            &stderr
        } else {
            &stdout
        };
        let detail = tail_lossy(detail_bytes, MAX_ERROR_TAIL_CHARS);
        return if detail.is_empty() {
            Err(format!("/usr/bin/open failed with status {status}"))
        } else {
            Err(format!("/usr/bin/open failed ({status}): {detail}"))
        };
    }
    Ok(())
}

fn run_ps_query(columns: &str) -> Result<String, String> {
    let mut cmd = StdCommand::new("/bin/ps");
    cmd.arg("-axo")
        .arg(columns)
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    strip_dyld_env_std(&mut cmd);

    let (status, stdout, _stderr) = run_std_command_with_timeout(cmd, PS_TIMEOUT, "/bin/ps")?;
    if !status.success() {
        return Err(format!("/bin/ps exited with status {status}"));
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

fn run_std_command_with_timeout(
    mut cmd: StdCommand,
    timeout: Duration,
    label: &str,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), String> {
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {label}: {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_h = std::thread::spawn(move || {
        stdout_pipe
            .map(|r| read_bounded_sync(r, MAX_SUBPROCESS_OUTPUT_BYTES))
            .unwrap_or_default()
    });
    let stderr_h = std::thread::spawn(move || {
        stderr_pipe
            .map(|r| read_bounded_sync(r, MAX_SUBPROCESS_OUTPUT_BYTES))
            .unwrap_or_default()
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_h.join();
                    let _ = stderr_h.join();
                    return Err(format!("{label} timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_h.join();
                let _ = stderr_h.join();
                return Err(format!("failed waiting for {label}: {e}"));
            }
        }
    };

    let stdout = stdout_h.join().unwrap_or_default();
    let stderr = stderr_h.join().unwrap_or_default();
    Ok((status, stdout, stderr))
}

fn split_first_ws(s: &str) -> Option<(&str, &str)> {
    let idx = s.find(char::is_whitespace)?;
    Some((&s[..idx], &s[idx..]))
}

fn parse_ps_row(line: &str) -> Option<(u32, u32, u32, &str)> {
    let trimmed = line.trim_start();
    let (pid_s, rest) = split_first_ws(trimmed)?;
    let (gid_s, rest) = split_first_ws(rest.trim_start())?;
    let (rgid_s, rest) = split_first_ws(rest.trim_start())?;
    let pid = pid_s.parse::<u32>().ok()?;
    let gid = gid_s.parse::<u32>().ok()?;
    let rgid = rgid_s.parse::<u32>().ok()?;
    let tail = rest.trim_start().trim_end_matches(&['\r', '\n'][..]);
    if tail.is_empty() {
        return None;
    }
    Some((pid, gid, rgid, tail))
}

fn match_unprotected_comm_target(
    target: &str,
    home: &Path,
    protected_gid: u32,
    ps_output: &str,
) -> bool {
    let chromium_bin =
        home.join("Applications/Clash Chromium.app/Contents/Helpers/Chromium.app/Contents/MacOS/Chromium");
    let chromium_str = chromium_bin.to_string_lossy();

    for line in ps_output.lines() {
        let Some((_pid, gid, rgid, comm)) = parse_ps_row(line) else {
            continue;
        };
        if gid == protected_gid && rgid == protected_gid {
            continue;
        }
        match target {
            "claude" if comm.contains("/Claude.app/Contents/") => return true,
            "chromium" if comm == chromium_str.as_ref() => return true,
            _ => {}
        }
    }
    false
}

fn match_unprotected_chrome_args(home: &Path, protected_gid: u32, ps_output: &str) -> bool {
    let profile = home.join("Library/Application Support/ClashChrome/Profile");
    let profile_flag = format!("--user-data-dir={}", profile.to_string_lossy());

    for line in ps_output.lines() {
        let Some((_pid, gid, rgid, args)) = parse_ps_row(line) else {
            continue;
        };
        if gid == protected_gid && rgid == protected_gid {
            continue;
        }
        if args.contains(&profile_flag) && args.contains("Google Chrome") {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn shell_quote_handles_spaces_quotes_and_metacharacters() {
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("--uid"), "'--uid'");
        assert_eq!(
            shell_quote("/Applications/Clash Monitor.app/Contents/MacOS/cm-helper"),
            "'/Applications/Clash Monitor.app/Contents/MacOS/cm-helper'"
        );
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote("'"), "''\\'''");
        assert_eq!(shell_quote("$(rm -rf /)"), "'$(rm -rf /)'");
        assert_eq!(shell_quote("`whoami`"), "'`whoami`'");
        assert_eq!(shell_quote("a; echo hi && id"), "'a; echo hi && id'");
    }

    #[test]
    fn build_osascript_script_escapes_args_and_rejects_nul() {
        let script = build_osascript_script(
            Path::new("/Library/PrivilegedHelperTools/cm helper"),
            &[
                "apply".to_string(),
                "a'b".to_string(),
                "$(id); `uname`".to_string(),
            ],
        )
        .expect("script");

        assert_eq!(script, r#"do shell script "rc=0; result=$('/Library/PrivilegedHelperTools/cm helper' 'apply' 'a'\\''b' '$(id); `uname`') || rc=$?; printf 'CM1:%s:%s' \"$rc\" \"$result\"" with administrator privileges"#);

        let nul_err = build_osascript_script(Path::new("/bin/echo"), &["bad\0arg".to_string()])
            .expect_err("NUL arg must fail");
        assert!(nul_err.contains("NUL"));
    }

    #[test]
    fn vpn_errors_survive_nonzero_exit_without_turning_errors_into_success() {
        let failed = ExitStatus::from_raw(1 << 8);
        let success = ExitStatus::from_raw(0);
        let denial = serde_json::json!({"ok":false, "code":"E_VPN_PREFLIGHT",
            "vpn":{"ok":false, "reason":"unsafe exit"}});
        let json = denial.to_string();
        let apple = format!("0:157: execution error: {json} (1)\n");
        let framed = format!("CM1:1:{json}\n");
        for (exit, out, err) in [(success, framed.as_str(), ""), (failed, &json, ""), (failed, "", &apple)] {
            assert_eq!(parse_osascript_output(exit, out.as_bytes(), err.as_bytes()).unwrap(), denial);
        }
        for invalid in [r#"CM1:1:{"ok":true}"#, "CM1:bad:{}", "CM1:1:", "CM1:1:{}"] {
            assert!(parse_osascript_output(success, invalid.as_bytes(), b"").is_err());
        }
        assert!(parse_osascript_output(failed, json.as_bytes(), b"User canceled (-128)").is_err());
        assert!(parse_osascript_output(failed, br#"{"ok":true}"#, b"").is_err());
        assert!(parse_osascript_output(failed, b"", format!("junk {json} (1)").as_bytes()).is_err());
    }

    #[test]
    fn parse_osascript_output_preserves_ok_false_and_rejects_cancel_or_non_json() {
        let ok_status = ExitStatus::from_raw(0);
        let vpn_fail = serde_json::json!({
            "ok": false,
            "vpn": {"ok": false, "reason": "tun active"},
            "error": "vpn detected"
        });
        let parsed = parse_osascript_output(
            ok_status,
            serde_json::to_vec(&vpn_fail).unwrap().as_slice(),
            b"",
        )
        .expect("ok: false JSON should return Ok(Value)");
        assert_eq!(parsed["ok"], serde_json::json!(false));
        assert_eq!(parsed["vpn"]["reason"], serde_json::json!("tun active"));
        assert_eq!(parsed["error"], serde_json::json!("vpn detected"));

        let bad_json = parse_osascript_output(ok_status, b"not json", b"")
            .expect_err("non-JSON stdout must fail");
        assert!(bad_json.contains("invalid JSON"));

        // Non-zero exit status (e.g. osascript user cancel -128).
        let cancel_status = ExitStatus::from_raw(1 << 8);
        let cancel_err =
            parse_osascript_output(cancel_status, b"", b"execution error: User canceled. (-128)\n")
                .expect_err("cancelled osascript must fail");
        assert!(cancel_err.contains("User canceled"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn current_process_birth_us_is_positive_and_stable() {
        let first = current_process_birth_us().expect("proc_pidinfo should succeed");
        let second = current_process_birth_us().expect("proc_pidinfo should succeed again");
        assert!(first > 0);
        assert_eq!(first, second);
    }

    #[test]
    fn unprotected_running_target_matches_guard_semantics() {
        let home = Path::new("/var/empty/test-home");
        let protected_gid = 60501;

        let ps_comm_only_protected = "\
  101 60501 60501 /Applications/Claude.app/Contents/MacOS/Claude
  102 60501 60501 /var/empty/test-home/Applications/Clash Chromium.app/Contents/Helpers/Chromium.app/Contents/MacOS/Chromium
";
        assert!(!match_unprotected_comm_target(
            "claude",
            home,
            protected_gid,
            ps_comm_only_protected
        ));
        assert!(!match_unprotected_comm_target(
            "chromium",
            home,
            protected_gid,
            ps_comm_only_protected
        ));

        let ps_comm_unprotected = "\
  101 60501 60501 /Applications/Claude.app/Contents/MacOS/Claude
  202    20    20 /Applications/Claude.app/Contents/MacOS/Claude
  203    20 60501 /var/empty/test-home/Applications/Clash Chromium.app/Contents/Helpers/Chromium.app/Contents/MacOS/Chromium
";
        assert!(match_unprotected_comm_target(
            "claude",
            home,
            protected_gid,
            ps_comm_unprotected
        ));
        assert!(match_unprotected_comm_target(
            "chromium",
            home,
            protected_gid,
            ps_comm_unprotected
        ));
        assert!(!match_unprotected_comm_target(
            "unknown",
            home,
            protected_gid,
            ps_comm_unprotected
        ));

        let ps_chrome_args = "\
  301    20    20 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --no-first-run
  302 60501 60501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/var/empty/test-home/Library/Application Support/ClashChrome/Profile
";
        assert!(!match_unprotected_chrome_args(
            home,
            protected_gid,
            ps_chrome_args
        ));

        let ps_chrome_unprotected = "\
  303    20    20 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/var/empty/test-home/Library/Application Support/ClashChrome/Profile --flag
";
        assert!(match_unprotected_chrome_args(
            home,
            protected_gid,
            ps_chrome_unprotected
        ));
    }

    #[test]
    fn trait_objects_and_unknown_target_compile_and_behave_safely() {
        let launcher: Box<dyn PrivilegedLauncher> = Box::new(OsascriptPrivilegedLauncher);
        let opener: Box<dyn AppOpener> = Box::new(SystemAppOpener);
        let _ = (&launcher, &opener);
        assert!(!has_unprotected_running_target(
            "unknown",
            Path::new("/var/empty/test-home"),
            60501
        ));
    }
}

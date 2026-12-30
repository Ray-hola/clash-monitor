//! Command-line entrypoint for `cfc-gateway`.
//!
//! Supported subcommands:
//! - `cfc-gateway --service [--verify-isolation]`: runs the full fail-closed
//!   resident [`GatewayService`] daemon (`console-v2.sock`, `proxy-panel.sock`,
//!   Listener 1A, Listener 1B, `cm-helper` rendezvous, and probe supervisors).
//! - `cfc-gateway replay <fixture.json>`: loads a canonical policy replay fixture,
//!   replays every scenario through [`PolicyEngine`], prints structured JSON results
//!   (one object per scenario with per-step actual [`DecisionSnapshot`]s and
//!   expectation pass/fail verdicts), and exits non-zero if any expectation fails.
//! - `cfc-gateway digest-v2 [--kind auto|node|group|managed-config|external-failover]`:
//!   reads a proxy or proxy-group JSON object from stdin, strictly validates it, and
//!   outputs its Config Digest V2 lowercase SHA-256 hex string.
//! - `cfc-gateway verify-santa <pkg_path>`: native zero-Python Santa installer
//!   verifier (`O_NOFOLLOW`, exact pinned size & SHA-256, `pkgutil` signer,
//!   `spctl` install assessment, and anti-TOCTOU stamp check).
//! - `cfc-gateway setup-inspect [--configure-shortcut] [--app-contents <path>]`:
//!   native zero-Python/zero-Ruby setup diagnostics returning camelCase JSON
//!   matching Swift `SetupReport` (plus `builtinConfigured`).

#![forbid(unsafe_code)]

use cfc_gateway::console::proc_pidpath_for_pid;
use cfc_gateway::digest::{
    self, DigestError, DOMAIN_MANAGED_FAILOVER, MAX_INPUT_BYTES,
};
use cfc_gateway::policy::PolicyEngine;
use cfc_gateway::service::{self, ServiceConfig};
use cfc_gateway::setup::{self, SetupContext};
use cfc_gateway::types::{
    DecisionSnapshot, Event, Mode, PolicyConfig, ProbeErrorKind, ReplayFixture,
};
use cfc_gateway::updates::{self, SANTA_FILE, SANTA_PIN};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const RESERVED_PROXY_NAMES: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "GLOBAL",
    "PASS",
    "COMPATIBLE",
];

// ---------------------------------------------------------------------------
// Fixture Input Schema
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct FixtureSuite {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    suite: String,
    scenarios: Vec<FixtureScenario>,
}

#[derive(Debug, Deserialize)]
struct FixtureScenario {
    id: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    initial: FixtureInitial,
    steps: Vec<FixtureStep>,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct FixtureInitial {
    manual: bool,
    require_tun: bool,
    require_vpn: bool,
    require_audit: bool,
    santa_required: bool,
    route_pin: Option<String>,
}

impl Default for FixtureInitial {
    fn default() -> Self {
        Self {
            manual: false,
            require_tun: true,
            require_vpn: true,
            require_audit: true,
            santa_required: false,
            route_pin: None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct FixtureStep {
    t: f64,
    event: String,
    #[serde(default = "default_empty_object")]
    payload: Value,
    #[serde(default)]
    expect: Option<StepExpect>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepExpect {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    permitted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manual: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit_paused: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tun_current: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vpn_current: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proxy_current: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit_current: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation_changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    connections_closed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

fn default_schema_version() -> u32 {
    1
}

fn default_empty_object() -> Value {
    Value::Object(serde_json::Map::new())
}

// ---------------------------------------------------------------------------
// Replay Output Schema
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct ReplayReport {
    schema_version: u32,
    suite: String,
    fixture: String,
    passed: bool,
    total_scenarios: usize,
    passed_scenarios: usize,
    failed_scenarios: usize,
    total_steps: usize,
    failed_steps: usize,
    scenarios: Vec<ScenarioResult>,
}

#[derive(Debug, Serialize)]
struct ScenarioResult {
    id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    description: String,
    mode: Mode,
    passed: bool,
    total_steps: usize,
    failed_steps: usize,
    steps: Vec<StepResult>,
}

#[derive(Debug, Serialize)]
struct StepResult {
    step: usize,
    t: f64,
    event: String,
    passed: bool,
    actual: DecisionSnapshot,
    #[serde(skip_serializing_if = "Option::is_none")]
    expect: Option<StepExpect>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    mismatches: Vec<FieldMismatch>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
struct FieldMismatch {
    field: &'static str,
    expected: Value,
    actual: Value,
}

// ---------------------------------------------------------------------------
// CLI Entrypoint
// ---------------------------------------------------------------------------

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    run_cli(&args)
}

fn usage() -> &'static str {
    "Usage:\n  \
     cfc-gateway --service [--verify-isolation]\n  \
     cfc-gateway airlock-serve [--support-dir <path> | --config-dir <path>] [--auto-start-slots]  (alias: cm-core-serve)\n  \
     cfc-gateway replay <fixture.json>\n  \
     cfc-gateway digest-v2 [--kind auto|node|group|managed-config|external-failover]\n  \
     cfc-gateway verify-santa <pkg_path>\n  \
     cfc-gateway setup-inspect [--configure-shortcut] [--app-contents <path>]\n  \
     cfc-gateway --help | --version"
}

fn run_cli(args: &[String]) -> ExitCode {
    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!("{}", usage());
        return ExitCode::from(2);
    };

    match cmd {
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            ExitCode::SUCCESS
        }
        "-V" | "--version" => {
            println!("cfc-gateway {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "--service" | "--verify-isolation" => match parse_service_args(args) {
            Ok(verify_isolation) => execute_service(verify_isolation),
            Err(err) => {
                eprintln!("error: {err}\n{}", usage());
                ExitCode::from(2)
            }
        },
        "airlock-serve" | "cm-core-serve" => match parse_cm_core_serve_args(&args[1..]) {
            Ok(opts) => execute_cm_core_serve(&opts),
            Err(err) => {
                eprintln!("error: {err}\n{}", usage());
                ExitCode::from(2)
            }
        },
        "replay" => {
            if args.len() != 2 {
                eprintln!("error: `replay` requires exactly one <fixture.json> path\n{}", usage());
                return ExitCode::from(2);
            }
            match execute_replay(&args[1]) {
                Ok(report) => match serde_json::to_string_pretty(&report) {
                    Ok(json) => {
                        println!("{json}");
                        if report.passed {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::from(1)
                        }
                    }
                    Err(err) => {
                        eprintln!("error: failed to serialize replay report: {err}");
                        ExitCode::from(2)
                    }
                },
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::from(2)
                }
            }
        }
        "digest-v2" => match parse_digest_kind(&args[1..]) {
            Ok(kind) => match read_bounded_stdin() {
                Ok(bytes) => match compute_digest_v2(&bytes, kind) {
                    Ok(hex) => {
                        println!("{hex}");
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("error: {err}");
                        ExitCode::from(1)
                    }
                },
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::from(2)
                }
            },
            Err(err) => {
                eprintln!("error: {err}\n{}", usage());
                ExitCode::from(2)
            }
        },
        "verify-santa" => match parse_verify_santa_args(&args[1..]) {
            Ok(pkg_path) => execute_verify_santa(pkg_path),
            Err(err) => {
                eprintln!("error: {err}\n{}", usage());
                ExitCode::from(2)
            }
        },
        "setup-inspect" => match parse_setup_inspect_args(&args[1..]) {
            Ok(opts) => execute_setup_inspect(&opts),
            Err(err) => {
                eprintln!("error: {err}\n{}", usage());
                ExitCode::from(2)
            }
        },
        other => {
            eprintln!("error: unknown subcommand `{other}`\n{}", usage());
            ExitCode::from(2)
        }
    }
}

// ---------------------------------------------------------------------------
// `--service` Daemon Subcommand Implementation
// ---------------------------------------------------------------------------

fn parse_service_args(args: &[String]) -> Result<bool, String> {
    let mut saw_service = false;
    let mut verify_isolation = false;
    for arg in args {
        match arg.as_str() {
            "--service" => {
                if saw_service {
                    return Err("duplicate `--service` flag".to_string());
                }
                saw_service = true;
            }
            "--verify-isolation" => {
                if verify_isolation {
                    return Err("duplicate `--verify-isolation` flag".to_string());
                }
                verify_isolation = true;
            }
            other => {
                return Err(format!("unknown flag for `--service`: `{other}`"));
            }
        }
    }
    if !saw_service {
        return Err("`--verify-isolation` requires `--service`".to_string());
    }
    Ok(verify_isolation)
}

fn execute_service(verify_isolation: bool) -> ExitCode {
    let config = match ServiceConfig::from_env(verify_isolation) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to start async runtime: {err}");
            return ExitCode::from(1);
        }
    };

    match runtime.block_on(service::run_daemon(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------------------
// `cm-core-serve` Standalone Portable Loopback Subcommand
// ---------------------------------------------------------------------------

#[derive(Debug, Default, PartialEq, Eq)]
struct CmCoreServeOpts {
    support_dir: Option<PathBuf>,
    auto_start_slots: bool,
}

fn parse_cm_core_serve_args(args: &[String]) -> Result<CmCoreServeOpts, String> {
    let mut opts = CmCoreServeOpts::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--support-dir" | "--config-dir" => {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("`{}` requires a directory path", args[i]));
                };
                if val.is_empty() {
                    return Err(format!("`{}` path must not be empty", args[i]));
                }
                opts.support_dir = Some(PathBuf::from(val));
                i += 2;
            }
            "--auto-start-slots" => {
                opts.auto_start_slots = true;
                i += 1;
            }
            other => {
                return Err(format!("unknown flag for `cm-core-serve`: `{other}`"));
            }
        }
    }
    Ok(opts)
}

fn resolve_default_portable_support_dir() -> Result<PathBuf, String> {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("cm-core"));
    }
    let home = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            "HOME is not set; pass `--support-dir <path>` for `cm-core-serve`".to_string()
        })?;
    Ok(PathBuf::from(home).join(".config").join("cm-core"))
}

fn execute_cm_core_serve(opts: &CmCoreServeOpts) -> ExitCode {
    let support_dir = match opts.support_dir.clone() {
        Some(dir) => dir,
        None => match resolve_default_portable_support_dir() {
            Ok(dir) => dir,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(2);
            }
        },
    };

    let config = match ServiceConfig::for_portable_cm_core(support_dir.clone()) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to start async runtime: {err}");
            return ExitCode::from(1);
        }
    };

    let auto_start = opts.auto_start_slots;
    let res = runtime.block_on(async move {
        let svc = service::GatewayService::start_portable(config).await?;
        let mut started_slots = Vec::new();
        let mut skipped_slots = Vec::new();
        if auto_start {
            for slot in svc.slot_manager().list_slots() {
                match svc
                    .slots_start(cfc_gateway::console::SlotsStartRequest {
                        slot_id: slot.slot_id.clone(),
                        egress_ip: None,
                    })
                    .await
                {
                    Ok(res) => started_slots.push(res.slot.slot_id),
                    Err(err) => skipped_slots.push(serde_json::json!({
                        "slot_id": slot.slot_id,
                        "reason": err.message,
                    })),
                }
            }
        }
        let panel_sock_json = if svc.panel_enabled() {
            serde_json::Value::String(svc.panel_socket_path().display().to_string())
        } else {
            serde_json::Value::Null
        };
        let banner = serde_json::json!({
            "ok": true,
            "mode": svc.os_isolation().isolation_mode_label(),
            "support_dir": support_dir.display().to_string(),
            "console_socket": svc.console_socket_path().display().to_string(),
            "panel_socket": panel_sock_json,
            "app_port": svc.app_port(),
            "slots_loaded": svc.slot_manager().list_slots().len(),
            "slots_started": started_slots,
            "slots_skipped": skipped_slots,
        });
        println!("{banner}");
        svc.run_until_shutdown().await
    });

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------------------
// `verify-santa` Subcommand Implementation
// ---------------------------------------------------------------------------

fn parse_verify_santa_args(args: &[String]) -> Result<&Path, String> {
    let raw = match args {
        [path] if !path.is_empty() && path != "--" => path.as_str(),
        [sep, path] if sep == "--" && !path.is_empty() => path.as_str(),
        _ => {
            return Err("`verify-santa` requires exactly one <pkg_path> argument".to_string());
        }
    };
    Ok(Path::new(raw))
}

fn execute_verify_santa(pkg_path: &Path) -> ExitCode {
    match updates::verify_santa_pkg(pkg_path) {
        Ok(()) => {
            let output = serde_json::json!({
                "ok": true,
                "file": SANTA_FILE,
                "version": SANTA_PIN,
            });
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {} ({err})", err.user_message());
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------------------
// `setup-inspect` Subcommand Implementation
// ---------------------------------------------------------------------------

#[derive(Debug, Default, PartialEq, Eq)]
struct SetupInspectOpts {
    configure_shortcut: bool,
    app_contents: Option<PathBuf>,
}

fn parse_setup_inspect_args(args: &[String]) -> Result<SetupInspectOpts, String> {
    let mut opts = SetupInspectOpts::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--configure-shortcut" => {
                opts.configure_shortcut = true;
                i += 1;
            }
            "--app-contents" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("`--app-contents` requires a directory path".to_string());
                };
                if val.is_empty() {
                    return Err("`--app-contents` path must not be empty".to_string());
                }
                opts.app_contents = Some(PathBuf::from(val));
                i += 2;
            }
            other => {
                return Err(format!("unknown flag for `setup-inspect`: `{other}`"));
            }
        }
    }
    Ok(opts)
}

fn resolve_default_app_contents() -> Result<PathBuf, String> {
    let self_exe = proc_pidpath_for_pid(std::process::id())
        .ok()
        .or_else(|| env::current_exe().ok());
    if let Some(contents) = self_exe
        .as_deref()
        .and_then(Path::parent)
        .and_then(Path::parent)
    {
        return Ok(contents.to_path_buf());
    }
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "HOME environment variable is missing".to_string())?;
    Ok(home.join("Applications/Clash Monitor.app/Contents"))
}

fn execute_setup_inspect(opts: &SetupInspectOpts) -> ExitCode {
    let app_contents = match &opts.app_contents {
        Some(p) => p.clone(),
        None => match resolve_default_app_contents() {
            Ok(p) => p,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(1);
            }
        },
    };
    let ctx = match SetupContext::from_env(app_contents, opts.configure_shortcut) {
        Ok(ctx) => ctx,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };
    let report = setup::inspect_setup_json(&ctx);
    match serde_json::to_string(&report) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: failed to serialize setup report: {err}");
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------------------
// `replay` Subcommand Implementation
// ---------------------------------------------------------------------------

fn execute_replay(fixture_path: &str) -> Result<ReplayReport, String> {
    let raw = if fixture_path == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read fixture from stdin: {e}"))?;
        buf
    } else {
        fs::read_to_string(fixture_path)
            .map_err(|e| format!("failed to read fixture `{fixture_path}`: {e}"))?
    };

    replay_json_str(fixture_path, &raw)
}

fn replay_json_str(fixture_label: &str, raw: &str) -> Result<ReplayReport, String> {
    let value: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid fixture JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "fixture root must be a JSON object".to_string())?;

    if obj.contains_key("scenarios") {
        let suite: FixtureSuite = serde_json::from_value(value)
            .map_err(|e| format!("failed to parse fixture suite: {e}"))?;
        replay_suite(fixture_label, suite)
    } else if obj.contains_key("events") {
        let single: ReplayFixture = serde_json::from_value(value)
            .map_err(|e| format!("failed to parse single-scenario replay fixture: {e}"))?;
        replay_single_fixture(fixture_label, single)
    } else {
        Err("fixture JSON must contain either `scenarios` or `events`".to_string())
    }
}

fn replay_suite(fixture_label: &str, suite: FixtureSuite) -> Result<ReplayReport, String> {
    let mut scenario_results = Vec::with_capacity(suite.scenarios.len());
    let mut total_steps = 0usize;
    let mut failed_steps = 0usize;
    let mut failed_scenarios = 0usize;

    for scenario in suite.scenarios {
        let mut config = PolicyConfig::for_mode(scenario.mode);
        config.manual_at_startup = scenario.initial.manual;
        config.require_tun = scenario.initial.require_tun;
        config.require_vpn = scenario.initial.require_vpn;
        config.require_audit = scenario.initial.require_audit;
        config.santa_required = scenario.initial.santa_required;
        config.route_pin = scenario.initial.route_pin.clone();

        let mut engine = PolicyEngine::new(config);
        let mut last_digest: Option<String> = None;
        let mut step_results = Vec::with_capacity(scenario.steps.len());
        let mut scenario_failed_steps = 0usize;

        for (idx, step) in scenario.steps.into_iter().enumerate() {
            let ev = convert_fixture_event(&step.event, &step.payload, &mut last_digest)
                .map_err(|e| format!("scenario `{}` step {idx}: {e}", scenario.id))?;
            let actual = engine.step(step.t, ev);
            let mismatches = match &step.expect {
                Some(exp) => compare_expectation(&actual, exp),
                None => Vec::new(),
            };
            let passed = mismatches.is_empty();
            if !passed {
                scenario_failed_steps += 1;
            }
            step_results.push(StepResult {
                step: idx,
                t: step.t,
                event: step.event,
                passed,
                actual,
                expect: step.expect,
                mismatches,
            });
        }

        let scenario_total = step_results.len();
        total_steps += scenario_total;
        failed_steps += scenario_failed_steps;
        let scenario_passed = scenario_failed_steps == 0;
        if !scenario_passed {
            failed_scenarios += 1;
        }

        scenario_results.push(ScenarioResult {
            id: scenario.id,
            description: scenario.description,
            mode: scenario.mode,
            passed: scenario_passed,
            total_steps: scenario_total,
            failed_steps: scenario_failed_steps,
            steps: step_results,
        });
    }

    let total_scenarios = scenario_results.len();
    let passed_scenarios = total_scenarios - failed_scenarios;

    Ok(ReplayReport {
        schema_version: suite.schema_version,
        suite: suite.suite,
        fixture: fixture_label.to_string(),
        passed: failed_scenarios == 0 && failed_steps == 0,
        total_scenarios,
        passed_scenarios,
        failed_scenarios,
        total_steps,
        failed_steps,
        scenarios: scenario_results,
    })
}

fn replay_single_fixture(
    fixture_label: &str,
    fixture: ReplayFixture,
) -> Result<ReplayReport, String> {
    let mode = fixture.config.mode;
    let mut engine = PolicyEngine::new(fixture.config);
    let mut steps = Vec::with_capacity(fixture.events.len());

    for (idx, timed) in fixture.events.into_iter().enumerate() {
        let event_name = timed.event.kind_name().to_string();
        let actual = engine.step(timed.t, timed.event);
        steps.push(StepResult {
            step: idx,
            t: timed.t,
            event: event_name,
            passed: true,
            actual,
            expect: None,
            mismatches: Vec::new(),
        });
    }

    let total_steps = steps.len();
    let scenario = ScenarioResult {
        id: fixture.name.clone(),
        description: fixture.description,
        mode,
        passed: true,
        total_steps,
        failed_steps: 0,
        steps,
    };

    Ok(ReplayReport {
        schema_version: fixture.schema_version,
        suite: fixture.name,
        fixture: fixture_label.to_string(),
        passed: true,
        total_scenarios: 1,
        passed_scenarios: 1,
        failed_scenarios: 0,
        total_steps,
        failed_steps: 0,
        scenarios: vec![scenario],
    })
}

fn compare_expectation(actual: &DecisionSnapshot, expect: &StepExpect) -> Vec<FieldMismatch> {
    let mut mismatches = Vec::new();

    macro_rules! check_field {
        ($field:ident) => {
            if let Some(ref exp_val) = expect.$field {
                if &actual.$field != exp_val {
                    mismatches.push(FieldMismatch {
                        field: stringify!($field),
                        expected: serde_json::json!(exp_val),
                        actual: serde_json::json!(&actual.$field),
                    });
                }
            }
        };
    }

    check_field!(permitted);
    check_field!(ready);
    check_field!(manual);
    check_field!(audit_paused);
    check_field!(tun_current);
    check_field!(vpn_current);
    check_field!(proxy_current);
    check_field!(audit_current);
    check_field!(generation);
    check_field!(generation_changed);
    check_field!(connections_closed);
    check_field!(reason);

    mismatches
}

fn req_bool(payload: &Value, field: &str) -> Result<bool, String> {
    payload
        .get(field)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("missing or non-boolean field `{field}`"))
}

fn req_f64(payload: &Value, field: &str) -> Result<f64, String> {
    payload
        .get(field)
        .and_then(Value::as_f64)
        .ok_or_else(|| format!("missing or non-numeric field `{field}`"))
}

fn opt_bool(payload: &Value, field: &str) -> Result<Option<bool>, String> {
    match payload.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| format!("field `{field}` must be boolean")),
    }
}

fn opt_u64(payload: &Value, field: &str) -> Result<Option<u64>, String> {
    match payload.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("field `{field}` must be an unsigned integer")),
    }
}

fn opt_i64(payload: &Value, field: &str) -> Result<Option<i64>, String> {
    match payload.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| format!("field `{field}` must be an integer")),
    }
}

fn opt_str(payload: &Value, field: &str) -> Result<Option<String>, String> {
    match payload.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| format!("field `{field}` must be a string")),
    }
}

fn opt_route_key(payload: &Value) -> Result<Option<String>, String> {
    if let Some(v) = opt_str(payload, "route_key")? {
        return Ok(Some(v));
    }
    opt_str(payload, "route")
}

fn convert_fixture_event(
    event_name: &str,
    payload: &Value,
    last_digest: &mut Option<String>,
) -> Result<Event, String> {
    if !payload.is_object() {
        return Err(format!("event `{event_name}` payload must be a JSON object"));
    }

    match event_name {
        "tick" => Ok(Event::Tick),
        "audit_sample" => Ok(Event::AuditSample {
            ok: req_bool(payload, "ok")?,
            checked: req_f64(payload, "checked")?,
            count: opt_i64(payload, "count")?.unwrap_or(0),
            recheck_ps: opt_bool(payload, "recheck_ps")?.unwrap_or(false),
            reason: opt_str(payload, "reason")?,
            channel_closed: opt_bool(payload, "channel_closed")?.unwrap_or(false),
            santa_ok: opt_bool(payload, "santa_ok")?,
        }),
        "tun_update" => Ok(Event::TunUpdate {
            ok: req_bool(payload, "ok")?,
            device: opt_str(payload, "device")?.unwrap_or_default(),
            reason: opt_str(payload, "reason")?.unwrap_or_default(),
            managed_epoch: opt_str(payload, "managed_epoch")?,
        }),
        "vpn_report" => {
            let mut ok = req_bool(payload, "ok")?;
            let retryable = opt_bool(payload, "retryable")?.unwrap_or(false);
            let is_unsafe = opt_bool(payload, "unsafe")?.unwrap_or(false);
            let failed_checks: Vec<String> = match payload.get("failed_checks") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .ok_or_else(|| "field `failed_checks` must contain strings".to_string())
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                Some(_) => return Err("field `failed_checks` must be an array of strings".into()),
            };
            let checks_count = opt_u64(payload, "checks_count")?;
            let malformed_checks = checks_count.is_some_and(|n| n != 5)
                || failed_checks.iter().any(|k| k != "exit")
                || (ok && !failed_checks.is_empty());
            let mut exit_unavailable = opt_bool(payload, "exit_unavailable")?
                .unwrap_or(retryable && !is_unsafe && !malformed_checks);
            if malformed_checks {
                ok = false;
                exit_unavailable = false;
            }
            Ok(Event::VpnReport {
                ok,
                retryable,
                exit_unavailable,
                transport_failure: opt_bool(payload, "transport_failure")?.unwrap_or(false),
                device: opt_str(payload, "device")?,
                route_key: opt_route_key(payload)?,
                managed_epoch: opt_str(payload, "managed_epoch")?,
                generation: opt_u64(payload, "generation")?,
                exit_ip: opt_str(payload, "exit_ip")?,
                exit_country: opt_str(payload, "exit_country")?,
                reason: opt_str(payload, "reason")?.unwrap_or_default(),
            })
        }
        "proxy_probe_start" => Ok(Event::ProxyProbeStart {
            generation: opt_u64(payload, "generation")?,
            route_key: opt_route_key(payload)?,
            retry: opt_bool(payload, "retry")?.unwrap_or(false),
        }),
        "proxy_probe_result" => {
            let ok = req_bool(payload, "ok")?;
            let retryable = opt_bool(payload, "retryable")?.unwrap_or(false);
            let timed_out = opt_bool(payload, "timed_out")?.unwrap_or(retryable);
            let error_kind = match payload.get("error_kind") {
                None => {
                    if !ok && retryable {
                        Some(ProbeErrorKind::TlsTimeout)
                    } else if !ok {
                        Some(ProbeErrorKind::LocalProxyConnect)
                    } else {
                        None
                    }
                }
                Some(Value::Null) => None,
                Some(v) => Some(
                    serde_json::from_value::<ProbeErrorKind>(v.clone())
                        .map_err(|e| format!("invalid `error_kind`: {e}"))?,
                ),
            };
            let http_status = match payload.get("http_status") {
                None if ok => Some(200),
                None | Some(Value::Null) => None,
                Some(v) => {
                    let code = v
                        .as_u64()
                        .ok_or_else(|| "field `http_status` must be an unsigned integer".to_string())?;
                    Some(
                        u16::try_from(code)
                            .map_err(|_| format!("`http_status` out of u16 range: {code}"))?,
                    )
                }
            };
            let detail = match opt_str(payload, "detail")? {
                Some(s) if !s.is_empty() => Some(s),
                _ => opt_str(payload, "reason")?.filter(|s| !s.is_empty()),
            };
            Ok(Event::ProxyProbeResult {
                ok,
                generation: opt_u64(payload, "generation")?,
                route_key: opt_route_key(payload)?,
                error_kind,
                timed_out,
                http_status,
                elapsed_ms: opt_u64(payload, "elapsed_ms")?,
                is_retry: opt_bool(payload, "is_retry")?.unwrap_or(false),
                cycle_timed_out: opt_bool(payload, "cycle_timed_out")?.unwrap_or(false),
                detail,
            })
        }
        "manual_set" => Ok(Event::ManualSet {
            blocked: req_bool(payload, "blocked")?,
        }),
        "route_change" => {
            let ok = opt_bool(payload, "ok")?.unwrap_or(true);
            let route = opt_route_key(payload)?;
            let digest = opt_str(payload, "digest")?;
            let explicit_changed = opt_bool(payload, "digest_changed")?;
            let computed_changed = match (&*last_digest, &digest) {
                (Some(prev), Some(curr)) => prev != curr,
                _ => false,
            };
            if digest.is_some() {
                *last_digest = digest;
            }
            Ok(Event::RouteChange {
                route_key: if ok { route } else { None },
                digest_changed: explicit_changed.unwrap_or(computed_changed),
                automatic: opt_bool(payload, "automatic")?.unwrap_or(true),
                reason: opt_str(payload, "reason")?,
            })
        }
        "managed_epoch_change" => Ok(Event::ManagedEpochChange {
            epoch: opt_str(payload, "epoch")?,
            filter_error: opt_bool(payload, "filter_error")?.unwrap_or(false),
            reason: opt_str(payload, "reason")?,
        }),
        "recheck_pool" => Ok(Event::RecheckPool {
            route_view_present: opt_bool(payload, "route_view_present")?.unwrap_or(true),
        }),
        "dns_diagnostic" => Ok(Event::DnsDiagnostic {
            sources_ok: opt_u64(payload, "sources_ok")?.unwrap_or(0).min(u8::MAX as u64) as u8,
            sources_total: opt_u64(payload, "sources_total")?.unwrap_or(4).min(u8::MAX as u64) as u8,
            warning: opt_bool(payload, "warning")?.unwrap_or(false),
            detail: opt_str(payload, "detail")?,
        }),
        other => Err(format!("unknown fixture event type `{other}`")),
    }
}

// ---------------------------------------------------------------------------
// `digest-v2` Subcommand Implementation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DigestKind {
    Auto,
    Node,
    Group,
    ManagedConfig,
    ExternalFailover,
}

fn parse_digest_kind(args: &[String]) -> Result<DigestKind, String> {
    match args {
        [] => Ok(DigestKind::Auto),
        [flag, value] if flag == "--kind" => match value.as_str() {
            "auto" => Ok(DigestKind::Auto),
            "node" => Ok(DigestKind::Node),
            "group" => Ok(DigestKind::Group),
            "managed-config" => Ok(DigestKind::ManagedConfig),
            "external-failover" => Ok(DigestKind::ExternalFailover),
            other => Err(format!(
                "invalid `--kind` value `{other}` (expected auto|node|group|managed-config|external-failover)"
            )),
        },
        _ => Err("invalid arguments for `digest-v2`".to_string()),
    }
}

fn read_bounded_stdin() -> Result<Vec<u8>, String> {
    let limit = (MAX_INPUT_BYTES as u64) + 1;
    let mut buf = Vec::new();
    io::stdin()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read stdin: {e}"))?;
    if buf.len() > MAX_INPUT_BYTES {
        return Err(DigestError::InputTooLarge {
            limit: MAX_INPUT_BYTES,
        }
        .to_string());
    }
    Ok(buf)
}

fn compute_digest_v2(raw_bytes: &[u8], kind: DigestKind) -> Result<String, DigestError> {
    let canonical = digest::parse_strict_json_bytes(raw_bytes)?;
    let value = canonical.to_json_value()?;
    let obj = value
        .as_object()
        .ok_or_else(|| DigestError::InvalidStructure {
            context: "digest-v2 input",
            detail: "expected a top-level JSON object".into(),
        })?;

    match kind {
        DigestKind::Node => digest::node_digest_v2(&value),
        DigestKind::Group => compute_group_or_standalone_digest(obj, &value),
        DigestKind::ManagedConfig => digest::managed_config_digest_v2(&value),
        DigestKind::ExternalFailover => compute_external_failover_digest(obj),
        DigestKind::Auto => {
            if obj.get("group").is_some_and(Value::is_object)
                && obj.get("proxies").is_some_and(Value::is_array)
            {
                compute_group_bundle_digest(obj)
            } else if obj.get("entry_group").is_some_and(Value::is_string)
                && obj.get("fallback_group").is_some_and(Value::is_string)
                && obj.get("test_url").is_some_and(Value::is_string)
                && obj.get("members").is_some_and(Value::is_array)
            {
                compute_external_failover_digest(obj)
            } else if obj.get("mode").is_some_and(Value::is_string)
                && obj.get("proxies").is_some_and(Value::is_array)
                && obj.get("proxy-groups").is_some_and(Value::is_array)
            {
                digest::managed_config_digest_v2(&value)
            } else if obj.get("proxies").is_some_and(Value::is_array) {
                compute_standalone_group_digest(obj, &value)
            } else {
                digest::node_digest_v2(&value)
            }
        }
    }
}

fn compute_group_or_standalone_digest(
    obj: &serde_json::Map<String, Value>,
    value: &Value,
) -> Result<String, DigestError> {
    if obj.get("group").is_some_and(Value::is_object)
        && obj.get("proxies").is_some_and(Value::is_array)
    {
        compute_group_bundle_digest(obj)
    } else {
        compute_standalone_group_digest(obj, value)
    }
}

fn compute_group_bundle_digest(obj: &serde_json::Map<String, Value>) -> Result<String, DigestError> {
    for key in obj.keys() {
        if key != "group" && key != "proxies" {
            return Err(DigestError::UnknownField {
                context: "group digest bundle",
                field: key.clone(),
            });
        }
    }
    let group = obj.get("group").ok_or(DigestError::MissingField {
        context: "group digest bundle",
        field: "group",
    })?;
    let proxies = obj
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or(DigestError::MissingField {
            context: "group digest bundle",
            field: "proxies",
        })?;
    digest::group_digest_v2(group, proxies)
}

fn compute_standalone_group_digest(
    obj: &serde_json::Map<String, Value>,
    value: &Value,
) -> Result<String, DigestError> {
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(DigestError::MissingField {
            context: "proxy group",
            field: "name",
        })?;
    validate_group_identifier(name, "proxy group")?;

    let group_type = obj
        .get("type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(DigestError::MissingField {
            context: "proxy group",
            field: "type",
        })?;
    if group_type.as_bytes().contains(&0) {
        return Err(DigestError::InvalidFieldValue {
            context: "proxy group",
            field: "type",
            detail: "embedded NUL byte is forbidden".into(),
        });
    }

    let members = obj
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or(DigestError::MissingField {
            context: "proxy group",
            field: "proxies",
        })?;
    if members.is_empty() {
        return Err(DigestError::InvalidFieldValue {
            context: "proxy group",
            field: "proxies",
            detail: "member list must not be empty".into(),
        });
    }

    let mut seen = BTreeSet::new();
    for entry in members {
        let member = entry
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DigestError::InvalidFieldValue {
                context: "proxy group",
                field: "proxies",
                detail: "every member name must be a non-empty string".into(),
            })?;
        validate_group_identifier(member, "proxy group member")?;
        if !seen.insert(member) {
            return Err(DigestError::DuplicateName {
                context: "proxy group members",
                name: member.to_string(),
            });
        }
    }

    digest::domain_digest_v2(DOMAIN_MANAGED_FAILOVER, value)
}

fn compute_external_failover_digest(
    obj: &serde_json::Map<String, Value>,
) -> Result<String, DigestError> {
    let entry_group = obj
        .get("entry_group")
        .and_then(Value::as_str)
        .ok_or(DigestError::MissingField {
            context: "external failover",
            field: "entry_group",
        })?;
    let fallback_group = obj
        .get("fallback_group")
        .and_then(Value::as_str)
        .ok_or(DigestError::MissingField {
            context: "external failover",
            field: "fallback_group",
        })?;
    let test_url = obj
        .get("test_url")
        .and_then(Value::as_str)
        .ok_or(DigestError::MissingField {
            context: "external failover",
            field: "test_url",
        })?;
    let members = obj
        .get("members")
        .and_then(Value::as_array)
        .ok_or(DigestError::MissingField {
            context: "external failover",
            field: "members",
        })?;
    digest::external_failover_digest_v2(entry_group, fallback_group, test_url, members)
}

fn validate_group_identifier(name: &str, context: &'static str) -> Result<(), DigestError> {
    if name.is_empty() || name == "." || name == ".." || name.as_bytes().contains(&0) {
        return Err(DigestError::InvalidFieldValue {
            context,
            field: "name",
            detail: "name must be non-empty, not '.'/'..', and free of NUL bytes".into(),
        });
    }
    if RESERVED_PROXY_NAMES
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
    {
        return Err(DigestError::ReservedNameForbidden {
            context,
            name: name.to_string(),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CLI Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn replay_cli_passes_all_canonical_gateway_fixtures() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures/gateway");
        let mut paths: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        paths.sort();
        assert!(paths.len() >= 3, "expected at least 3 fixture suites");
        for path in paths {
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            let report = execute_replay(path.to_str().unwrap()).unwrap();
            assert!(
                report.passed,
                "fixture {name} failed replay: {:?}",
                report
                    .scenarios
                    .iter()
                    .filter(|s| !s.passed)
                    .map(|s| (&s.id, s.steps.iter().filter(|st| !st.passed).collect::<Vec<_>>()))
                    .collect::<Vec<_>>()
            );
            assert_eq!(report.failed_scenarios, 0);
            assert_eq!(report.failed_steps, 0);
            assert!(report.total_scenarios > 0);
            assert!(report.total_steps > 0);
        }
    }

    #[test]
    fn replay_cli_detects_expectation_mismatch_and_reports_fields() {
        let fixture = r#"{
            "schema_version": 1,
            "suite": "mismatch_probe",
            "scenarios": [
                {
                    "id": "expected_failure",
                    "mode": "external",
                    "initial": {"manual": false, "require_tun": true, "require_vpn": true},
                    "steps": [
                        {
                            "t": 1000.0,
                            "event": "tick",
                            "payload": {},
                            "expect": {
                                "permitted": true,
                                "ready": false,
                                "manual": false,
                                "audit_paused": false,
                                "tun_current": false,
                                "vpn_current": false,
                                "proxy_current": false,
                                "audit_current": false,
                                "generation_changed": false,
                                "connections_closed": false
                            }
                        }
                    ]
                }
            ]
        }"#;
        let report = replay_json_str("inline.json", fixture).unwrap();
        assert!(!report.passed);
        assert_eq!(report.failed_scenarios, 1);
        assert_eq!(report.failed_steps, 1);
        assert!(!report.scenarios[0].passed);
        assert_eq!(report.scenarios[0].steps[0].mismatches.len(), 1);
        assert_eq!(report.scenarios[0].steps[0].mismatches[0].field, "permitted");
    }

    #[test]
    fn digest_v2_cli_matches_node_and_group_digests_and_rejects_bad_input() {
        let node_a = br#"{"name":"us-1","type":"vless","server":"1.2.3.4","port":443,"reality-opts":{"short-id":"abcd","public-key":"pk1"}}"#;
        let node_b = br#"{"port":443,"reality-opts":{"public-key":"pk1","short-id":"abcd"},"server":"1.2.3.4","type":"vless","name":"us-1"}"#;
        let hex_a = compute_digest_v2(node_a, DigestKind::Auto).unwrap();
        let hex_b = compute_digest_v2(node_b, DigestKind::Auto).unwrap();
        assert_eq!(hex_a.len(), 64);
        assert_eq!(hex_a, hex_b);
        assert_eq!(
            hex_a,
            digest::node_digest_v2(&serde_json::from_slice(node_a).unwrap()).unwrap()
        );

        // Group bundle matches `digest::group_digest_v2` and preserves member priority order.
        let bundle_1 = br#"{
            "group": {"name": "Auto", "type": "fallback", "proxies": ["us-1", "jp-1"]},
            "proxies": [
                {"name": "us-1", "type": "vless", "server": "1.2.3.4", "port": 443},
                {"name": "jp-1", "type": "trojan", "server": "5.6.7.8", "port": 443}
            ]
        }"#;
        let bundle_2 = br#"{
            "proxies": [
                {"port": 443, "server": "5.6.7.8", "type": "trojan", "name": "jp-1"},
                {"port": 443, "server": "1.2.3.4", "type": "vless", "name": "us-1"}
            ],
            "group": {"proxies": ["us-1", "jp-1"], "type": "fallback", "name": "Auto"}
        }"#;
        let bundle_swapped = br#"{
            "group": {"name": "Auto", "type": "fallback", "proxies": ["jp-1", "us-1"]},
            "proxies": [
                {"name": "us-1", "type": "vless", "server": "1.2.3.4", "port": 443},
                {"name": "jp-1", "type": "trojan", "server": "5.6.7.8", "port": 443}
            ]
        }"#;
        let g1 = compute_digest_v2(bundle_1, DigestKind::Auto).unwrap();
        let g2 = compute_digest_v2(bundle_2, DigestKind::Auto).unwrap();
        let g_swapped = compute_digest_v2(bundle_swapped, DigestKind::Auto).unwrap();
        assert_eq!(g1, g2);
        assert_ne!(g1, g_swapped);

        // Standalone group object works, respects key order invariance + member order, rejects DIRECT.
        let sg_a = br#"{"name":"Auto","type":"fallback","proxies":["us-1","jp-1"]}"#;
        let sg_b = br#"{"proxies":["us-1","jp-1"],"type":"fallback","name":"Auto"}"#;
        let sg_swapped = br#"{"name":"Auto","type":"fallback","proxies":["jp-1","us-1"]}"#;
        let sg_direct = br#"{"name":"Auto","type":"fallback","proxies":["DIRECT"]}"#;
        assert_eq!(
            compute_digest_v2(sg_a, DigestKind::Auto).unwrap(),
            compute_digest_v2(sg_b, DigestKind::Auto).unwrap()
        );
        assert_ne!(
            compute_digest_v2(sg_a, DigestKind::Auto).unwrap(),
            compute_digest_v2(sg_swapped, DigestKind::Auto).unwrap()
        );
        assert!(compute_digest_v2(sg_direct, DigestKind::Auto).is_err());

        // Duplicate keys and BOMs fail closed.
        let dup_key = br#"{"name":"us-1","name":"us-2","type":"vless"}"#;
        assert!(matches!(
            compute_digest_v2(dup_key, DigestKind::Auto),
            Err(DigestError::DuplicateKey { .. })
        ));
    }

    #[test]
    fn service_cli_args_parser_enforces_strict_flags() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert_eq!(parse_service_args(&s(&["--service"])), Ok(false));
        assert_eq!(
            parse_service_args(&s(&["--service", "--verify-isolation"])),
            Ok(true)
        );
        assert_eq!(
            parse_service_args(&s(&["--verify-isolation", "--service"])),
            Ok(true)
        );
        assert!(parse_service_args(&s(&["--verify-isolation"])).is_err());
        assert!(parse_service_args(&s(&["--service", "--service"])).is_err());
        assert!(parse_service_args(&s(&["--service", "--unknown"])).is_err());
    }

    #[test]
    fn verify_santa_cli_rejects_bad_args_missing_bad_size_and_symlink() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert!(parse_verify_santa_args(&s(&[])).is_err());
        assert!(parse_verify_santa_args(&s(&["a", "b"])).is_err());
        assert_eq!(
            parse_verify_santa_args(&s(&["/tmp/foo.pkg"])),
            Ok(Path::new("/tmp/foo.pkg"))
        );
        assert_eq!(
            parse_verify_santa_args(&s(&["--", "-weird.pkg"])),
            Ok(Path::new("-weird.pkg"))
        );

        let dir = tempfile::TempDir::new().expect("tempdir");
        let missing = dir.path().join("missing.pkg");
        assert_eq!(execute_verify_santa(&missing), ExitCode::from(1));

        let bad_size = dir.path().join("small.pkg");
        fs::write(&bad_size, b"not-a-santa-pkg").unwrap();
        assert_eq!(execute_verify_santa(&bad_size), ExitCode::from(1));

        let link = dir.path().join("link.pkg");
        std::os::unix::fs::symlink(&bad_size, &link).unwrap();
        assert_eq!(execute_verify_santa(&link), ExitCode::from(1));
    }

    #[test]
    fn setup_inspect_cli_args_parser_handles_flags_and_rejects_unknown() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_setup_inspect_args(&s(&[])),
            Ok(SetupInspectOpts::default())
        );
        assert_eq!(
            parse_setup_inspect_args(&s(&["--configure-shortcut"])),
            Ok(SetupInspectOpts {
                configure_shortcut: true,
                app_contents: None,
            })
        );
        assert_eq!(
            parse_setup_inspect_args(&s(&["--app-contents", "/tmp/App.app/Contents"])),
            Ok(SetupInspectOpts {
                configure_shortcut: false,
                app_contents: Some(PathBuf::from("/tmp/App.app/Contents")),
            })
        );
        assert!(parse_setup_inspect_args(&s(&["--app-contents"])).is_err());
        assert!(parse_setup_inspect_args(&s(&["--app-contents", ""])).is_err());
        assert!(parse_setup_inspect_args(&s(&["--bogus"])).is_err());
    }

    #[test]
    fn cli_dispatch_handles_help_version_and_invalid_invocations() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert_eq!(run_cli(&s(&["--help"])), ExitCode::SUCCESS);
        assert_eq!(run_cli(&s(&["--version"])), ExitCode::SUCCESS);
        assert_eq!(run_cli(&s(&[])), ExitCode::from(2));
        assert_eq!(run_cli(&s(&["unknown-cmd"])), ExitCode::from(2));
        assert_eq!(run_cli(&s(&["--verify-isolation"])), ExitCode::from(2));
        assert_eq!(run_cli(&s(&["verify-santa"])), ExitCode::from(2));
        assert_eq!(run_cli(&s(&["setup-inspect", "--bogus"])), ExitCode::from(2));
        assert_eq!(run_cli(&s(&["cm-core-serve", "--bogus"])), ExitCode::from(2));
    }

    #[test]
    fn cm_core_serve_args_parser_handles_flags_and_rejects_invalid() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_cm_core_serve_args(&s(&[])),
            Ok(CmCoreServeOpts::default())
        );
        assert_eq!(
            parse_cm_core_serve_args(&s(&["--support-dir", "/tmp/cm-test", "--auto-start-slots"])),
            Ok(CmCoreServeOpts {
                support_dir: Some(PathBuf::from("/tmp/cm-test")),
                auto_start_slots: true,
            })
        );
        assert_eq!(
            parse_cm_core_serve_args(&s(&["--config-dir", "/tmp/cm-cfg"])),
            Ok(CmCoreServeOpts {
                support_dir: Some(PathBuf::from("/tmp/cm-cfg")),
                auto_start_slots: false,
            })
        );
        assert!(parse_cm_core_serve_args(&s(&["--support-dir"])).is_err());
        assert!(parse_cm_core_serve_args(&s(&["--config-dir", ""])).is_err());
        assert!(parse_cm_core_serve_args(&s(&["--unknown"])).is_err());
    }
}

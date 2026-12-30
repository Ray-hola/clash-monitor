//! Unprivileged integration tests for `cm-helper` security boundaries and
//! statically linked `Sources/status.c` FFI (NO root, NO `pfctl` writes,
//! NO network egress).
//!
//! Coverage:
//! 1. Static `Sources/status.c` FFI (`ffi::owns_listener`, `ffi::check_listener`,
//!    `ffi::process_birth`, `ffi::peer_audit_info`, `ffi::monotonic_now_ns`, plus
//!    cross-module `audit::verify_managed_mihomo_listener` / `verify_gateway_listener`
//!    and `mihomo_runner::lookup_nobody`).
//! 2. PF anchor rule synthesis & fail-closed validation: external (4 rules),
//!    managed (6 rules), lockdown-only (2 rules), pure baseline verification, and
//!    rejection of bad UID/GID/port/anchor values.
//! 3. `StrictJsonSeed` + Stage-1 closed-world validation + Stage-2 runtime
//!    config synthesis: rejects duplicate keys, `tun.enable=true`, `allow-lan=true`,
//!    `external-controller`, `script`, `proxy-providers`, caller-supplied
//!    `authentication` (and related injections); verifies 256-bit CSPRNG auth,
//!    redacted `Debug`/`Display`, redacted stderr buffer, and atomic `0440`
//!    unprivileged runtime directory materialization.
//! 4. Multiplexed binary frame codec: cleanly rejects oversize (`> 1 MiB` and
//!    per-kind ceiling), truncated headers/payloads, OOM-amplification attempts,
//!    empty/unknown frames, and trailing bytes in both sync and async paths.

use cm_helper::audit::{verify_gateway_listener, verify_managed_mihomo_listener};
use cm_helper::config::{
    canonical_json_bytes, compute_managed_config_digest_v2, decode_apply_managed_config_payload,
    decode_frame, decode_single_frame, encode_apply_managed_config_frame, encode_frame,
    is_valid_sha256_hex, parse_strict_json_bytes, read_frame, read_frame_async,
    read_frame_async_timeout, sha256_hex, synthesize_runtime_config,
    synthesize_runtime_config_with_fresh_creds, validate_stage1_config_bytes, write_frame,
    write_frame_async_timeout, ApplyManagedConfigMeta, ConfigError, FrameKind, HelperMessage,
    HelperMode, JsonBudget, ProxyCredentials, RawFrame, RpcResponsePayload, SessionSecret,
    StrictJsonLimits, StrictJsonSeed, IPC_PROTOCOL_VERSION, MANAGED_UPSTREAM_PORT, MAX_CMD_FRAME,
    MAX_IPC_FRAME, MAX_MANAGED_CONFIG_BYTES, MAX_SMALL_RPC_FRAME,
};
use cm_helper::ffi::{self, FfiError, ListenerResult};
use cm_helper::mihomo_runner::{
    extract_config_secrets, lookup_nobody, RedactedStderrBuffer, RuntimeDir, RuntimeDirConfig,
};
use cm_helper::pf::{
    self, compute_pf_signature_from_outputs, external_rules, lockdown_only_rules, managed_rules,
    rules_for_mode, validate_anchor, validate_gid, validate_gid_for_uid, validate_port,
    validate_port_u32, validate_uid, verify_pf_baseline_from_outputs, PfError, PfPolicyMode,
    EXTERNAL_UPSTREAM_PORT, MANAGED_UPSTREAM_PORT as PF_MANAGED_UPSTREAM_PORT,
};
use serde::de::DeserializeSeed;
use serde_json::{json, Map, Value};
use std::fs;
use std::io::Cursor;
use std::net::{TcpListener, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;
use tokio::io::AsyncWriteExt;

/// Serializes tests that bind INET sockets in this test process so
/// `strict_no_extra = true` never observes sockets created by sibling tests.
static SELF_SOCKET_LOCK: Mutex<()> = Mutex::new(());

fn current_ids() -> (i32, u32, u32, u32, u32) {
    // SAFETY: POSIX process identity getters take no arguments and never fail.
    unsafe {
        (
            libc::getpid(),
            libc::getuid(),
            libc::getgid(),
            libc::geteuid(),
            libc::getegid(),
        )
    }
}

fn sample_stage1_value() -> Value {
    json!({
        "mode": "global",
        "allow-lan": false,
        "bind-address": "127.0.0.1",
        "port": 0,
        "socks-port": 0,
        "mixed-port": 0,
        "redir-port": 0,
        "tproxy-port": 0,
        "log-level": "warning",
        "ipv6": false,
        "find-process-mode": "off",
        "tcp-concurrent": false,
        "unified-delay": true,
        "geo-auto-update": false,
        "geodata-mode": false,
        "profile": {
            "store-selected": false,
            "store-fake-ip": false
        },
        "tun": {
            "enable": false,
            "auto-route": false,
            "auto-detect-interface": false
        },
        "dns": {
            "enable": true,
            "ipv6": false,
            "use-hosts": false,
            "use-system-hosts": false,
            "enhanced-mode": "redir-host",
            "prefer-h3": false,
            "respect-rules": false,
            "fallback": [],
            "fallback-filter": { "geoip": false },
            "nameserver": [
                "https://1.1.1.1/dns-query#GLOBAL",
                "https://1.0.0.1/dns-query#GLOBAL"
            ],
            "proxy-server-nameserver": [
                "https://1.1.1.1/dns-query",
                "https://1.0.0.1/dns-query"
            ],
            "default-nameserver": ["127.0.0.1:1"]
        },
        "proxies": [
            {
                "name": "Edge-VLESS",
                "type": "vless",
                "server": "93.184.216.34",
                "port": 443,
                "uuid": "550e8400-e29b-41d4-a716-446655440000",
                "tls": true,
                "flow": "xtls-rprx-vision",
                "network": "tcp",
                "servername": "cdn.example.com",
                "client-fingerprint": "chrome",
                "udp": false,
                "skip-cert-verify": false,
                "reality-opts": {
                    "public-key": "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
                    "short-id": "a1b2c3d4"
                }
            },
            {
                "name": "Edge-Trojan",
                "type": "trojan",
                "server": "edge.example.com",
                "port": 443,
                "password": "synthetic-trojan-test-password-001",
                "sni": "edge.example.com",
                "network": "ws",
                "udp": false,
                "skip-cert-verify": false,
                "ws-opts": {
                    "path": "/ws",
                    "headers": { "Host": "edge.example.com" }
                }
            }
        ],
        "proxy-groups": [
            {
                "name": "ClaudeAuto",
                "type": "fallback",
                "proxies": ["Edge-VLESS", "Edge-Trojan"],
                "url": "https://www.gstatic.com/generate_204",
                "interval": 300,
                "timeout": 3500,
                "lazy": true
            },
            {
                "name": "ClaudeEntry",
                "type": "select",
                "proxies": ["ClaudeAuto", "Edge-VLESS", "Edge-Trojan"]
            }
        ],
        "listeners": [
            {
                "name": "protected-gateway",
                "type": "mixed",
                "listen": "127.0.0.1",
                "port": 17893,
                "proxy": "ClaudeEntry",
                "udp": false
            }
        ],
        "rules": []
    })
}

fn mutate_and_rehash(mutate: impl FnOnce(&mut Map<String, Value>)) -> (Vec<u8>, String) {
    let mut val = sample_stage1_value();
    mutate(val.as_object_mut().expect("stage1 fixture is object"));
    let bytes = serde_json::to_vec(&val).expect("serialize mutated stage1");
    let digest = compute_managed_config_digest_v2(&val).unwrap_or_else(|_| "0".repeat(64));
    (bytes, digest)
}

// ===========================================================================
// 1. Static `Sources/status.c` FFI (Loopback TCP Listener + Unix Peer Audit)
// ===========================================================================

#[test]
fn status_c_ffi_loopback_listener_owned_and_wrong_port_not_found() {
    let _guard = SELF_SOCKET_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let (pid, uid, gid, _euid, _egid) = current_ids();

    // Fetch exact kernel-reported executable path via `peer_audit_info` so
    // `proc_pidpath` matching is immune to macOS firmlinks/symlinks.
    let (sa, _sb) = UnixStream::pair().expect("UnixStream::pair");
    let self_audit = ffi::peer_audit_info(sa.as_raw_fd()).expect("self peer_audit_info");
    let self_path = self_audit.path;
    let birth = ffi::process_birth(pid, uid, gid, Some(&self_path)).expect("self process_birth");
    assert!(birth > 0);
    assert_eq!(birth, self_audit.birth_us);

    // Bind a real loopback TCP listener on an ephemeral port.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
    let port = listener.local_addr().expect("listener local_addr").port();
    assert!(port > 0);

    // Positive checks: `owns_listener` == true and `check_listener` == Owned.
    assert!(ffi::owns_listener(pid, uid, gid, port));
    assert_eq!(
        ffi::check_listener(pid, birth, uid, gid, Some(&self_path), port, true),
        ListenerResult::Owned
    );
    assert_eq!(
        ffi::check_listener(pid, 0, uid, gid, None, port, false),
        ListenerResult::Owned
    );

    // Cross-module audit wrappers agree on the live loopback listener.
    assert_eq!(
        verify_managed_mihomo_listener(pid as u32, birth, uid, gid, &self_path, port),
        Ok(())
    );
    assert_eq!(
        verify_gateway_listener(pid as u32, birth, uid, gid, Some(&self_path), port),
        Ok(())
    );

    // Wrong port MUST return false / NotFound in non-strict mode, and
    // UnexpectedBind in strict mode (`strict_no_extra = true`) because the
    // process is listening on a different TCP port (`port != wrong_port`).
    let wrong_port = if port > 1 { port - 1 } else { port + 1 };
    assert!(!ffi::owns_listener(pid, uid, gid, wrong_port));
    assert_eq!(
        ffi::check_listener(pid, birth, uid, gid, Some(&self_path), wrong_port, false),
        ListenerResult::NotFound
    );
    assert_eq!(
        ffi::check_listener(pid, birth, uid, gid, Some(&self_path), wrong_port, true),
        ListenerResult::UnexpectedBind
    );
    assert_eq!(
        verify_gateway_listener(pid as u32, birth, uid, gid, Some(&self_path), wrong_port),
        Err(ListenerResult::NotFound)
    );
    assert_eq!(
        verify_managed_mihomo_listener(pid as u32, birth, uid, gid, &self_path, wrong_port),
        Err(ListenerResult::UnexpectedBind)
    );

    // Strict mode (`strict_no_extra = true`) rejects a second loopback listener
    // owned by the same process, while non-strict mode still reports Owned.
    {
        let _extra = TcpListener::bind("127.0.0.1:0").expect("bind extra listener");
        assert_eq!(
            ffi::check_listener(pid, birth, uid, gid, Some(&self_path), port, true),
            ListenerResult::UnexpectedBind
        );
        assert_eq!(
            ffi::check_listener(pid, birth, uid, gid, Some(&self_path), port, false),
            ListenerResult::Owned
        );
    }

    // Credential, birth, path, and invalid-sentinel fail-closed checks.
    assert!(!ffi::owns_listener(pid, uid.wrapping_add(1), gid, port));
    assert_eq!(
        ffi::check_listener(pid, birth, uid.wrapping_add(1), gid, None, port, false),
        ListenerResult::CredMismatch
    );
    assert_eq!(
        ffi::check_listener(pid, birth, 4_294_967_294, 4_294_967_294, None, port, false),
        ListenerResult::CredMismatch
    );
    assert_eq!(
        ffi::check_listener(pid, birth + 1, uid, gid, None, port, false),
        ListenerResult::BirthMismatch
    );
    assert_eq!(
        ffi::check_listener(pid, birth, uid, gid, Some("/bin/not-this-process"), port, false),
        ListenerResult::PathMismatch
    );
    assert!(!ffi::owns_listener(0, uid, gid, port));
    assert!(!ffi::owns_listener(pid, uid, gid, 0));
    assert!(!ffi::owns_listener(pid, u32::MAX, gid, port));
    assert!(!ffi::owns_listener(pid, uid, u32::MAX, port));
    assert_eq!(
        ffi::check_listener(0, birth, uid, gid, None, port, false),
        ListenerResult::Invalid
    );
    assert_eq!(
        ffi::check_listener(pid, birth, u32::MAX, gid, None, port, false),
        ListenerResult::Invalid
    );
    assert_eq!(
        ffi::check_listener(pid, birth, uid, u32::MAX, None, port, false),
        ListenerResult::Invalid
    );
    assert_eq!(
        ffi::check_listener(pid, birth, uid, gid, None, 0, false),
        ListenerResult::Invalid
    );

    // Dropping the listener immediately transitions ownership to NotFound
    // under both non-strict and strict modes.
    drop(listener);
    assert!(!ffi::owns_listener(pid, uid, gid, port));
    assert_eq!(
        ffi::check_listener(pid, birth, uid, gid, Some(&self_path), port, false),
        ListenerResult::NotFound
    );
    assert_eq!(
        ffi::check_listener(pid, birth, uid, gid, Some(&self_path), port, true),
        ListenerResult::NotFound
    );
    assert_eq!(
        verify_managed_mihomo_listener(pid as u32, birth, uid, gid, &self_path, port),
        Err(ListenerResult::NotFound)
    );
}

#[test]
fn status_c_ffi_peer_audit_info_over_unix_stream_pair_and_nobody_lookup() {
    let _guard = SELF_SOCKET_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let (pid, uid, gid, euid, egid) = current_ids();

    let (sock_a, sock_b) = UnixStream::pair().expect("UnixStream::pair");
    let info_a = ffi::peer_audit_info(sock_a.as_raw_fd()).expect("peer_audit_info(a)");
    let info_b = ffi::peer_audit_info(sock_b.as_raw_fd()).expect("peer_audit_info(b)");
    assert_eq!(info_a, info_b);

    // Verify pid, uid, gid, birth, and executable path against current process.
    assert_eq!(info_a.pid, pid as u32);
    assert_eq!(info_a.uid, euid);
    assert_eq!(info_a.gid, egid);
    assert!(info_a.birth_us > 0);
    assert!(!info_a.path.is_empty());

    let peer_path = Path::new(&info_a.path);
    assert!(peer_path.is_absolute(), "peer path must be absolute");
    assert!(peer_path.exists(), "peer path must exist on disk");

    let current_exe = std::env::current_exe().expect("std::env::current_exe");
    assert_eq!(
        fs::canonicalize(peer_path).expect("canonicalize peer path"),
        fs::canonicalize(&current_exe).expect("canonicalize current_exe")
    );
    assert_eq!(
        ffi::process_birth(pid, uid, gid, Some(&info_a.path)),
        Some(info_a.birth_us)
    );

    // Invalid FD and non-AF_UNIX socket FD fail closed.
    assert_eq!(
        ffi::peer_audit_info(-1),
        Err(FfiError::InvalidArgument("sock_fd must be non-negative"))
    );
    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp");
    assert_eq!(
        ffi::peer_audit_info(udp.as_raw_fd()),
        Err(FfiError::PeerAuditFailed)
    );

    // Sleep-advancing monotonic clock (`CLOCK_MONOTONIC`) is positive and monotonic.
    let t0 = ffi::monotonic_now_ns();
    let t1 = ffi::monotonic_now_ns();
    assert!(t0 > 0);
    assert!(t1 >= t0);

    // Dynamic `nobody` lookup preserves unsigned macOS nobody (4294967294), never 0 / u32::MAX.
    let nobody = lookup_nobody().expect("dynamic getpwnam_r(\"nobody\")");
    assert_ne!(nobody.uid, 0);
    assert_ne!(nobody.gid, 0);
    assert_ne!(nobody.uid, u32::MAX);
    assert_ne!(nobody.gid, u32::MAX);
    #[cfg(target_os = "macos")]
    {
        assert_eq!(nobody.uid, 4_294_967_294);
        assert_eq!(nobody.gid, 4_294_967_294);
    }
}

// ===========================================================================
// 2. PF Anchor Rule Generation & Bad UID / GID / Port Rejection
// ===========================================================================

#[test]
fn pf_rules_external_4_managed_6_lockdown_2_and_baseline_verification() {
    let uid = 501;
    let gid = 60_501;
    let app_port = 45_678;

    // 1. External TUN / cm-core mode: exact 4 rules (including ICMP/non-TCP-UDP block).
    let ext = external_rules(app_port, gid).expect("external rules");
    let ext_lines: Vec<&str> = ext.lines().collect();
    assert_eq!(ext_lines.len(), 4, "external mode must emit exactly 4 rules");
    assert_eq!(
        ext_lines[0],
        "pass out quick on lo0 proto tcp from any to 127.0.0.1 port 45678 group 60501 keep state"
    );
    assert_eq!(
        ext_lines[1],
        "block return out quick proto { tcp udp } from any to any group 60501"
    );
    assert_eq!(
        ext_lines[2],
        "block drop out quick from any to any group 60501"
    );
    assert_eq!(
        ext_lines[3],
        "block return out quick on lo0 proto tcp from any to 127.0.0.1 port 45678"
    );
    assert!(!ext.contains("17893"));
    assert_eq!(
        rules_for_mode(PfPolicyMode::External, Some(app_port), uid, gid).unwrap(),
        ext
    );

    // 2. Managed Mihomo mode: exact 6 rules (external 4 + 17893 user fence).
    let managed = managed_rules(app_port, uid, gid).expect("managed rules");
    let managed_lines: Vec<&str> = managed.lines().collect();
    assert_eq!(
        managed_lines.len(),
        6,
        "managed mode must emit exactly 6 rules"
    );
    assert_eq!(&managed_lines[..4], &ext_lines[..]);
    assert_eq!(
        managed_lines[4],
        "pass out quick on lo0 proto tcp from any to 127.0.0.1 port 17893 user 501 keep state"
    );
    assert_eq!(
        managed_lines[5],
        "block return out quick on lo0 proto tcp from any to 127.0.0.1 port 17893"
    );
    // Group block rules (indices 1 & 2) MUST precede the `user 501 -> 17893` allow rule (index 4)
    // so protected apps cannot bypass the gateway directly to Mihomo or via ICMP/non-TCP-UDP.
    assert!(managed_lines[1].contains("block return out quick") && managed_lines[1].contains("group 60501"));
    assert!(managed_lines[2].contains("block drop out quick") && managed_lines[2].contains("group 60501"));
    assert!(managed_lines[4].contains("port 17893 user 501"));
    assert_eq!(
        rules_for_mode(PfPolicyMode::Managed, Some(app_port), uid, gid).unwrap(),
        managed
    );

    // 3. Lockdown-only degradation mode: exact 2 rules, releasing app_port & 17893.
    let lockdown = lockdown_only_rules(gid).expect("lockdown-only rules");
    let lockdown_lines: Vec<&str> = lockdown.lines().collect();
    assert_eq!(
        lockdown_lines.len(),
        2,
        "lockdown-only mode must emit exactly 2 rules"
    );
    assert_eq!(
        lockdown_lines[0],
        "block return out quick proto { tcp udp } from any to any group 60501"
    );
    assert_eq!(
        lockdown_lines[1],
        "block drop out quick from any to any group 60501"
    );
    assert!(!lockdown.contains("pass "));
    assert!(!lockdown.contains("127.0.0.1"));
    assert!(!lockdown.contains("17893"));
    assert_eq!(
        rules_for_mode(PfPolicyMode::Lockdown, None, uid, gid).unwrap(),
        lockdown
    );

    // Isolated selftest GID (`62000 + uid`) is also accepted across all 3 modes.
    assert_eq!(
        rules_for_mode(PfPolicyMode::External, Some(app_port), 501, 62_501)
            .unwrap()
            .lines()
            .count(),
        4
    );
    assert_eq!(
        rules_for_mode(PfPolicyMode::Managed, Some(app_port), 501, 62_501)
            .unwrap()
            .lines()
            .count(),
        6
    );
    assert_eq!(
        rules_for_mode(PfPolicyMode::Lockdown, None, 501, 62_501)
            .unwrap()
            .lines()
            .count(),
        2
    );

    // Pure baseline verification (zero `/sbin/pfctl` invocations).
    let pf_info = "Status: Enabled for 0 days 00:05:00           Debug: Urgent\n";
    let root_rules = concat!(
        "scrub-anchor \"com.apple/*\" all\n",
        "anchor \"com.apple/*\" all\n",
        "load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n",
    );
    let baseline =
        compute_pf_signature_from_outputs(pf_info, root_rules, &managed).expect("pf baseline");
    assert_eq!(
        verify_pf_baseline_from_outputs(pf_info, root_rules, &managed, &baseline),
        Ok(())
    );
    assert_eq!(
        verify_pf_baseline_from_outputs("Status: Disabled\n", root_rules, &managed, &baseline),
        Err(PfError::PfDisabled)
    );
    assert_eq!(
        verify_pf_baseline_from_outputs(pf_info, root_rules, &lockdown, &baseline),
        Err(PfError::AnchorRulesChanged)
    );
}

#[test]
fn pf_rules_reject_bad_uid_gid_port_and_anchor() {
    // Bad / reserved ports.
    assert_eq!(validate_port(0), Err(PfError::InvalidPort(0)));
    assert_eq!(
        validate_port(EXTERNAL_UPSTREAM_PORT),
        Err(PfError::ReservedPort(7893))
    );
    assert_eq!(
        validate_port(PF_MANAGED_UPSTREAM_PORT),
        Err(PfError::ReservedPort(17893))
    );
    assert_eq!(validate_port_u32(0), Err(PfError::InvalidPort(0)));
    assert_eq!(validate_port_u32(65536), Err(PfError::InvalidPort(65536)));
    assert_eq!(validate_port_u32(7893), Err(PfError::ReservedPort(7893)));
    assert_eq!(validate_port_u32(17893), Err(PfError::ReservedPort(17893)));

    for bad_port in [0u16, EXTERNAL_UPSTREAM_PORT, PF_MANAGED_UPSTREAM_PORT] {
        assert!(external_rules(bad_port, 60_501).is_err());
        assert!(managed_rules(bad_port, 501, 60_501).is_err());
        assert!(rules_for_mode(PfPolicyMode::External, Some(bad_port), 501, 60_501).is_err());
        assert!(rules_for_mode(PfPolicyMode::Managed, Some(bad_port), 501, 60_501).is_err());
    }
    assert_eq!(
        rules_for_mode(PfPolicyMode::External, None, 501, 60_501),
        Err(PfError::InvalidPort(0))
    );
    assert_eq!(
        rules_for_mode(PfPolicyMode::Managed, None, 501, 60_501),
        Err(PfError::InvalidPort(0))
    );

    // Bad UIDs (must be 500 <= uid < 2500).
    for bad_uid in [0u32, 1, 499, 2500, 2501, 65_534, 4_294_967_294, u32::MAX] {
        assert_eq!(validate_uid(bad_uid), Err(PfError::InvalidUid(bad_uid)));
        assert_eq!(
            managed_rules(45_678, bad_uid, 60_000u32.saturating_add(bad_uid)),
            Err(PfError::InvalidUid(bad_uid))
        );
        assert!(pf::production_anchor(bad_uid).is_err());
        assert!(pf::selftest_anchor(bad_uid, None).is_err());
    }

    // Bad standalone GIDs (must be in 60500..64500).
    for bad_gid in [
        0u32,
        20,
        501,
        59_999,
        60_000,
        60_499,
        64_500,
        65_534,
        4_294_967_294,
        u32::MAX,
    ] {
        assert_eq!(validate_gid(bad_gid), Err(PfError::InvalidGid(bad_gid)));
        assert_eq!(external_rules(45_678, bad_gid), Err(PfError::InvalidGid(bad_gid)));
        assert_eq!(lockdown_only_rules(bad_gid), Err(PfError::InvalidGid(bad_gid)));
    }

    // Mismatched (uid, gid) pairs (not 60000+uid and not 62000+uid).
    for (uid, gid) in [
        (501u32, 20u32),
        (501, 60_500),
        (501, 60_502),
        (501, 61_501),
        (501, 62_500),
        (501, 62_502),
        (500, 60_501),
    ] {
        assert_eq!(
            validate_gid_for_uid(uid, gid),
            Err(PfError::InvalidGidForUid { uid, gid })
        );
        assert_eq!(
            managed_rules(45_678, uid, gid),
            Err(PfError::InvalidGidForUid { uid, gid })
        );
        assert_eq!(
            rules_for_mode(PfPolicyMode::Lockdown, None, uid, gid),
            Err(PfError::InvalidGidForUid { uid, gid })
        );
    }

    // Anchor injection / traversal strings fail closed.
    assert_eq!(validate_anchor("com.apple/clashforclaude-501"), Ok(()));
    for bad_anchor in [
        "",
        "com.apple/*",
        "com.apple/clashforclaude-501/*",
        "com.apple/clashforclaude-501 -F",
        "com.apple/clashforclaude-501\npass all",
        "other/clashforclaude-501",
    ] {
        assert!(matches!(
            validate_anchor(bad_anchor),
            Err(PfError::InvalidAnchor(_))
        ));
    }
}

// ===========================================================================
// 3. `StrictJsonSeed` + Closed-World Stage-1 Validation + Stage-2 Synthesis
// ===========================================================================

#[test]
fn strict_json_seed_rejects_duplicate_keys_and_resource_or_parser_abuses() {
    // Exercise `StrictJsonSeed` directly with `serde_json::Deserializer`.
    for (label, raw, expected_key) in [
        ("top-level duplicate", r#"{"mode":"global","mode":"rule"}"#, "mode"),
        (
            "nested tun duplicate",
            r#"{"tun":{"enable":false,"enable":true}}"#,
            "enable",
        ),
        (
            "duplicate inside array object",
            r#"{"proxies":[{"reality-opts":{"public-key":"A","public-key":"B"}}]}"#,
            "public-key",
        ),
    ] {
        let mut de = serde_json::Deserializer::from_str(raw);
        let mut budget = JsonBudget::new(StrictJsonLimits::managed_config());
        let seed_err = StrictJsonSeed::new(16, &mut budget)
            .deserialize(&mut de)
            .expect_err(&format!("StrictJsonSeed must reject {label}"));
        assert!(
            seed_err.to_string().contains(expected_key),
            "unexpected error for {label}: {seed_err}"
        );
        assert_eq!(
            parse_strict_json_bytes(raw.as_bytes()),
            Err(ConfigError::DuplicateJsonKey(expected_key.to_owned()))
        );
    }

    // Duplicate key injected into a full Stage-1 JSON payload is rejected before
    // Stage-2 synthesis can ever run.
    let base_bytes = canonical_json_bytes(&sample_stage1_value()).unwrap();
    let base_str = std::str::from_utf8(&base_bytes).unwrap();
    let dup_stage1 = base_str.replacen(
        "\"allow-lan\":false",
        "\"allow-lan\":false,\"allow-lan\":true",
        1,
    );
    assert_ne!(dup_stage1, base_str);
    let dummy_digest = "a".repeat(64);
    assert_eq!(
        validate_stage1_config_bytes(dup_stage1.as_bytes(), &dummy_digest).unwrap_err(),
        ConfigError::DuplicateJsonKey("allow-lan".into())
    );

    // YAML merge key `<<`, NUL bytes (`\0` and `\u0000`), BOM, depth > 16, > 512 KiB.
    assert!(matches!(
        parse_strict_json_bytes(br#"{"<<":{"a":1}}"#),
        Err(ConfigError::ForbiddenJsonKey(_))
    ));
    assert_eq!(
        parse_strict_json_bytes(b"{\"a\":\"b\0c\"}"),
        Err(ConfigError::EmbeddedNul)
    );
    assert_eq!(
        parse_strict_json_bytes(br#"{"a":"b\u0000c"}"#),
        Err(ConfigError::EmbeddedNul)
    );
    assert_eq!(
        parse_strict_json_bytes(&[0xEF, 0xBB, 0xBF, b'{', b'}']),
        Err(ConfigError::ByteOrderMarkForbidden)
    );
    let depth_17 = format!("{}1{}", "[".repeat(17), "]".repeat(17));
    assert_eq!(
        parse_strict_json_bytes(depth_17.as_bytes()),
        Err(ConfigError::JsonDepthExceeded { max_depth: 16 })
    );
    let oversize_cfg = vec![b' '; MAX_MANAGED_CONFIG_BYTES + 1];
    assert_eq!(
        parse_strict_json_bytes(&oversize_cfg),
        Err(ConfigError::ConfigTooLarge {
            len: MAX_MANAGED_CONFIG_BYTES + 1,
            max_len: MAX_MANAGED_CONFIG_BYTES,
        })
    );
}

#[test]
fn stage1_validation_rejects_forbidden_directives_even_with_matching_digest_v2() {
    // Baseline clean fixture succeeds.
    let clean = sample_stage1_value();
    let clean_bytes = canonical_json_bytes(&clean).unwrap();
    let clean_digest = compute_managed_config_digest_v2(&clean).unwrap();
    assert!(validate_stage1_config_bytes(&clean_bytes, &clean_digest).is_ok());

    // Tampering with Digest V2 fails closed with DigestMismatch.
    let wrong_digest = if clean_digest.starts_with('0') {
        format!("1{}", &clean_digest[1..])
    } else {
        format!("0{}", &clean_digest[1..])
    };
    assert_eq!(
        validate_stage1_config_bytes(&clean_bytes, &wrong_digest).unwrap_err(),
        ConfigError::DigestMismatch
    );

    // Every dangerous or helper-owned directive MUST be rejected independently
    // even when the untrusted caller recomputes a matching Digest V2.
    let cases: Vec<(&str, Box<dyn FnOnce(&mut Map<String, Value>)>)> = vec![
        (
            "tun.enable=true",
            Box::new(|m| {
                m["tun"]["enable"] = Value::Bool(true);
            }),
        ),
        (
            "allow-lan=true",
            Box::new(|m| {
                m["allow-lan"] = Value::Bool(true);
            }),
        ),
        (
            "external-controller",
            Box::new(|m| {
                m.insert("external-controller".into(), json!("127.0.0.1:9090"));
            }),
        ),
        (
            "external-controller-unix",
            Box::new(|m| {
                m.insert("external-controller-unix".into(), json!("/tmp/evil.sock"));
            }),
        ),
        (
            "script",
            Box::new(|m| {
                m.insert("script".into(), json!({ "code": "evil" }));
            }),
        ),
        (
            "proxy-providers",
            Box::new(|m| {
                m.insert(
                    "proxy-providers".into(),
                    json!({ "remote": { "type": "http", "url": "https://example.com/sub" } }),
                );
            }),
        ),
        (
            "rule-providers",
            Box::new(|m| {
                m.insert(
                    "rule-providers".into(),
                    json!({ "r": { "type": "file", "path": "/etc/hosts" } }),
                );
            }),
        ),
        (
            "caller-supplied authentication",
            Box::new(|m| {
                m.insert("authentication".into(), json!(["caller:injected"]));
            }),
        ),
        (
            "caller-supplied skip-auth-prefixes",
            Box::new(|m| {
                m.insert("skip-auth-prefixes".into(), json!(["127.0.0.1/32"]));
            }),
        ),
        (
            "caller-supplied listeners[0].users",
            Box::new(|m| {
                m["listeners"][0]["users"] = json!([{ "username": "u", "password": "p" }]);
            }),
        ),
        (
            "skip-cert-verify=true",
            Box::new(|m| {
                m["proxies"][0]["skip-cert-verify"] = Value::Bool(true);
            }),
        ),
        (
            "DIRECT escape in proxy-groups",
            Box::new(|m| {
                m["proxy-groups"][1]["proxies"] = json!(["Edge-VLESS", "DIRECT"]);
            }),
        ),
        (
            "caller-supplied GLOBAL group",
            Box::new(|m| {
                m["proxy-groups"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({ "name": "GLOBAL", "type": "select", "proxies": ["ClaudeEntry"] }));
            }),
        ),
        (
            "non-loopback listener",
            Box::new(|m| {
                m["listeners"][0]["listen"] = json!("0.0.0.0");
            }),
        ),
    ];

    for (label, mutate) in cases {
        let (bytes, digest) = mutate_and_rehash(mutate);
        let res = validate_stage1_config_bytes(&bytes, &digest);
        assert!(
            matches!(res, Err(ConfigError::InvalidConfig(_))),
            "expected InvalidConfig for `{label}`, got {res:?}"
        );
    }
}

#[test]
fn stage2_synthesis_verifies_256bit_auth_redacted_debug_and_atomic_0440_materialization() {
    let stage1 = sample_stage1_value();
    let stage1_bytes = canonical_json_bytes(&stage1).unwrap();
    let digest_v2 = compute_managed_config_digest_v2(&stage1).unwrap();
    let validated = validate_stage1_config_bytes(&stage1_bytes, &digest_v2).unwrap();

    let work_sock = "/private/var/run/clash-monitor-501/work/core.sock";
    let (synth, creds) =
        synthesize_runtime_config_with_fresh_creds(&validated, work_sock).expect("Stage-2 synthesis");
    let creds2 = ProxyCredentials::generate().expect("second CSPRNG credential pair");

    // 1. Verify CSPRNG 128-bit hex username (32 chars) and 256-bit hex password (64 chars).
    let user_str = creds.username().expose_str();
    let pass_str = creds.password().expose_str();
    assert_eq!(user_str.len(), 32, "username must be 128-bit (32 hex chars)");
    assert_eq!(pass_str.len(), 64, "password must be 256-bit (64 hex chars)");
    assert!(user_str
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert!(is_valid_sha256_hex(pass_str));
    assert_ne!(creds, creds2);
    assert_ne!(pass_str, creds2.password().expose_str());

    // 2. Verify synthesized JSON parses cleanly via StrictJsonSeed (zero duplicate keys)
    //    and contains all helper-owned security injections.
    let parsed = parse_strict_json_bytes(synth.as_bytes()).expect("strict parse Stage-2 output");
    assert_eq!(parsed["external-controller"], json!(""));
    assert_eq!(parsed["external-controller-unix"], json!(work_sock));
    assert_eq!(parsed["skip-auth-prefixes"], json!([]));
    assert_eq!(
        parsed["authentication"],
        json!([format!("{user_str}:{pass_str}")])
    );
    assert_eq!(
        parsed["listeners"][0]["users"],
        json!([{ "username": user_str, "password": pass_str }])
    );
    assert_eq!(parsed["tun"]["enable"], json!(false));
    assert_eq!(parsed["allow-lan"], json!(false));
    assert_eq!(parsed["mode"], json!("global"));
    assert_eq!(
        parsed["proxy-groups"].as_array().unwrap().last().unwrap(),
        &json!({
            "name": "GLOBAL",
            "type": "select",
            "proxies": ["ClaudeEntry"]
        })
    );

    // Deterministic output for identical credentials.
    let fixed_user = SessionSecret::from_str_checked(user_str).unwrap();
    let fixed_pass = SessionSecret::from_str_checked(pass_str).unwrap();
    let synth_repeat =
        synthesize_runtime_config(&validated, work_sock, &fixed_user, &fixed_pass).unwrap();
    assert_eq!(synth.as_bytes(), synth_repeat.as_bytes());
    assert_eq!(synth.runtime_sha256(), synth_repeat.runtime_sha256());

    // 3. Verify redacted Debug / Display across credentials, configs, frames, and responses.
    assert_eq!(format!("{creds:?}"), "[REDACTED]");
    assert_eq!(format!("{creds}"), "[REDACTED]");
    assert_eq!(format!("{:?}", creds.username()), "[REDACTED]");
    assert_eq!(format!("{:?}", creds.password()), "[REDACTED]");

    let validated_dbg = format!("{validated:?}");
    let synth_dbg = format!("{synth:?}");
    let raw_frame = RawFrame::new(FrameKind::Response, synth.as_bytes().to_vec()).unwrap();
    let raw_frame_dbg = format!("{raw_frame:?}");
    let rpc_resp = RpcResponsePayload {
        req_id: 7,
        ok: true,
        data: Some(json!({ "proxy_auth": format!("{user_str}:{pass_str}") })),
        error_code: None,
        message: None,
    };
    let rpc_resp_dbg = format!("{rpc_resp:?}");

    for (label, text) in [
        ("ValidatedStage1Config", validated_dbg.as_str()),
        ("SynthesizedRuntimeConfig", synth_dbg.as_str()),
        ("RawFrame", raw_frame_dbg.as_str()),
        ("RpcResponsePayload", rpc_resp_dbg.as_str()),
    ] {
        assert!(
            text.contains("[REDACTED]"),
            "{label} Debug must contain [REDACTED]: {text}"
        );
        for secret in [
            user_str,
            pass_str,
            "550e8400-e29b-41d4-a716-446655440000",
            "synthetic-trojan-test-password-001",
            "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
        ] {
            assert!(
                !text.contains(secret),
                "{label} Debug leaked secret {secret:?}: {text}"
            );
        }
    }

    // 4. Cross-module check: `RedactedStderrBuffer` scrubs every secret extracted from
    //    the synthesized Stage-2 config.
    let stderr_ring = RedactedStderrBuffer::default();
    let extracted = extract_config_secrets(&parsed);
    stderr_ring.register_secrets(&extracted);
    stderr_ring.push_line(&format!(
        "mihomo auth failure user={user_str} pass={pass_str} uuid=550e8400-e29b-41d4-a716-446655440000"
    ));
    let scrubbed = stderr_ring.text();
    assert!(scrubbed.contains("[REDACTED]"));
    assert!(!scrubbed.contains(user_str));
    assert!(!scrubbed.contains(pass_str));
    assert!(!scrubbed.contains("550e8400-e29b-41d4-a716-446655440000"));

    // 5. Cross-module unprivileged check: atomic `0440` write into temp `RuntimeDir`.
    let tmp = tempfile::tempdir().expect("create tempdir");
    let rt_cfg = RuntimeDirConfig::for_unprivileged_tests(tmp.path(), 501).unwrap();
    let rt = RuntimeDir::open(rt_cfg).expect("open unprivileged RuntimeDir");
    let cfg_path = rt
        .write_config_atomic(synth.as_bytes())
        .expect("atomic 0440 write");
    assert_eq!(fs::read(&cfg_path).unwrap(), synth.as_bytes());
    assert_eq!(
        fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o7777,
        0o440
    );
    rt.cleanup().expect("cleanup temp RuntimeDir");
}

// ===========================================================================
// 4. Binary Frame Codec: Oversize (>1 MiB) & Truncated Frames Rejected Cleanly
// ===========================================================================

#[test]
fn binary_frame_codec_rejects_oversize_over_1mib_and_per_kind_limits() {
    assert_eq!(MAX_IPC_FRAME, 1024 * 1024);

    // Exact 1 MiB total frame (`1` kind + `MAX_IPC_FRAME - 1` payload) succeeds.
    let exact_1mib_payload = vec![b'k'; MAX_IPC_FRAME - 1];
    let encoded_1mib = encode_frame(FrameKind::Response, &exact_1mib_payload).unwrap();
    let decoded_1mib = decode_single_frame(&encoded_1mib).unwrap();
    assert_eq!(decoded_1mib.kind, FrameKind::Response);
    assert_eq!(decoded_1mib.payload.len(), MAX_IPC_FRAME - 1);

    let mut sync_buf = Vec::new();
    write_frame(&mut sync_buf, FrameKind::Response, &exact_1mib_payload).unwrap();
    let sync_read = read_frame(&mut Cursor::new(&sync_buf)).unwrap();
    assert_eq!(sync_read.kind, FrameKind::Response);
    assert_eq!(sync_read.payload.len(), MAX_IPC_FRAME - 1);

    // Oversize by 1 byte (`MAX_IPC_FRAME + 1` total) rejected by encoder.
    let oversize_payload = vec![b'x'; MAX_IPC_FRAME];
    assert_eq!(
        encode_frame(FrameKind::Response, &oversize_payload),
        Err(ConfigError::FrameTooLarge {
            len: MAX_IPC_FRAME + 1,
            max_len: MAX_IPC_FRAME,
        })
    );
    assert_eq!(
        encode_frame(FrameKind::ApplyManagedConfigBytes, &oversize_payload),
        Err(ConfigError::FrameTooLarge {
            len: MAX_IPC_FRAME + 1,
            max_len: MAX_IPC_FRAME,
        })
    );

    // Wire frames advertising > 1 MiB (`MAX_IPC_FRAME + 1` and `u32::MAX`) are
    // rejected immediately by `decode_frame` and `read_frame` without allocation.
    for advertised in [(MAX_IPC_FRAME + 1) as u32, u32::MAX] {
        let mut wire = Vec::new();
        wire.extend_from_slice(&advertised.to_be_bytes());
        wire.push(FrameKind::ApplyManagedConfigBytes as u8);
        wire.extend_from_slice(b"short");

        let expected_err = ConfigError::FrameTooLarge {
            len: advertised as usize,
            max_len: MAX_IPC_FRAME,
        };
        assert_eq!(decode_frame(&wire), Err(expected_err.clone()));
        assert_eq!(read_frame(&mut Cursor::new(&wire)), Err(expected_err));
    }

    // Per-kind ceilings (< 1 MiB) are enforced cleanly (`MAX_CMD_FRAME`, `MAX_SMALL_RPC_FRAME`).
    assert_eq!(
        encode_frame(FrameKind::Heartbeat, &vec![b'h'; MAX_CMD_FRAME]),
        Err(ConfigError::FrameTooLarge {
            len: MAX_CMD_FRAME + 1,
            max_len: MAX_CMD_FRAME,
        })
    );
    assert_eq!(
        encode_frame(FrameKind::GetConfigs, &vec![b'g'; MAX_SMALL_RPC_FRAME]),
        Err(ConfigError::FrameTooLarge {
            len: MAX_SMALL_RPC_FRAME + 1,
            max_len: MAX_SMALL_RPC_FRAME,
        })
    );

    let mut over_cmd_wire = Vec::new();
    over_cmd_wire.extend_from_slice(&((MAX_CMD_FRAME + 1) as u32).to_be_bytes());
    over_cmd_wire.push(FrameKind::StopManagedCore as u8);
    assert_eq!(
        read_frame(&mut Cursor::new(&over_cmd_wire)),
        Err(ConfigError::FrameTooLarge {
            len: MAX_CMD_FRAME + 1,
            max_len: MAX_CMD_FRAME,
        })
    );
}

#[test]
fn binary_frame_codec_rejects_truncated_empty_and_malformed_frames_sync() {
    // 1. Truncated 4-byte length headers (0, 1, 2, 3 bytes).
    for hdr_len in 0..4usize {
        let buf = vec![0u8; hdr_len];
        assert_eq!(
            decode_frame(&buf),
            Err(ConfigError::TruncatedHeader { actual: hdr_len })
        );
        assert_eq!(
            read_frame(&mut Cursor::new(&buf)),
            Err(ConfigError::TruncatedHeader { actual: hdr_len })
        );
    }

    // 2. Valid header declaring 16 bytes, but EOF before kind byte.
    let hdr_only = 16u32.to_be_bytes();
    assert_eq!(
        decode_frame(&hdr_only),
        Err(ConfigError::TruncatedPayload {
            expected: 16,
            actual: 0,
        })
    );
    assert_eq!(
        read_frame(&mut Cursor::new(&hdr_only)),
        Err(ConfigError::TruncatedPayload {
            expected: 16,
            actual: 0,
        })
    );

    // 3. Header + kind byte present, payload truncated mid-body.
    let mut partial = Vec::new();
    partial.extend_from_slice(&64u32.to_be_bytes());
    partial.push(FrameKind::Heartbeat as u8);
    partial.extend_from_slice(br#"{"seq":1"#); // 1 kind + 8 payload = 9 < 64
    assert_eq!(
        decode_frame(&partial),
        Err(ConfigError::TruncatedPayload {
            expected: 64,
            actual: 9,
        })
    );
    assert_eq!(
        read_frame(&mut Cursor::new(&partial)),
        Err(ConfigError::TruncatedPayload {
            expected: 64,
            actual: 9,
        })
    );

    // 4. OOM-amplification defense: advertises full 1 MiB, sends kind + 6 bytes, disconnects.
    let mut oom_trunc = Vec::new();
    oom_trunc.extend_from_slice(&(MAX_IPC_FRAME as u32).to_be_bytes());
    oom_trunc.push(FrameKind::ApplyManagedConfigBytes as u8);
    oom_trunc.extend_from_slice(b"abcdef");
    assert_eq!(
        read_frame(&mut Cursor::new(&oom_trunc)),
        Err(ConfigError::TruncatedPayload {
            expected: MAX_IPC_FRAME,
            actual: 7,
        })
    );

    // 5. Empty frames (len == 0 or len == 1 without payload), unknown kind, trailing bytes.
    assert_eq!(
        read_frame(&mut Cursor::new([0u8, 0, 0, 0])),
        Err(ConfigError::EmptyFrame)
    );
    assert_eq!(
        read_frame(&mut Cursor::new([0u8, 0, 0, 1, FrameKind::Heartbeat as u8])),
        Err(ConfigError::EmptyFrame)
    );
    assert_eq!(
        read_frame(&mut Cursor::new([0u8, 0, 0, 4, 0xFE, b'a', b'b', b'c'])),
        Err(ConfigError::UnknownFrameKind(0xFE))
    );
    let mut with_trailing = encode_frame(FrameKind::Shutdown, br#"{"req_id":1}"#).unwrap();
    with_trailing.extend_from_slice(b"extra");
    assert_eq!(
        decode_single_frame(&with_trailing),
        Err(ConfigError::TrailingBytes { extra: 5 })
    );

    // 6. Truncated `0x10 ApplyManagedConfigBytes` metadata header / payload rejected cleanly.
    assert!(matches!(
        decode_apply_managed_config_payload(&[0x00]),
        Err(ConfigError::MalformedFrame(_))
    ));
    assert_eq!(
        decode_apply_managed_config_payload(&[0x00, 0x20, b'{', b'"']).unwrap_err(),
        ConfigError::TruncatedPayload {
            expected: 34,
            actual: 4,
        }
    );
}

#[tokio::test]
async fn binary_frame_codec_async_rejects_oversize_and_truncated_and_roundtrips_apply_config() {
    // 1. Async oversize (> 1 MiB) rejected before reading payload.
    let mut over_wire = Vec::new();
    over_wire.extend_from_slice(&((MAX_IPC_FRAME + 1) as u32).to_be_bytes());
    over_wire.push(FrameKind::Response as u8);
    assert_eq!(
        read_frame_async(&mut Cursor::new(over_wire)).await,
        Err(ConfigError::FrameTooLarge {
            len: MAX_IPC_FRAME + 1,
            max_len: MAX_IPC_FRAME,
        })
    );

    // 2. Async truncated header and truncated payload over `tokio::io::duplex`.
    {
        let (mut tx, mut rx) = tokio::io::duplex(256);
        tx.write_all(&[0x00, 0x01]).await.unwrap();
        tx.shutdown().await.unwrap();
        assert_eq!(
            read_frame_async(&mut rx).await,
            Err(ConfigError::TruncatedHeader { actual: 2 })
        );
    }
    {
        let (mut tx, mut rx) = tokio::io::duplex(256);
        let mut trunc = Vec::new();
        trunc.extend_from_slice(&(MAX_IPC_FRAME as u32).to_be_bytes());
        trunc.push(FrameKind::ApplyManagedConfigBytes as u8);
        trunc.extend_from_slice(b"cut-short");
        tx.write_all(&trunc).await.unwrap();
        tx.shutdown().await.unwrap();
        assert_eq!(
            read_frame_async(&mut rx).await,
            Err(ConfigError::TruncatedPayload {
                expected: MAX_IPC_FRAME,
                actual: 10,
            })
        );
    }

    // 3. Valid `0x10 ApplyManagedConfigBytes` async round-trip through full
    //    `HelperMessage::decode_raw_frame` verification.
    let stage1 = sample_stage1_value();
    let stage1_bytes = canonical_json_bytes(&stage1).unwrap();
    let digest_v2 = compute_managed_config_digest_v2(&stage1).unwrap();
    let meta = ApplyManagedConfigMeta {
        version: IPC_PROTOCOL_VERSION,
        expected_digest_v2: digest_v2.clone(),
        expected_mode: HelperMode::Managed,
        request_id: 99,
        expected_sha256: Some(sha256_hex(&stage1_bytes)),
    };
    let wire = encode_apply_managed_config_frame(&meta, &stage1_bytes).unwrap();
    let raw_to_send = decode_single_frame(&wire).unwrap();

    let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
    let writer = tokio::spawn(async move {
        write_frame_async_timeout(&mut tx, raw_to_send.kind, &raw_to_send.payload)
            .await
            .unwrap();
        tx.shutdown().await.unwrap();
    });

    let received = read_frame_async_timeout(&mut rx).await.unwrap();
    writer.await.unwrap();

    match HelperMessage::decode_raw_frame(&received).unwrap() {
        HelperMessage::ApplyManagedConfigBytes {
            meta: dec_meta,
            config,
        } => {
            assert_eq!(dec_meta.request_id, 99);
            assert_eq!(dec_meta.expected_digest_v2, digest_v2);
            assert_eq!(config.digest_v2(), digest_v2);
            assert_eq!(config.listener_port(), MANAGED_UPSTREAM_PORT);
            assert_eq!(config.entry_group(), "ClaudeEntry");
        }
        other => panic!("expected ApplyManagedConfigBytes, got {other:?}"),
    }
}

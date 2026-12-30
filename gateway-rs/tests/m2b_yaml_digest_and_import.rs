//! M2b integration tests for hardened YAML parsing, Config Digest V2,
//! offline 0.7.0 importers (`vless://`, `trojan://`, local YAML, Verge one-shot),
//! memory-bounded redacted `PreviewStore` + `ManagedConfigStore` commit/rollback,
//! and 4-state fail-closed V1->V2 pin migration + cross-mode pin isolation.

#![forbid(unsafe_code)]

use cfc_gateway::clock::VirtualClock;
use cfc_gateway::digest::{
    canonical_json_bytes, group_digest_v2, managed_config_digest_v2, node_digest_v2,
    parse_strict_json_bytes, sanitize_managed_config, DigestError,
};
use cfc_gateway::mihomo::{
    migrate_or_read_external_pin, v1_compat_digest, BootstrapPolicy, ExternalFailoverCandidate,
    ExternalPinState, ManagedConfigStore, MihomoError, PinStore, ProxyMode,
    EXTERNAL_PIN_V1_FILE, EXTERNAL_PIN_V2_FILE, MANAGED_CONFIG_ACTIVE_FILE,
    MANAGED_CONFIG_PREVIOUS_FILE, MANAGED_PIN_V2_FILE, PIN_V2_BYTE_LEN,
};
use cfc_gateway::yaml_import::{
    default_yaml_backend, parse_local_yaml_import, parse_node_uris, parse_verge_one_shot_import,
    BootstrapDnsChoice, ImportError, ImportSourceKind, ParseBudget, PreviewStore, YamlBackend,
    E_SUBSCRIPTION_UNSUPPORTED_IN_0_7, MAX_PENDING_PREVIEWS, PREVIEW_TTL_SECS,
};
use serde_json::{json, Value};
use std::fs::{self, Permissions};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;
use tempfile::TempDir;

const TEST_UUID_A: &str = "550e8400-e29b-41d4-a716-446655440000";
const TEST_UUID_B: &str = "660e8400-e29b-41d4-a716-446655440111";
const TEST_REALITY_PBK: &str = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
const TEST_REALITY_SID: &str = "a1b2c3d4";
const TEST_TROJAN_PW: &str = "fixture-trojan-secret-token-9999";

fn private_temp_support_dir() -> TempDir {
    let dir = tempfile::Builder::new()
        .prefix("cm-m2b-test-")
        .tempdir_in("/private/tmp")
        .expect("create private temp dir in /private/tmp");
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    dir
}

fn write_raw_file(dir: &Path, name: &str, bytes: &[u8], mode: u32) {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
}

// ---------------------------------------------------------------------------
// 1. Billion Laughs (< 50ms) & YAML Security Guards
// ---------------------------------------------------------------------------

#[test]
fn rejects_billion_laughs_under_50ms_builtin_and_verge() {
    let bomb = br#"
a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]
g: &g [*f, *f, *f, *f, *f, *f, *f, *f, *f, *f]
h: &h [*g, *g, *g, *g, *g, *g, *g, *g, *g, *g]
i: [*h, *h, *h, *h, *h, *h, *h, *h, *h, *h]
"#;
    let backend = default_yaml_backend();

    let t0 = Instant::now();
    let err_builtin = backend
        .parse_yaml_to_canonical(bomb, &ParseBudget::builtin_import())
        .unwrap_err();
    let elapsed_builtin = t0.elapsed();
    assert!(
        matches!(err_builtin, ImportError::AliasBombDetected { .. }),
        "expected AliasBombDetected for builtin_import, got {err_builtin:?}"
    );
    assert!(
        elapsed_builtin.as_millis() < 50,
        "builtin Billion Laughs took {}ms (>= 50ms)",
        elapsed_builtin.as_millis()
    );

    let t1 = Instant::now();
    let err_verge = backend
        .parse_yaml_to_canonical(bomb, &ParseBudget::external_verge())
        .unwrap_err();
    let elapsed_verge = t1.elapsed();
    assert!(
        matches!(err_verge, ImportError::AliasBombDetected { .. }),
        "expected AliasBombDetected for external_verge, got {err_verge:?}"
    );
    assert!(
        elapsed_verge.as_millis() < 50,
        "verge Billion Laughs took {}ms (>= 50ms)",
        elapsed_verge.as_millis()
    );

    // Cyclic alias reference and flow-YAML Billion Laughs also fail closed under 50ms.
    let cyclic = b"a: &a [*a]\n";
    let flow_bomb = br#"{"a":&a ["x","x","x","x","x"],"b":&b [*a,*a,*a,*a,*a],"c":&c [*b,*b,*b,*b,*b],"d":&d [*c,*c,*c,*c,*c],"e":&e [*d,*d,*d,*d,*d],"f":[*e,*e]}"#;
    let t2 = Instant::now();
    assert!(matches!(
        backend.parse_yaml_to_canonical(cyclic, &ParseBudget::external_verge()),
        Err(ImportError::AliasBombDetected { .. })
    ));
    assert!(matches!(
        backend.parse_yaml_to_canonical(flow_bomb, &ParseBudget::external_verge()),
        Err(ImportError::AliasBombDetected { .. })
    ));
    assert!(t2.elapsed().as_millis() < 50);
}

#[test]
fn rejects_duplicate_keys_merge_keys_tags_nul_and_non_string_keys() {
    let backend = default_yaml_backend();
    let builtin_budget = ParseBudget::builtin_import();
    let verge_budget = ParseBudget::external_verge();

    // 1. Duplicate keys (top-level, quoted vs unquoted, and nested).
    assert_eq!(
        backend
            .parse_yaml_to_canonical(b"proxies: []\nproxies: []\n", &builtin_budget)
            .unwrap_err(),
        ImportError::DuplicateKey {
            key: "proxies".into()
        }
    );
    assert_eq!(
        backend
            .parse_yaml_to_canonical(b"a: 1\n\"a\": 2\n", &builtin_budget)
            .unwrap_err(),
        ImportError::DuplicateKey { key: "a".into() }
    );
    assert_eq!(
        backend
            .parse_yaml_to_canonical(
                b"proxies:\n  - name: n1\n    reality-opts:\n      public-key: aaa\n      public-key: bbb\n",
                &builtin_budget
            )
            .unwrap_err(),
        ImportError::DuplicateKey {
            key: "public-key".into()
        }
    );
    assert_eq!(
        parse_strict_json_bytes(br#"{"outer":{"k":1,"k":2}}"#).unwrap_err(),
        DigestError::DuplicateKey { key: "k".into() }
    );

    // 2. Merge keys (`<<`, both unquoted and quoted, under both builtin and verge budgets).
    assert_eq!(
        backend
            .parse_yaml_to_canonical(
                b"base: &b\n  k: 1\nchild:\n  <<: *b\n  x: 2\n",
                &verge_budget
            )
            .unwrap_err(),
        ImportError::MergeKeyForbidden
    );
    assert_eq!(
        backend
            .parse_yaml_to_canonical(b"child:\n  <<: { a: 1 }\n", &builtin_budget)
            .unwrap_err(),
        ImportError::MergeKeyForbidden
    );
    assert_eq!(
        backend
            .parse_yaml_to_canonical(b"child:\n  \"<<\": { a: 1 }\n", &builtin_budget)
            .unwrap_err(),
        ImportError::MergeKeyForbidden
    );

    // 3. Explicit/custom YAML tags (`!tag`, `!!ruby/object`, `!!binary`, `!<...>`, `%TAG`).
    for tagged in [
        &b"a: !custom foo\n"[..],
        &b"a: !!ruby/object:Gem::Installer {}\n"[..],
        &b"a: !!binary R0lGODlh\n"[..],
        &b"{\"a\":!!binary R0lGODlh}\n"[..],
        &b"a: !<tag:example.com,2024:evil> x\n"[..],
        &b"%TAG !e! tag:example.com,2000:\na: 1\n"[..],
    ] {
        assert!(
            matches!(
                backend.parse_yaml_to_canonical(tagged, &builtin_budget),
                Err(ImportError::CustomTagForbidden { .. })
            ),
            "expected CustomTagForbidden for {:?}",
            String::from_utf8_lossy(tagged)
        );
    }

    // 4. Embedded NUL bytes (raw YAML, URI input, percent-encoded %00, and JSON keys).
    assert_eq!(
        backend
            .parse_yaml_to_canonical(b"proxies:\n  - name: bad\0node\n", &builtin_budget)
            .unwrap_err(),
        ImportError::EmbeddedNul
    );
    assert_eq!(
        parse_node_uris(
            &format!("vless://{TEST_UUID_A}@203.0.113.10:443?security=tls&sni=edge.example.com#bad\0name"),
            &BootstrapDnsChoice::IpOnlyZeroBootstrap
        )
        .unwrap_err(),
        ImportError::EmbeddedNul
    );
    assert!(matches!(
        parse_node_uris(
            &format!("vless://{TEST_UUID_A}@203.0.113.10:443?security=tls&sni=edge.example.com#bad%00name"),
            &BootstrapDnsChoice::IpOnlyZeroBootstrap
        ),
        Err(ImportError::NoValidNodes { .. }) | Err(ImportError::EmbeddedNul)
    ));
    assert!(matches!(
        parse_strict_json_bytes(br#"{"bad\u0000key":1}"#),
        Err(DigestError::UnsupportedKey { .. })
    ));

    // 5. Non-string mapping keys are never coerced to strings; BOMs & multi-doc fail closed.
    for non_str in [&b"true: 1\n"[..], &b"123: foo\n"[..], &b"null: x\n"[..]] {
        assert!(matches!(
            backend.parse_yaml_to_canonical(non_str, &builtin_budget),
            Err(ImportError::NonStringKey { .. })
        ));
    }
    assert_eq!(
        backend
            .parse_yaml_to_canonical(&[0xFF, 0xFE, b'a', 0x00], &builtin_budget)
            .unwrap_err(),
        ImportError::BomForbidden
    );
    assert!(matches!(
        backend.parse_yaml_to_canonical(b"a: 1\n---\nb: 2\n", &builtin_budget),
        Err(ImportError::MultiDocumentForbidden { .. })
    ));
}

#[test]
fn rejects_skip_cert_verify_true_across_sanitizer_yaml_verge_and_uris() {
    // 1. Direct sanitizer check returns explicit SkipCertVerifyForbidden.
    let raw_vless = json!({
        "proxies": [{
            "name": "insecure-vless",
            "type": "vless",
            "server": "203.0.113.10",
            "port": 443,
            "uuid": TEST_UUID_A,
            "tls": true,
            "servername": "edge.example.com",
            "skip-cert-verify": true
        }],
        "proxy-groups": [{
            "name": "Entry",
            "type": "select",
            "proxies": ["insecure-vless"]
        }]
    });
    assert_eq!(
        sanitize_managed_config(&raw_vless).unwrap_err(),
        DigestError::SkipCertVerifyForbidden {
            node: "insecure-vless".into(),
        }
    );

    let raw_trojan = json!({
        "proxies": [{
            "name": "insecure-trojan",
            "type": "trojan",
            "server": "198.51.100.20",
            "port": 443,
            "password": TEST_TROJAN_PW,
            "sni": "trojan.example.com",
            "skip-cert-verify": true
        }],
        "proxy-groups": [{
            "name": "Entry",
            "type": "select",
            "proxies": ["insecure-trojan"]
        }]
    });
    assert_eq!(
        sanitize_managed_config(&raw_trojan).unwrap_err(),
        DigestError::SkipCertVerifyForbidden {
            node: "insecure-trojan".into(),
        }
    );

    // 2. Local YAML import & Verge one-shot import reject `skip-cert-verify: true`.
    let yaml_insecure = format!(
        r#"proxies:
  - name: bad-vless
    type: vless
    server: 203.0.113.10
    port: 443
    uuid: {TEST_UUID_A}
    tls: true
    servername: edge.example.com
    skip-cert-verify: true
proxy-groups:
  - name: Entry
    type: select
    proxies:
      - bad-vless
"#
    );
    assert!(matches!(
        parse_local_yaml_import(yaml_insecure.as_bytes(), &BootstrapDnsChoice::IpOnlyZeroBootstrap),
        Err(ImportError::NoValidNodes { .. })
    ));
    assert!(matches!(
        parse_verge_one_shot_import(
            yaml_insecure.as_bytes(),
            &BootstrapDnsChoice::IpOnlyZeroBootstrap
        ),
        Err(ImportError::NoValidNodes { .. })
    ));

    // 3. `vless://` / `trojan://` URI importer rejects `allowInsecure=1` & `skip-cert-verify=true`.
    let uri_allow_insecure = format!(
        "vless://{TEST_UUID_A}@203.0.113.10:443?security=tls&sni=edge.example.com&allowInsecure=1#bad-uri\n"
    );
    assert!(matches!(
        parse_node_uris(&uri_allow_insecure, &BootstrapDnsChoice::IpOnlyZeroBootstrap),
        Err(ImportError::NoValidNodes { .. })
    ));
    let uri_skip_verify = format!(
        "trojan://{TEST_TROJAN_PW}@198.51.100.20:443?sni=trojan.example.com&skip-cert-verify=true#bad-trojan\n"
    );
    assert!(matches!(
        parse_node_uris(&uri_skip_verify, &BootstrapDnsChoice::IpOnlyZeroBootstrap),
        Err(ImportError::NoValidNodes { .. })
    ));
}

// ---------------------------------------------------------------------------
// 2. Remote Subscription URLs -> E_SUBSCRIPTION_UNSUPPORTED_IN_0_7
// ---------------------------------------------------------------------------

#[test]
fn rejects_https_and_http_subscriptions_with_e_subscription_unsupported_in_0_7() {
    for sub in [
        "https://sub.example.com/api/v1/client/subscribe?token=abc",
        "HTTPS://sub.example.com/clash.yaml",
        "http://sub.example.com/sub",
    ] {
        let err = parse_node_uris(sub, &BootstrapDnsChoice::IpOnlyZeroBootstrap).unwrap_err();
        assert_eq!(err, ImportError::SubscriptionUnsupportedIn07);
        assert_eq!(err.code(), E_SUBSCRIPTION_UNSUPPORTED_IN_0_7);
        assert_eq!(err.code(), "E_SUBSCRIPTION_UNSUPPORTED_IN_0_7");
    }

    // Even a mixed paste containing valid vless:// lines alongside https://sub MUST fail closed.
    let mixed = format!(
        "vless://{TEST_UUID_A}@203.0.113.10:443?security=tls&sni=edge.example.com#ok-node\n\
         https://sub.example.com/feed.yaml\n"
    );
    let err_mixed = parse_node_uris(&mixed, &BootstrapDnsChoice::IpOnlyZeroBootstrap).unwrap_err();
    assert_eq!(err_mixed, ImportError::SubscriptionUnsupportedIn07);
    assert_eq!(err_mixed.code(), E_SUBSCRIPTION_UNSUPPORTED_IN_0_7);
}

// ---------------------------------------------------------------------------
// 3. vless:// & trojan:// Offline Import -> Preview -> Commit -> Rollback
// ---------------------------------------------------------------------------

#[test]
fn vless_and_trojan_uri_preview_commit_and_rollback_lifecycle() {
    let dir = private_temp_support_dir();
    let clock = Arc::new(VirtualClock::from_secs(1_000));
    let mut previews = PreviewStore::new(Arc::clone(&clock) as Arc<dyn cfc_gateway::clock::Clock>);
    let config_store = ManagedConfigStore::new(dir.path());

    // Batch 1: Tier 1 IP-literal VLESS Reality + Trojan gRPC.
    let uris_v1 = format!(
        "# comment line\n\
         vless://{TEST_UUID_A}@203.0.113.10:443?encryption=none&security=reality&sni=edge.example.com&fp=chrome&type=tcp&flow=xtls-rprx-vision&pbk={TEST_REALITY_PBK}&sid={TEST_REALITY_SID}#reality-ip-1\n\
         trojan://{TEST_TROJAN_PW}@198.51.100.20:443?security=tls&sni=grpc.example.com&type=grpc&serviceName=tunService&fp=firefox&alpn=h2,http/1.1#trojan-grpc-1\n"
    );

    let import_v1 = parse_node_uris(&uris_v1, &BootstrapDnsChoice::IpOnlyZeroBootstrap).unwrap();
    assert_eq!(import_v1.source_kind, ImportSourceKind::NodeUris);
    assert_eq!(import_v1.bootstrap_dns_policy, "ip_only_zero_bootstrap_dns");
    assert_eq!(
        import_v1.bootstrap_nameservers,
        vec!["tcp://127.0.0.1:1".to_string()]
    );
    assert_eq!(import_v1.diagnostics.accepted_proxies.len(), 2);
    assert!(!import_v1.diagnostics.requires_bootstrap_dns);

    let preview_v1 = previews.insert(import_v1).unwrap();
    assert_eq!(preview_v1.ttl_secs, PREVIEW_TTL_SECS);
    assert_eq!(preview_v1.proxies.len(), 2);
    assert_eq!(preview_v1.proxies[0].protocol, "vless");
    assert!(preview_v1.proxies[0].has_reality);
    assert_eq!(preview_v1.proxies[1].protocol, "trojan");

    // Redacted summary & Debug output MUST NEVER leak uuid, password, or reality secrets.
    let summary_json = serde_json::to_string(&preview_v1).unwrap();
    for secret in [TEST_UUID_A, TEST_TROJAN_PW, TEST_REALITY_PBK, TEST_REALITY_SID] {
        assert!(
            !summary_json.contains(secret),
            "secret {secret:?} leaked into RedactedPreviewSummary JSON"
        );
    }

    // Wrong digest rejected without consuming token.
    assert_eq!(
        previews
            .consume(&preview_v1.preview_token, &"0".repeat(64))
            .unwrap_err(),
        ImportError::DigestMismatch
    );
    assert_eq!(previews.active_count(), 1);

    // Consume with exact token + digest, then verify one-time token cannot be reused.
    let consumed_v1 = previews
        .consume(&preview_v1.preview_token, &preview_v1.config_digest_v2)
        .unwrap();
    assert_eq!(previews.active_count(), 0);
    assert_eq!(
        previews
            .consume(&preview_v1.preview_token, &preview_v1.config_digest_v2)
            .unwrap_err(),
        ImportError::PreviewExpired
    );

    let cfg_v1 = consumed_v1.parse_config_value().unwrap();
    assert_eq!(
        managed_config_digest_v2(&cfg_v1).unwrap(),
        preview_v1.config_digest_v2
    );

    let snap_meta1 = config_store
        .commit_sanitized_config(&cfg_v1, Some(1_700_000_010))
        .unwrap();
    assert_eq!(snap_meta1.digest_v2, preview_v1.config_digest_v2);
    assert_eq!(snap_meta1.node_count, 2);
    assert_eq!(
        snap_meta1.bootstrap_policy,
        BootstrapPolicy::IpOnlyZeroBootstrapDns
    );

    // Active file must be 0o600 regular file; rollback is not available yet.
    let active_meta = fs::symlink_metadata(dir.path().join(MANAGED_CONFIG_ACTIVE_FILE)).unwrap();
    assert_eq!(active_meta.mode() & 0o777, 0o600);
    assert!(!config_store.status().unwrap().rollback_available);

    // Batch 2: Domain-based VLESS WS + Trojan WS -> Tier 1 fails closed, Tier 2 succeeds.
    let uris_v2 = format!(
        "vless://{TEST_UUID_B}@ws.example.com:443?security=tls&type=ws&path=/tunnel&host=ws.example.com&sni=ws.example.com#vless-ws-2\n\
         trojan://{TEST_TROJAN_PW}@tr.example.com:8443?security=tls&type=ws&path=/tr&host=tr.example.com&sni=tr.example.com#trojan-ws-2\n"
    );
    let err_tier1 = parse_node_uris(&uris_v2, &BootstrapDnsChoice::IpOnlyZeroBootstrap).unwrap_err();
    assert!(matches!(err_tier1, ImportError::DnsBootstrapRequired { .. }));
    assert_eq!(err_tier1.code(), "E_DNS_BOOTSTRAP_REQUIRED");

    let tier2 = BootstrapDnsChoice::explicit(["https://1.1.1.1/dns-query", "tls://9.9.9.9:853"]);
    let import_v2 = parse_node_uris(&uris_v2, &tier2).unwrap();
    assert_eq!(import_v2.bootstrap_dns_policy, "explicit_bootstrap_dns");
    assert!(import_v2.diagnostics.requires_bootstrap_dns);

    let preview_v2 = previews.insert(import_v2).unwrap();
    let consumed_v2 = previews
        .consume(&preview_v2.preview_token, &preview_v2.config_digest_v2)
        .unwrap();
    let cfg_v2 = consumed_v2.parse_config_value().unwrap();

    let snap_meta2 = config_store
        .commit_sanitized_config(&cfg_v2, Some(1_700_000_020))
        .unwrap();
    assert_eq!(snap_meta2.digest_v2, preview_v2.config_digest_v2);
    assert_eq!(
        snap_meta2.bootstrap_policy,
        BootstrapPolicy::ExplicitBootstrapDns
    );

    let status_after_v2 = config_store.status().unwrap();
    assert!(status_after_v2.rollback_available);
    assert_eq!(status_after_v2.active.as_ref().unwrap(), &snap_meta2);
    assert_eq!(status_after_v2.previous.as_ref().unwrap(), &snap_meta1);

    // Mismatched optimistic concurrency preconditions MUST fail closed without swapping.
    assert!(matches!(
        config_store.rollback(Some("wrong-snap-id"), None),
        Err(MihomoError::SnapshotIdMismatch { .. })
    ));
    assert_eq!(
        config_store.rollback(None, Some(&"f".repeat(64))).unwrap_err(),
        MihomoError::DigestMismatch
    );
    assert_eq!(
        config_store.load_active().unwrap().unwrap().metadata(),
        &snap_meta2
    );

    // Valid rollback atomically restores v1 as active and v2 as previous!
    let rolled_back = config_store
        .rollback(Some(&snap_meta1.snapshot_id), Some(&snap_meta1.digest_v2))
        .unwrap();
    assert_eq!(rolled_back.metadata(), &snap_meta1);
    assert_eq!(
        config_store.load_active().unwrap().unwrap().metadata(),
        &snap_meta1
    );
    assert_eq!(
        config_store.load_previous().unwrap().unwrap().metadata(),
        &snap_meta2
    );

    // Rolling back again swaps back to v2 cleanly.
    let rolled_forward = config_store
        .rollback(Some(&snap_meta2.snapshot_id), Some(&snap_meta2.digest_v2))
        .unwrap();
    assert_eq!(rolled_forward.metadata(), &snap_meta2);
    assert_eq!(
        config_store.load_active().unwrap().unwrap().metadata(),
        &snap_meta2
    );
    assert_eq!(
        config_store.load_previous().unwrap().unwrap().metadata(),
        &snap_meta1
    );

    // Tampered previous snapshot fails closed on load/rollback.
    let prev_path = dir.path().join(MANAGED_CONFIG_PREVIOUS_FILE);
    let mut prev_json: Value = serde_json::from_slice(&fs::read(&prev_path).unwrap()).unwrap();
    prev_json["config"]["proxies"][0]["port"] = json!(8443);
    write_raw_file(
        dir.path(),
        MANAGED_CONFIG_PREVIOUS_FILE,
        &serde_json::to_vec(&prev_json).unwrap(),
        0o600,
    );
    assert!(matches!(
        config_store.rollback(None, None),
        Err(MihomoError::CorruptSnapshot {
            file: MANAGED_CONFIG_PREVIOUS_FILE,
            ..
        })
    ));
}

#[test]
fn preview_store_enforces_max_2_eviction_and_120s_monotonic_ttl() {
    let clock = Arc::new(VirtualClock::from_secs(500));
    let mut store = PreviewStore::new(Arc::clone(&clock) as Arc<dyn cfc_gateway::clock::Clock>);

    let make_import = |label: &str, port: u16| {
        let uri = format!(
            "vless://{TEST_UUID_A}@203.0.113.10:{port}?security=tls&sni=edge.example.com#{label}\n"
        );
        parse_node_uris(&uri, &BootstrapDnsChoice::IpOnlyZeroBootstrap).unwrap()
    };

    let p1 = store.insert(make_import("n1", 443)).unwrap();
    clock.advance_secs(10);
    let p2 = store.insert(make_import("n2", 8443)).unwrap();
    assert_eq!(store.len(), MAX_PENDING_PREVIEWS);

    // Inserting a 3rd preview evicts the oldest (p1).
    clock.advance_secs(10);
    let p3 = store.insert(make_import("n3", 9443)).unwrap();
    assert_eq!(store.len(), MAX_PENDING_PREVIEWS);
    assert_eq!(
        store
            .consume(&p1.preview_token, &p1.config_digest_v2)
            .unwrap_err(),
        ImportError::PreviewExpired
    );

    // At t = 500 + 10 + 119 = 629 (< p2 expiry at 630), p2 is still valid.
    clock.set_secs(500 + 10 + PREVIEW_TTL_SECS - 1);
    assert!(store
        .consume(&p2.preview_token, &p2.config_digest_v2)
        .is_ok());

    // At t = 500 + 20 + 120 = 640 (== p3 expiry), p3 expires strictly fail-closed.
    clock.set_secs(500 + 20 + PREVIEW_TTL_SECS);
    assert_eq!(
        store
            .consume(&p3.preview_token, &p3.config_digest_v2)
            .unwrap_err(),
        ImportError::PreviewExpired
    );
    assert_eq!(store.active_count(), 0);
}

// ---------------------------------------------------------------------------
// 4. V1 -> V2 4-State Fail-Closed Migration & Built-In Pin Isolation
// ---------------------------------------------------------------------------

#[test]
fn v1_to_v2_four_state_migration_corrupt_v2_never_falls_back_and_builtin_isolated() {
    let dir = private_temp_support_dir();
    let pin_store = PinStore::new(dir.path());

    let yaml_cfg = format!(
        r#"proxies:
  - name: node-a
    type: vless
    server: 203.0.113.10
    port: 443
    uuid: {TEST_UUID_A}
    tls: true
    network: tcp
    servername: edge.example.com
    client-fingerprint: chrome
    udp: false
    reality-opts:
      short-id: {TEST_REALITY_SID}
      public-key: {TEST_REALITY_PBK}
  - name: node-b
    type: trojan
    server: 198.51.100.20
    port: 443
    password: {TEST_TROJAN_PW}
    sni: grpc.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: tunService
"#
    );
    let cand = ExternalFailoverCandidate::from_yaml_bytes(
        yaml_cfg.as_bytes(),
        "Protected",
        "AutoPool",
        "https://www.gstatic.com/generate_204",
        &["node-a", "node-b"],
    )
    .unwrap();
    let expected_v1 = v1_compat_digest(&cand).unwrap();
    let expected_v2 = cand.validate_and_digest_v2().unwrap();

    // Built-in pin enrolled upfront to prove complete isolation across every external state.
    let builtin_digest = "a".repeat(64);
    pin_store.write_managed_pin(&builtin_digest).unwrap();

    // --- State 4: Neither fallback-v2.sha256 nor fallback-v1.sha256 exists -> Unenrolled ---
    assert_eq!(
        migrate_or_read_external_pin(dir.path(), Some(&cand)).unwrap(),
        ExternalPinState::Unenrolled
    );
    assert_eq!(pin_store.read_managed_pin().unwrap(), Some(builtin_digest.clone()));

    // --- State 3 (mismatch / missing candidate): V1 exists, but mismatch -> fails closed ---
    write_raw_file(
        dir.path(),
        EXTERNAL_PIN_V1_FILE,
        format!("{expected_v1}\n").as_bytes(),
        0o600,
    );
    assert_eq!(
        migrate_or_read_external_pin(dir.path(), None).unwrap_err(),
        MihomoError::MigrationCandidateRequired
    );
    let tampered_yaml = yaml_cfg.replace("203.0.113.10", "203.0.113.99");
    let tampered_cand = ExternalFailoverCandidate::from_yaml_bytes(
        tampered_yaml.as_bytes(),
        "Protected",
        "AutoPool",
        "https://www.gstatic.com/generate_204",
        &["node-a", "node-b"],
    )
    .unwrap();
    assert_eq!(
        migrate_or_read_external_pin(dir.path(), Some(&tampered_cand)).unwrap_err(),
        MihomoError::V1MigrationMismatch
    );
    assert!(!dir.path().join(EXTERNAL_PIN_V2_FILE).exists());

    // --- State 3 (valid match): upgrades atomically to 68-byte 0o600 fallback-v2.sha256 ---
    let migrated = migrate_or_read_external_pin(dir.path(), Some(&cand)).unwrap();
    assert_eq!(
        migrated,
        ExternalPinState::MigratedFromV1 {
            digest_v2: expected_v2.clone(),
            matched_v1: expected_v1.clone(),
        }
    );
    let v2_path = dir.path().join(EXTERNAL_PIN_V2_FILE);
    let v2_meta = fs::symlink_metadata(&v2_path).unwrap();
    assert_eq!(v2_meta.mode() & 0o777, 0o600);
    assert_eq!(v2_meta.size(), PIN_V2_BYTE_LEN as u64);
    assert_eq!(
        fs::read_to_string(&v2_path).unwrap(),
        format!("v2:{expected_v2}\n")
    );

    // --- State 1: Valid V2 exists -> returns ValidV2 and NEVER reads V1 (even if V1 is corrupt) ---
    write_raw_file(dir.path(), EXTERNAL_PIN_V1_FILE, b"corrupt-v1-content", 0o644);
    assert_eq!(
        migrate_or_read_external_pin(dir.path(), None).unwrap(),
        ExternalPinState::ValidV2 {
            digest_v2: expected_v2.clone(),
        }
    );
    // Built-in mode never reads external V2 or V1 pins.
    assert_eq!(
        pin_store.read_v2_pin(ProxyMode::BuiltinAppOnly).unwrap(),
        Some(builtin_digest.clone())
    );
    assert_eq!(
        pin_store.read_v2_pin(ProxyMode::ExternalTun).unwrap(),
        Some(expected_v2.clone())
    );

    // --- State 2: Corrupt V2 NEVER falls back to valid matching V1 ---
    write_raw_file(
        dir.path(),
        EXTERNAL_PIN_V1_FILE,
        format!("{expected_v1}\n").as_bytes(),
        0o600,
    );

    // 2a: Insecure permissions (0o644)
    fs::set_permissions(&v2_path, Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        migrate_or_read_external_pin(dir.path(), Some(&cand)),
        Err(MihomoError::CorruptPinFile {
            file: EXTERNAL_PIN_V2_FILE,
            ..
        })
    ));

    // 2b: Truncated content (67 bytes)
    write_raw_file(
        dir.path(),
        EXTERNAL_PIN_V2_FILE,
        format!("v2:{expected_v2}").as_bytes(),
        0o600,
    );
    assert!(matches!(
        migrate_or_read_external_pin(dir.path(), Some(&cand)),
        Err(MihomoError::CorruptPinFile {
            file: EXTERNAL_PIN_V2_FILE,
            ..
        })
    ));

    // 2c: Symlink at fallback-v2.sha256 -> O_NOFOLLOW fails closed, never falls back to V1
    let real_v2 = dir.path().join("real-v2.sha256");
    write_raw_file(
        dir.path(),
        "real-v2.sha256",
        format!("v2:{expected_v2}\n").as_bytes(),
        0o600,
    );
    fs::remove_file(&v2_path).unwrap();
    symlink(&real_v2, &v2_path).unwrap();
    assert!(matches!(
        migrate_or_read_external_pin(dir.path(), Some(&cand)),
        Err(MihomoError::CorruptPinFile {
            file: EXTERNAL_PIN_V2_FILE,
            ..
        })
    ));

    // 2d: FIFO at fallback-v2.sha256 -> O_NONBLOCK + S_ISREG fails closed without hanging
    fs::remove_file(&v2_path).unwrap();
    let status = Command::new("/usr/bin/mkfifo")
        .arg(&v2_path)
        .status()
        .expect("run /usr/bin/mkfifo");
    assert!(status.success());
    fs::set_permissions(&v2_path, Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        migrate_or_read_external_pin(dir.path(), Some(&cand)),
        Err(MihomoError::CorruptPinFile {
            file: EXTERNAL_PIN_V2_FILE,
            ..
        })
    ));

    // Clean up FIFO and verify built-in pin was untouched and revocation stays isolated.
    fs::remove_file(&v2_path).unwrap();
    assert_eq!(
        pin_store.read_managed_pin().unwrap(),
        Some(builtin_digest.clone())
    );

    // Revoking external pin removes legacy V1 too so V1 cannot silently resurrect,
    // while leaving `managed-fallback-v2.sha256` intact.
    assert!(pin_store.revoke_pin(ProxyMode::ExternalTun).unwrap());
    assert!(!dir.path().join(EXTERNAL_PIN_V1_FILE).exists());
    assert!(!dir.path().join(EXTERNAL_PIN_V2_FILE).exists());
    assert!(dir.path().join(MANAGED_PIN_V2_FILE).exists());
    assert_eq!(pin_store.read_managed_pin().unwrap(), Some(builtin_digest));

    // Revoking built-in pin removes only `managed-fallback-v2.sha256`.
    assert!(pin_store.revoke_pin(ProxyMode::BuiltinAppOnly).unwrap());
    assert!(!dir.path().join(MANAGED_PIN_V2_FILE).exists());
}

// ---------------------------------------------------------------------------
// 5. Config Digest V2 Canonicalization & Local/Verge Importer Guarantees
// ---------------------------------------------------------------------------

#[test]
fn config_digest_v2_recursively_sorts_nested_keys_and_preserves_array_order() {
    let node_a1 = json!({
        "name": "n1",
        "type": "vless",
        "server": "203.0.113.10",
        "port": 443,
        "reality-opts": {
            "short-id": TEST_REALITY_SID,
            "public-key": TEST_REALITY_PBK
        }
    });
    let node_a2 = json!({
        "port": 443,
        "reality-opts": {
            "public-key": TEST_REALITY_PBK,
            "short-id": TEST_REALITY_SID
        },
        "server": "203.0.113.10",
        "type": "vless",
        "name": "n1"
    });
    assert_eq!(
        canonical_json_bytes(&node_a1).unwrap(),
        canonical_json_bytes(&node_a2).unwrap()
    );
    assert_eq!(
        node_digest_v2(&node_a1).unwrap(),
        node_digest_v2(&node_a2).unwrap()
    );

    // Array order (e.g., fallback member priority) MUST flip group_digest_v2.
    let node_b = json!({
        "name": "n2",
        "type": "trojan",
        "server": "198.51.100.20",
        "port": 443,
        "password": TEST_TROJAN_PW
    });
    let g_ab = json!({"name": "Auto", "type": "fallback", "proxies": ["n1", "n2"]});
    let g_ba = json!({"name": "Auto", "type": "fallback", "proxies": ["n2", "n1"]});
    assert_ne!(
        group_digest_v2(&g_ab, &[node_a1.clone(), node_b.clone()]).unwrap(),
        group_digest_v2(&g_ba, &[node_a1, node_b]).unwrap()
    );

    // Verge one-shot import strips dangerous top-level fields (`tun`, `rules`, `external-controller`).
    let verge_yaml = format!(
        r#"mixed-port: 7893
allow-lan: true
external-controller: 127.0.0.1:9090
tun:
  enable: true
  auto-route: true
rules:
  - MATCH,DIRECT
proxies:
  - name: edge-1
    type: vless
    server: 203.0.113.10
    port: 443
    uuid: {TEST_UUID_A}
    tls: true
    udp: true
    servername: edge.example.com
proxy-groups:
  - name: Entry
    type: select
    proxies:
      - edge-1
      - DIRECT
"#
    );
    let verge_import =
        parse_verge_one_shot_import(verge_yaml.as_bytes(), &BootstrapDnsChoice::IpOnlyZeroBootstrap)
            .unwrap();
    assert_eq!(verge_import.source_kind, ImportSourceKind::VergeOneShot);
    assert!(verge_import
        .diagnostics
        .stripped_fields
        .iter()
        .any(|f| f == "tun"));
    assert!(verge_import
        .diagnostics
        .stripped_fields
        .iter()
        .any(|f| f == "rules"));
    assert_eq!(verge_import.sanitized_config["tun"]["enable"], json!(false));
    assert_eq!(verge_import.sanitized_config["rules"], json!([]));
    assert_eq!(
        verge_import.sanitized_config["proxies"][0]["udp"],
        json!(false)
    );
    assert_eq!(verge_import.diagnostics.rejected_groups.len(), 1);
    assert_eq!(
        verge_import.diagnostics.rejected_groups[0].name.as_deref(),
        Some("Entry")
    );
    assert_eq!(
        verge_import.sanitized_config["proxy-groups"][0]["proxies"],
        json!(["edge-1"])
    );
}

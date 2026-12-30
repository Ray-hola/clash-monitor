use super::*;
use crate::mihomo::{v1_compat_digest, EXTERNAL_PIN_V1_FILE};
use std::os::unix::fs::PermissionsExt;
use tokio::io::AsyncReadExt;
use tokio::net::UnixListener;

#[tokio::test]
async fn restores_only_private_selector_with_shared_downstream_fallback() {
    exercise("shared_pool").await;
    exercise("legacy").await;
}

#[tokio::test]
async fn transient_controller_read_timeout_retries_without_repeating_write() {
    exercise("timeout").await;
}

#[tokio::test]
async fn provider_group_remains_read_only_and_cannot_satisfy_an_existing_pin() {
    exercise("unregistered_provider").await;
    exercise("replaced_provider").await;
}

#[tokio::test]
async fn unsafe_or_stale_recovery_never_changes_selection() {
    for case in [
        "shared_selector",
        "dialer",
        "pool_dialer",
        "invalid_leaf",
        "config_rewritten",
        "manual",
        "rule",
        "pin_drift",
        "legacy_drift",
        "changed_during_check",
        "disabled_tun",
        "no_pin",
        "unconfirmed",
    ] {
        exercise(case).await;
    }
}

#[tokio::test]
async fn shared_pool_automatic_never_probes_delay() {
    exercise_delay_probe(false).await;
}

#[tokio::test]
async fn private_pool_automatic_probes_leaf_delay_without_writing_selector() {
    exercise_delay_probe(true).await;
}

async fn exercise(case: &'static str) {
    let temp = TempDir::new_in("/private/tmp").unwrap();
    let mut cfg = ServiceConfig::for_tests(temp.path()).unwrap();
    let sock = temp.path().join("test.sock");
    cfg.external_controller_socket = Some(sock.clone());
    let file = temp.path().join("config.yaml");
    let yaml = format!("{SAMPLE_YAML_V1}\nlisteners:\n  - {{type: mixed, listen: 127.0.0.1, port: 7893, proxy: Claude}}\n");
    fs::write(&file, &yaml).unwrap();
    cfg.external_config_path = Some(file.clone());
    let yaml_for_server = yaml.clone();
    let cfg_file_for_server = file.clone();
    let candidate = ExternalFailoverCandidate::from_yaml_bytes(
        yaml.as_bytes(),
        "Claude",
        "AutoPool",
        "https://www.gstatic.com/generate_204",
        &["Tokyo-01", "Osaka-02"],
    )
    .unwrap();
    let store = PinStore::new(&cfg.support_dir);
    let pin = candidate.validate_and_digest_v2().unwrap();
    if matches!(case, "legacy" | "legacy_drift") {
        fs::create_dir_all(&cfg.support_dir).unwrap();
        fs::set_permissions(&cfg.support_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = cfg.support_dir.join(EXTERNAL_PIN_V1_FILE);
        fs::write(
            &path,
            format!("{}\n", v1_compat_digest(&candidate).unwrap()),
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    } else if !matches!(case, "no_pin" | "unregistered_provider") {
        store.write_v2_pin(ProxyMode::ExternalTun, &pin).unwrap();
    }
    let listener = UnixListener::bind(sock).unwrap();
    let writes = Arc::new(Mutex::new(Vec::new()));
    let recorded = writes.clone();
    let force_fixed = Arc::new(AtomicBool::new(false));
    let revert = force_fixed.clone();
    let server = tokio::spawn(async move {
        let provider = matches!(case, "unregistered_provider" | "replaced_provider");
        let mut selected = if provider { "AutoPool" } else { "Osaka-02" };
        let mut samples = 0;
        while let Ok((stream, _)) = listener.accept().await {
            let mut io = BufReader::new(stream);
            let mut line = String::new();
            io.read_line(&mut line).await.unwrap();
            let request = line.trim().to_string();
            let mut length = 0;
            loop {
                line.clear();
                if io.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse::<usize>().unwrap();
                }
            }
            let mut body = vec![0; length];
            io.read_exact(&mut body).await.unwrap();
            let reply = if request.starts_with("GET /configs ") {
                json!({"mode": if case=="rule" {"rule"} else {"global"},
                       "tun":{"enable":case!="disabled_tun","auto-route":true,"device":"utun4"}})
            } else if request.starts_with("GET /proxies ") {
                samples += 1;
                if case == "timeout" && samples == 1 {
                    tokio::time::sleep(Duration::from_millis(680)).await;
                    continue;
                }
                if revert.load(Ordering::Acquire) {
                    selected = "Osaka-02";
                }
                if case == "config_rewritten" {
                    let rewritten = format!("{yaml_for_server}# rewritten mid-check {samples}\n");
                    fs::write(&cfg_file_for_server, rewritten).unwrap();
                }
                let shared = case=="shared_selector" || (case=="changed_during_check" && samples>1);
                let mut graph = json!({
                    "GLOBAL":{"type":"Selector","now":if shared {"Claude"} else {"AutoPool"},"all":["Claude","AutoPool"]},
                    "Claude":{"type":"Selector","now":selected,"all":["AutoPool","Tokyo-01","Osaka-02"]},
                    "AutoPool":{"type":"Fallback","now":if case=="invalid_leaf" {"DIRECT"} else {"Tokyo-01"},"all":["Tokyo-01","Osaka-02"],
                                "testUrl": if matches!(case, "pin_drift"|"legacy_drift") {""} else {"https://www.gstatic.com/generate_204"}},
                    "Tokyo-01":{"type":"Vless"}, "Osaka-02":{"type":"Trojan"}
                });
                if case=="dialer" { graph["other"] = json!({"type":"Vless","dialer-proxy":"Claude"}); }
                if case=="pool_dialer" { graph["other"] = json!({"type":"Vless","dialer-proxy":"AutoPool"}); }
                if provider { graph["Tokyo-01"]["provider-name"] = json!("external"); }
                json!({"proxies":graph})
            } else {
                recorded.lock().unwrap().push((request,serde_json::from_slice::<Value>(&body).unwrap_or_default()));
                if case!="unconfirmed" { selected="AutoPool"; }
                json!({})
            }.to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{reply}",
                reply.len()
            );
            io.write_all(response.as_bytes()).await.unwrap();
        }
    });
    let service = GatewayService::start(cfg).await.unwrap();
    let backend = service.backend();
    if case == "manual" {
        backend.set_manual_blocked(true).unwrap();
    }
    let refresh = || {
        backend.step_policy_event(Event::AuditSample {
            ok: true,
            checked: ns_to_secs_f64(backend.clock.now_ns()),
            count: 1,
            recheck_ps: false,
            reason: None,
            channel_closed: false,
            santa_ok: None,
        });
        backend.step_policy_event(Event::TunUpdate {
            ok: true,
            device: "utun4".to_string(),
            reason: "fixture".into(),
            managed_epoch: None,
        });
    };
    for i in 0..3 {
        refresh();
        poll_external_route_once(backend).await;
        assert_eq!(backend.gate.phase(), FencePhase::Blocked, "{case}");
        if i == 0 && case == "timeout" {
            assert_eq!(
                writes.lock().unwrap().len(),
                1,
                "retry within the first observation"
            );
        }
    }
    let restored = matches!(case, "shared_pool" | "legacy" | "timeout");
    let expected = if restored || case == "unconfirmed" {
        vec![(
            "PUT /proxies/Claude HTTP/1.1".to_string(),
            json!({"name":"AutoPool"}),
        )]
    } else {
        vec![]
    };
    assert_eq!(*writes.lock().unwrap(), expected, "{case}");
    assert_eq!(
        backend.state.read().unwrap().active_route_key.is_some(),
        restored || case == "unregistered_provider",
        "{case}"
    );
    if restored {
        assert_eq!(
            store.read_v2_pin(ProxyMode::ExternalTun).unwrap(),
            Some(pin)
        );
        assert!(backend
            .state
            .read()
            .unwrap()
            .route_view
            .as_ref()
            .unwrap()
            .automatic());
        // The graph can change again between the periodic poll and a new socket.
        let key = backend.state.read().unwrap().active_route_key.clone();
        force_fixed.store(true, Ordering::Release);
        assert!(matches!(
            external_route::admission(backend, key).await,
            AdmissionVerdict::Rejected { .. }
        ));
        assert_eq!(writes.lock().unwrap().len(), 1);
    } else if case == "legacy_drift" {
        assert!(store.read_v2_pin(ProxyMode::ExternalTun).unwrap().is_none());
    } else if case == "config_rewritten" {
        assert_eq!(
            backend.state.read().unwrap().route_note,
            "复查期间配置重写，暂不切换"
        );
    } else if case == "unconfirmed" {
        assert_eq!(
            backend.state.read().unwrap().route_note,
            "自动切换组恢复未确认"
        );
    }
    service.shutdown().await.unwrap();
    server.abort();
}

async fn exercise_delay_probe(isolated_global: bool) {
    let temp = TempDir::new_in("/private/tmp").unwrap();
    let mut cfg = ServiceConfig::for_tests(temp.path()).unwrap();
    let sock = temp.path().join("test.sock");
    cfg.external_controller_socket = Some(sock.clone());
    let file = temp.path().join("config.yaml");
    let yaml = format!("{SAMPLE_YAML_V1}\nlisteners:\n  - {{type: mixed, listen: 127.0.0.1, port: 7893, proxy: Claude}}\n");
    fs::write(&file, &yaml).unwrap();
    cfg.external_config_path = Some(file);
    let candidate = ExternalFailoverCandidate::from_yaml_bytes(
        yaml.as_bytes(),
        "Claude",
        "AutoPool",
        "https://www.gstatic.com/generate_204",
        &["Tokyo-01", "Osaka-02"],
    )
    .unwrap();
    let store = PinStore::new(&cfg.support_dir);
    let pin = candidate.validate_and_digest_v2().unwrap();
    store.write_v2_pin(ProxyMode::ExternalTun, &pin).unwrap();

    let listener = UnixListener::bind(sock).unwrap();
    let delay_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
    let put_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
    let delays = delay_reqs.clone();
    let puts = put_reqs.clone();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut io = BufReader::new(stream);
            let mut line = String::new();
            io.read_line(&mut line).await.unwrap();
            let request = line.trim().to_string();
            let mut length = 0;
            loop {
                line.clear();
                if io.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse::<usize>().unwrap();
                }
            }
            let mut body = vec![0; length];
            io.read_exact(&mut body).await.unwrap();
            let reply = if request.starts_with("GET /configs ") {
                json!({"mode":"global","tun":{"enable":true,"auto-route":true,"device":"utun4"}})
            } else if request.starts_with("GET /proxies ") {
                json!({"proxies":{
                    "GLOBAL":{"type":"Selector","now":if isolated_global {"Tokyo-01"} else {"AutoPool"},"all":["Claude","AutoPool","Tokyo-01"]},
                    "Claude":{"type":"Selector","now":"AutoPool","all":["AutoPool","Tokyo-01","Osaka-02"]},
                    "AutoPool":{"type":"Fallback","now":"Tokyo-01","all":["Tokyo-01","Osaka-02"],"testUrl":"https://www.gstatic.com/generate_204"},
                    "Tokyo-01":{"type":"Vless"},
                    "Osaka-02":{"type":"Trojan"}
                }})
            } else if request.starts_with("GET /proxies/") && request.contains("/delay?") {
                delays.lock().unwrap().push(request);
                json!({"delay":123})
            } else {
                puts.lock().unwrap().push(request);
                json!({})
            }
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{reply}",
                reply.len()
            );
            io.write_all(response.as_bytes()).await.unwrap();
        }
    });

    let service = GatewayService::start(cfg).await.unwrap();
    let backend = service.backend();
    backend.step_policy_event(Event::AuditSample {
        ok: true,
        checked: ns_to_secs_f64(backend.clock.now_ns()),
        count: 1,
        recheck_ps: false,
        reason: None,
        channel_closed: false,
        santa_ok: None,
    });
    backend.step_policy_event(Event::TunUpdate {
        ok: true,
        device: "utun4".to_string(),
        reason: "fixture".into(),
        managed_epoch: None,
    });
    poll_external_route_once(backend).await;
    external_route::recheck_external_pool_on_transport_failure(backend).await;

    assert!(put_reqs.lock().unwrap().is_empty(), "never PUT selector on automatic pool");
    if isolated_global {
        let seen = delay_reqs.lock().unwrap();
        assert_eq!(seen.len(), 1, "expected 1 leaf delay probe: {seen:?}");
        assert!(seen[0].starts_with("GET /proxies/Tokyo-01/delay?"), "{seen:?}");
        assert_eq!(
            backend.state.read().unwrap().route_note,
            "可信节点测速有响应，等待出口和 HTTPS 复核"
        );
    } else {
        assert!(
            delay_reqs.lock().unwrap().is_empty(),
            "shared GLOBAL -> AutoPool must never probe leaf delays"
        );
        assert_eq!(
            backend.state.read().unwrap().route_note,
            FAILOVER_UNSHARED_NOTE
        );
    }
    service.shutdown().await.unwrap();
    server.abort();
}

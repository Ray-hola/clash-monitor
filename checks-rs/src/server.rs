use crate::{gateway, net};
use serde_json::{json, Map, Value};
use std::{collections::HashMap, io::Write, os::unix::fs::OpenOptionsExt, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    sync::{mpsc, Notify, RwLock, Semaphore},
    task::JoinSet,
};

const TARGETS: &str = include_str!("../../Sources/ChecksWeb/targets.json");
const CACHE_KEYS: [&str; 3] = ["cfc-checks-page", "cfc-checks-theme", "cfc-checks-results"];
const CACHE_LIMIT: usize = 1048576;
pub(crate) const DNS_KEYS: [&str; 4] = ["dns-fastly", "dns-surfshark", "dns-v4", "dns-v6"];
fn emit(value: Value) {
    println!("{value}");
}
fn reply(id: &str, mut value: Value) -> Value {
    value["event"] = json!("reply");
    value["id"] = json!(id);
    value
}
fn paused() -> Value {
    json!({"ok":false,"paused":true,"error":"网关未就绪或检测已暂停"})
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn cache_valid(value: &Value) -> bool {
    value.as_object().is_some_and(|map| {
        map.iter()
            .all(|(key, value)| CACHE_KEYS.contains(&key.as_str()) && value.is_string())
    }) && value.to_string().len() <= CACHE_LIMIT
}
fn cache_load() -> Value {
    let value = (|| {
        let path = net::support().ok()?.join("checks-state.json");
        if std::fs::metadata(&path).ok()?.len() > CACHE_LIMIT as u64 {
            return None;
        }
        serde_json::from_slice::<Value>(&std::fs::read(path).ok()?).ok()
    })()
    .unwrap_or(json!({}));
    if cache_valid(&value) {
        value
    } else {
        json!({})
    }
}
fn cache_write(value: &Value) -> net::Result<()> {
    if !cache_valid(value) {
        return Err("检测偏好格式无效".into());
    }
    let folder = net::support()?;
    std::fs::create_dir_all(&folder).map_err(|_| "无法保存检测偏好")?;
    let path = folder.join(format!(".checks-state-{}.tmp", std::process::id()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| "无法创建检测偏好")?;
        file.write_all(value.to_string().as_bytes())
            .map_err(|_| "无法写入检测偏好")?;
        file.sync_all().map_err(|_| "无法保存检测偏好")?;
        std::fs::rename(&path, folder.join("checks-state.json")).map_err(|_| "无法更新检测偏好")
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(path);
    }
    Ok(result?)
}
pub(crate) fn probe_url(key: &str) -> net::Result<(String, bool)> {
    let targets: Vec<Value> = serde_json::from_str(TARGETS).map_err(|_| "检测地址目录无效")?;
    if let Some(target) = targets.iter().find(|t| t["id"] == key) {
        return Ok((target["url"].as_str().ok_or("检测地址缺失")?.into(), false));
    }
    match key {
        "claude-com" => return Ok(("https://claude.com/cdn-cgi/trace".into(), true)),
        "claude-ai" => return Ok(("https://claude.ai/cdn-cgi/trace".into(), true)),
        _ => (),
    }
    // OS randomness; no external service or direct DNS request from the page.
    let mut bytes = [0u8; 12];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut bytes))
        .map_err(|_| "无法生成检测标识")?;
    // BrowserLeaks' public DNS page uses this restricted 12-character
    // alphabet. A generic 16-digit hex prefix can fail before HTTP.
    let label = if matches!(key, "dns-v4" | "dns-v6") {
        const ALPHABET: &[u8] = b"abcdefghijkmnopqrstuvwyz0123456789";
        bytes
            .iter()
            .map(|&b| ALPHABET[b as usize % ALPHABET.len()] as char)
            .collect::<String>()
    } else {
        format!(
            "{:016x}",
            u64::from_ne_bytes(bytes[..8].try_into().unwrap())
        )
    };
    let suffix = match key {
        "dns-surfshark" => "ipv4.surfsharkdns.com/",
        "dns-fastly" => "u.fastly-analytics.com/debug_resolver",
        "dns-v4" => "dns4.browserleaks.net/",
        "dns-v6" => "dns6.browserleaks.net/",
        _ => return Err("不允许的检测地址".into()),
    };
    Ok((format!("https://{label}.{suffix}"), true))
}
fn resolve_probe_target(
    command: &Value,
    app_port: u16,
    parent: Option<&gateway::State>,
) -> net::Result<(u16, Option<net::ProxyAuth>)> {
    let cmd_auth = net::ProxyAuth::from_json(&command["proxy_auth"])?;
    let cmd_internal = net::parse_internal_port(&command["internal_port"], app_port)?;
    let auth = cmd_auth.or_else(|| parent.and_then(|s| s.proxy_auth.clone()));
    let internal = cmd_internal.or_else(|| parent.and_then(|s| s.internal_port));
    if internal.is_some() && auth.is_none() {
        return Err("内部代理端口需要认证凭据".into());
    }
    Ok((internal.unwrap_or(app_port), auth))
}
pub async fn run(fixed: u16) {
    let (tx, mut rx) = mpsc::channel(2);
    let shared: gateway::Shared = Arc::new(RwLock::new(None));
    let wake = Arc::new(Notify::new());
    let monitor = tokio::spawn(gateway::observe(fixed, tx, shared.clone(), wake.clone()));
    let (commands, mut input) = mpsc::channel(8);
    let stdin = tokio::spawn(async move {
        let mut reader = BufReader::new(tokio::io::stdin());
        loop {
            let mut line = Vec::new();
            let read = (&mut reader)
                .take(1048577)
                .read_until(b'\n', &mut line)
                .await;
            if !matches!(read, Ok(n) if n > 0) || line.len() > 1048576 {
                break;
            }
            if commands.send(line).await.is_err() {
                break;
            }
        }
    });
    let mut jobs = JoinSet::new();
    let mut ids: HashMap<String, u64> = HashMap::new();
    let pool = Arc::new(Semaphore::new(9));
    let mut ready = false;
    let mut port = 0;
    let mut epoch = 0u64;
    let mut cache = cache_load();
    let mut pooled_client: Option<(u16, Option<net::ProxyAuth>, reqwest::Client)> = None;
    let mut dns_client: Option<(u16, Option<net::ProxyAuth>, reqwest::Client)> = None;
    let mut status =
        json!({"event":"status","ready":false,"port":0,"reason":"等待受保护网关","backend":"rust"});
    loop {
        tokio::select! {
            value = rx.recv() => {
                let Some(value) = value else {break};
                let value=gateway::constrain_status(value,shared.read().await.as_ref());
                let new_port = value["port"].as_u64().unwrap_or(0) as u16;
                let new_ready = value["ready"] == true;
                if !new_ready || new_port != port {
                    epoch += 1; jobs.abort_all();
                    for (id,_) in ids.drain() {emit(reply(&id, paused()));}
                }
                ready = new_ready; port = new_port; status = value;
                emit(status.clone());
            }
            line = input.recv() => {
                let Some(line) = line else {break};
                let Ok(command) = serde_json::from_slice::<Value>(&line) else {continue};
                if command["op"]=="gateway" {
                    if let Ok(state)=gateway::State::parse(&command) {
                        if !state.ready {
                            epoch+=1;jobs.abort_all();
                            for (id,_) in ids.drain(){emit(reply(&id,paused()));}
                            ready=false;status=state.blocked_status();emit(status.clone());
                        }
                        let (changed, auth_changed) = {
                            let guard = shared.read().await;
                            let changed = guard.as_ref().is_none_or(|old| {
                                old.ready != state.ready
                                    || old.port != state.port
                                    || old.internal_port != state.internal_port
                                    || old.proxy_auth != state.proxy_auth
                                    || old.reason != state.reason
                            });
                            let auth_changed = guard.as_ref().is_some_and(|old| {
                                old.internal_port != state.internal_port
                                    || old.proxy_auth != state.proxy_auth
                            });
                            (changed, auth_changed)
                        };
                        if auth_changed {
                            pooled_client = None;
                            dns_client = None;
                        }
                        *shared.write().await=Some(state);
                        if changed {wake.notify_one();}
                    }
                    continue;
                }
                let id = command["id"].as_str().unwrap_or("");
                if !valid_id(id) {continue;}
                match command["op"].as_str().unwrap_or("") {
                    "init" => {emit(reply(id,json!({"ok":true,"targets":serde_json::from_str::<Value>(TARGETS).unwrap(),"cache":cache,"backend":"rust"})));emit(status.clone());}
                    "cache" => {
                        let entries = &command["entries"];
                        if cache_valid(entries) {
                            let mut updated = cache.as_object().cloned().unwrap_or(Map::new());
                            updated.extend(entries.as_object().unwrap().clone());
                            let value = Value::Object(updated);
                            let ok = cache_write(&value).is_ok();
                            if ok {cache = value;}
                            emit(reply(id,json!({"ok":ok})));
                        } else {emit(reply(id,json!({"ok":false,"error":"检测偏好格式无效"})));}
                    }
                    "cancel" => {
                        epoch += 1; jobs.abort_all();
                        for (id,_) in ids.drain() {emit(reply(&id, paused()));}
                        emit(reply(id,json!({"ok":true})));
                    }
                    "probe" => {
                        let parent_state = shared.read().await.clone();
                        let parent_current = parent_state
                            .as_ref()
                            .is_some_and(|state| state.current() && state.ready && state.port == port);
                        if !ready || !parent_current || ids.len() >= 32 || ids.contains_key(id) {emit(reply(id,paused()));continue;}
                        let Ok((target_port, probe_auth)) = resolve_probe_target(&command, port, parent_state.as_ref()) else {emit(reply(id,paused()));continue};
                        let key = command["key"].as_str().unwrap_or("");
                        let Ok((url,body)) = probe_url(key) else {emit(reply(id,json!({"ok":false,"error":"不允许的检测地址"})));continue};
                        let resolver = DNS_KEYS.contains(&key);
                        let pool_slot = if resolver { &mut dns_client } else { &mut pooled_client };
                        if pool_slot.as_ref().is_none_or(|(cached_port, cached_auth, _)| *cached_port != target_port || cached_auth != &probe_auth) {
                            let build = if resolver { net::resolver_client_with_auth } else { net::client_for_auth };
                            let Ok(client)=build(target_port, probe_auth.as_ref()) else {emit(reply(id,paused()));continue};
                            *pool_slot=Some((target_port, probe_auth, client));
                        }
                        let client=pool_slot.as_ref().unwrap().2.clone();
                        let id = id.to_owned(); ids.insert(id.clone(), epoch);
                        let semaphore = pool.clone();
                        jobs.spawn(async move {
                            let _permit = semaphore.acquire_owned().await.unwrap();
                            (id, epoch, net::probe(&client, &url, body).await)
                        });
                    }
                    _ => emit(reply(id,json!({"ok":false,"error":"无效检测请求"}))),
                }
            }
            Some(result) = jobs.join_next(), if !jobs.is_empty() => {
                if let Ok((id,generation,value)) = result {
                    if generation == epoch && ids.remove(&id).is_some() {emit(reply(&id,if ready {value} else {paused()}));}
                }
            }
        }
    }
    jobs.abort_all();
    monitor.abort();
    stdin.abort();
    while jobs.join_next().await.is_some() {}
    let _ = monitor.await;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_probe_names_match_each_providers_format() {
        for key in DNS_KEYS {
            let (url, read_body) = probe_url(key).unwrap();
            assert!(read_body);
            let (label, suffix) = url
                .strip_prefix("https://")
                .unwrap()
                .split_once('.')
                .unwrap();
            if matches!(key, "dns-v4" | "dns-v6") {
                assert_eq!(label.len(), 12);
                assert!(label
                    .bytes()
                    .all(|b| b"abcdefghijkmnopqrstuvwyz0123456789".contains(&b)));
                assert_eq!(
                    suffix,
                    if key == "dns-v4" {
                        "dns4.browserleaks.net/"
                    } else {
                        "dns6.browserleaks.net/"
                    }
                );
            } else {
                assert_eq!(label.len(), 16);
                assert!(label.bytes().all(|b| b.is_ascii_hexdigit()));
            }
            assert_ne!(url, probe_url(key).unwrap().0);
        }
    }
    #[test]
    fn only_bundled_https_targets_are_allowed() {
        let values: Vec<Value> = serde_json::from_str(TARGETS).unwrap();
        assert_eq!(values.len(), 48);
        for v in values {
            let (url, body) = probe_url(v["id"].as_str().unwrap()).unwrap();
            assert!(url.starts_with("https://"));
            assert!(!body);
        }
        for key in [
            "https://elsewhere.invalid/",
            "file:///etc/passwd",
            "../secret",
            "http://127.0.0.1:7893",
        ] {
            assert!(probe_url(key).is_err());
        }
        assert_ne!(
            probe_url("dns-surfshark").unwrap(),
            probe_url("dns-surfshark").unwrap()
        );
    }
    #[test]
    fn cache_accepts_only_own_keys_and_bounded_string_values() {
        assert!(cache_valid(&json!({"cfc-checks-page":"coffee"})));
        assert!(!cache_valid(&json!({"other-profile":"x"})));
        assert!(!cache_valid(&json!({"cfc-checks-results":{}})));
        assert!(!cache_valid(
            &json!({"cfc-checks-results":"x".repeat(CACHE_LIMIT)})
        ));
        assert!(valid_id("q_123-4"));
        assert!(!valid_id("../file"));
        assert!(!valid_id(&"q".repeat(65)));
    }

    #[test]
    fn probe_target_inherits_parent_internal_port_and_auth_and_fails_closed() {
        let legacy_parent = gateway::State::parse(&json!({
            "port": 55065, "ready": true, "firewall": true,
            "manual": false, "tun": true, "vpn": true, "reason": "ok"
        }))
        .unwrap();
        assert_eq!(
            resolve_probe_target(&json!({"op":"probe","key":"claude-ai"}), 55065, Some(&legacy_parent)).unwrap(),
            (55065, None)
        );

        let v07_parent = gateway::State::parse(&json!({
            "port": 55065, "internal_port": 55123,
            "proxy_auth": {"user": "checks", "pass": "tok-1"},
            "ready": true, "firewall": true,
            "manual": false, "tun": true, "vpn": true, "reason": "ok"
        }))
        .unwrap();
        assert_eq!(
            resolve_probe_target(&json!({"op":"probe","key":"claude-ai"}), 55065, Some(&v07_parent)).unwrap(),
            (55123, Some(net::ProxyAuth::new("checks", "tok-1").unwrap()))
        );

        assert!(resolve_probe_target(
            &json!({"op":"probe","internal_port":55124}),
            55065,
            Some(&legacy_parent)
        )
        .is_err());
    }
}

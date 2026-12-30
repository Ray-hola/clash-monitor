use crate::net::{self, Result};
use serde_json::{json, Value};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{net::lookup_host, task::JoinSet, time::timeout};

const PROXY_KEYS: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];
pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
pub fn failure(reason: &str) -> Value {
    json!({"ok":false,"checks":[],"exit":{},"reason":reason,"checked_at":now(),"backend":"rust"})
}
pub fn proxy_ok(value: &Value, port: u16) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let expected = format!("http://127.0.0.1:{port}");
    PROXY_KEYS
        .iter()
        .all(|key| value[key].as_str() == Some(expected.as_str()))
        && ["NO_PROXY", "no_proxy"].iter().all(|key| value[key] == "")
        && object.keys().all(|key| {
            !key.to_lowercase().ends_with("_proxy")
                || PROXY_KEYS.contains(&key.as_str())
                || matches!(key.as_str(), "NO_PROXY" | "no_proxy")
        })
}
fn global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 192 && b == 0))
}
pub fn global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => global_v4(ip),
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return global_v4(v4);
            }
            let bytes = ip.octets();
            bytes[0] & 0xe0 == 0x20 && bytes[..4] != [0x20, 0x01, 0x0d, 0xb8]
        }
    }
}
pub fn exit_result(data: &Value, source: &str) -> Result<Value> {
    if !data.is_object()
        || data
            .get("error")
            .is_some_and(|e| !e.is_null() && e != false)
    {
        return Err("出口查询无效".into());
    }
    let ip: IpAddr = data["ip"]
        .as_str()
        .ok_or("缺少出口 IP")?
        .parse()
        .map_err(|_| "出口 IP 无效")?;
    if !global(ip) {
        return Err("出口不是公网地址".into());
    }
    let country = data["country"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("出口国家未知")?;
    let lower = country.to_lowercase();
    if matches!(lower.as_str(), "unknown" | "n/a" | "none" | "null" | "--") {
        return Err("出口国家未知".into());
    }
    let domestic = matches!(lower.as_str(), "cn" | "chn")
        || lower.contains("china")
        || lower.contains("中国")
        || data["country_code"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("CN"));
    Ok(
        json!({"ok":!domestic,"ip":ip.to_string(),"country":country,"city":data["city"].as_str().unwrap_or(""),"source":source,"mullvad_exit":data["mullvad_exit_ip"]==true}),
    )
}
pub(crate) fn trace_exit(body: &str) -> Result<Value> {
    let mut ip = None;
    let mut country = None;
    for line in body.lines() {
        if let Some(value) = line.strip_prefix("ip=") {
            if ip.replace(value).is_some() {
                return Err("出口 IP 字段重复".into());
            }
        }
        if let Some(value) = line.strip_prefix("loc=") {
            if country.replace(value).is_some() {
                return Err("出口国家字段重复".into());
            }
        }
    }
    let country = country.filter(|value| {
        value.len() == 2 && value.bytes().all(|b| b.is_ascii_uppercase())
            && !matches!(*value, "XX" | "ZZ")
    }).ok_or("出口国家未知")?;
    exit_result(&json!({"ip":ip,"country":country}), "Cloudflare (Claude)")
}

async fn resolve_api() -> Result<Vec<Ipv4Addr>> {
    let values = timeout(
        Duration::from_secs(4),
        lookup_host(("api.anthropic.com", 443)),
    )
    .await
    .map_err(|_| "API DNS 超时")?
    .map_err(|_| "API DNS 查询失败")?;
    let mut addresses = Vec::new();
    for value in values {
        if let IpAddr::V4(ip) = value.ip() {
            if ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
            {
                return Err("API DNS 返回无效地址".into());
            }
            if !addresses.contains(&ip) {
                addresses.push(ip);
            }
        }
    }
    if addresses.is_empty() || addresses.len() > 8 {
        return Err("API DNS 地址为空或数量异常".into());
    }
    Ok(addresses)
}
fn item(key: &str, title: &str, ok: bool, detail: String) -> Value {
    json!({"key":key,"title":title,"ok":ok,"detail":detail})
}
pub fn routes_ok(default: &str, low: &str, high: &str, device: &str) -> bool {
    !default.is_empty() && low == device && high == device
}
async fn check_inner(port: u16, expected: Option<&str>, env: &Value, client: &reqwest::Client, cooldowns: &Value) -> Value {
    let start = Instant::now();
    if !net::gateway_port_allowed(port) || !proxy_ok(env, port) {
        return failure("应用代理配置或网关端口校验失败");
    }
    let device = match net::inspect_tun().await {
        Ok(s) => s,
        Err(reason) => return failure(&reason),
    };
    if expected.is_some_and(|s| s != device) {
        return failure("TUN 设备发生变化，拒绝沿用旧检测");
    }
    if let Err(reason) = net::inspect_external_entry().await {
        return failure(&reason);
    }
    let (mut checks, exit) = combined_checks(local_checks(&device), client, cooldowns).await;
    if exit["state"] == "unsafe" {
        return report(vec![item("exit", "境外公网出口", false, exit_detail(&exit))], exit, &device, start);
    }
    checks.push(item("exit", "境外公网出口", exit["ok"] == true, exit_detail(&exit)));
    let valid = proxy_ok(env, port);
    checks.push(item(
        "proxy",
        "应用代理配置",
        valid,
        if valid {
            "应用仅使用本地网关，NO_PROXY 为空"
        } else {
            "网关代理配置存在未知项、其他出口或绕过项"
        }
        .into(),
    ));
    // Recheck routing after network requests; success from an old TUN is unusable.
    if net::inspect_tun().await.as_deref() != Ok(device.as_str())
        || net::inspect_external_entry().await.is_err()
    {
        if let Some(tun) = checks.iter_mut().find(|s| s["key"] == "tun") {
            tun["ok"] = json!(false);
            tun["detail"] = json!("检测期间 TUN 或专用入口发生变化");
        }
    }
    report(checks, exit, &device, start)
}

async fn local_checks(device: &str) -> Vec<Value> {
    let mut checks = Vec::new();
    let (default, low, high) = tokio::join!(
        net::route("default"),
        net::route("1.1.1.1"),
        net::route("208.67.222.222")
    );
    let route_item = match (default, low, high) {
        (Ok(default), Ok(low), Ok(high)) => item(
            "tun",
            "TUN 与全局路由",
            routes_ok(&default, &low, &high, &device),
            format!("默认 {default}；公网路由抽查 {low} / {high}；期望 {device}"),
        ),
        _ => item(
            "tun",
            "TUN 与全局路由",
            false,
            "系统路由检查超时或无有效结果".into(),
        ),
    };
    checks.push(route_item);
    let addresses = resolve_api().await;
    let mut api_ok = false;
    let mut api_detail = "没有可校验的 API 地址".to_owned();
    match addresses {
        Ok(addresses) => {
            checks.push(item(
                "dns",
                "Anthropic DNS",
                true,
                addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
            let mut tasks = JoinSet::new();
            for ip in addresses {
                tasks.spawn(async move { net::route(&ip.to_string()).await });
            }
            let mut interfaces = Vec::new();
            let mut error = false;
            while let Some(result) = tasks.join_next().await {
                match result {
                    Ok(Ok(value)) => interfaces.push(value),
                    _ => error = true,
                }
            }
            api_ok = !error && !interfaces.is_empty() && interfaces.iter().all(|s| s == device);
            api_detail = format!("解析地址路由：{}；期望 {device}", interfaces.join(", "));
        }
        Err(_) => checks.push(item(
            "dns",
            "Anthropic DNS",
            false,
            "API DNS 查询失败或结果无效".into(),
        )),
    }
    checks.push(item("api_route", "Anthropic API 路由", api_ok, api_detail));
    checks
}

fn report(checks: Vec<Value>, exit: Value, device: &str, start: Instant) -> Value {
    let ok = checks.len() == 5 && checks.iter().all(|s| s["ok"] == true);
    let failed = checks
        .iter()
        .filter(|s| s["ok"] != true)
        .filter_map(|s| s["title"].as_str())
        .collect::<Vec<_>>()
        .join("、");
    let title = if device == net::APP_SCOPE {
        "应用保护必检"
    } else {
        "VPN 必检"
    };
    json!({"ok":ok,"checks":checks,"exit":exit,"duration_ms":start.elapsed().as_millis(),"checked_at":now(),"reason":if ok {format!("{title} 5/5 通过")} else {format!("{title}未通过：{failed}")},"backend":"rust","device":device,
        "retryable": !ok && checks.iter().filter(|s| s["ok"] != true).all(|s| s["key"] == "exit") && exit["state"] == "unavailable"})
}

async fn scoped_dns(client: &reqwest::Client) -> bool {
    let mut queries = JoinSet::new();
    for url in [
        "https://dns.google/resolve?name=api.anthropic.com&type=A",
        "https://cloudflare-dns.com/dns-query?name=api.anthropic.com&type=A",
    ] {
        let request = client.get(url).header("accept", "application/dns-json");
        queries.spawn(async move {
            let Ok((200, body)) = net::text_response(request, 16384).await else {
                return false;
            };
            public_dns_answer(&body)
        });
    }
    while let Some(result) = queries.join_next().await {
        if matches!(result, Ok(true)) {
            return true;
        }
    }
    false
}

fn public_dns_answer(body: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return false;
    };
    value["Status"] == 0
        && value["Answer"].as_array().is_some_and(|answers| {
            answers.iter().any(|answer| {
                answer["type"] == 1
                    && answer["data"]
                        .as_str()
                        .and_then(|addr| addr.parse::<Ipv4Addr>().ok())
                        .is_some_and(global_v4)
            })
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopedMode {
    LegacyManaged,
    AuthenticatedManaged,
    CmCore,
}

async fn scoped_check(
    port: u16,
    env: &Value,
    client: &reqwest::Client,
    cooldowns: &Value,
    scoped_mode: ScopedMode,
) -> Value {
    let start = Instant::now();
    if !net::gateway_port_allowed(port) || !proxy_ok(env, port) {
        return failure("应用代理配置或网关端口校验失败");
    }
    // 0.7.0 built-in managed mode authenticates `127.0.0.1:17893` with per-session
    // 256-bit Layer-2 credentials issued by root `cm-helper` (`work/core.sock` is
    // root-only), and 0.7.0 pure-Rust `cm-core` mode verifies directly through
    // `http://127.0.0.1:<app_port>` without Clash Verge or Mihomo `:17893`.
    // Legacy 0.6.2 (no `proxy_auth` and active `/var/run/clash-chromium-<uid>`)
    // continues to enforce local `control.sock` + `listeners.json` verification.
    let legacy_inspect = scoped_mode == ScopedMode::LegacyManaged;
    if legacy_inspect {
        if net::inspect_protection().await.as_deref() != Ok(net::APP_SCOPE) {
            return failure("无法确认应用防火墙与 GLOBAL 代理");
        }
        if let Err(reason) = net::inspect_entry().await {
            return failure(&reason);
        }
    }
    let (network_checks, exit) = combined_checks(scoped_network(client), client, cooldowns).await;
    if exit["state"] == "unsafe" {
        return report(vec![item("exit", "境外公网出口", false, exit_detail(&exit))], exit, net::APP_SCOPE, start);
    }
    let scope = if legacy_inspect {
        net::inspect_protection().await.as_deref() == Ok(net::APP_SCOPE)
            && net::inspect_entry().await.is_ok()
    } else {
        true
    };
    let scope_detail = if !scope {
        "检测期间入口或防火墙状态发生变化"
    } else {
        match scoped_mode {
            ScopedMode::LegacyManaged => "专用入口与应用范围已确认",
            ScopedMode::AuthenticatedManaged => "应用防火墙与内置受控代理已认证",
            ScopedMode::CmCore => "应用防火墙与自研 cm-core 代理已就绪",
        }
    };
    let checks = vec![
        item(
            "scope",
            "应用防火墙与 GLOBAL",
            scope,
            scope_detail.into(),
        ),
        network_checks[0].clone(),
        network_checks[1].clone(),
        item(
            "exit",
            "境外公网出口",
            exit["ok"] == true,
            exit_detail(&exit),
        ),
        item(
            "proxy",
            "应用代理配置",
            true,
            "应用绑定本地网关，NO_PROXY 为空".into(),
        ),
    ];
    report(checks, exit, net::APP_SCOPE, start)
}
// Stop waiting as soon as explicit unsafe evidence or a failed local check arrives.
async fn combined_checks<F>(local: F, client: &reqwest::Client, cooldowns: &Value) -> (Vec<Value>, Value)
where F: std::future::Future<Output=Vec<Value>> {
    tokio::pin!(local);
    let exit = crate::exit::query(client, cooldowns);
    tokio::pin!(exit);
    tokio::select! {
        checks = &mut local => {
            if checks.iter().any(|item| item["ok"] != true) { (checks, json!({})) }
            else { (checks, exit.await) }
        },
        result = &mut exit => {
            if result["state"] == "unsafe" { (Vec::new(), result) }
            else { (local.await, result) }
        }
    }
}

async fn scoped_network(client: &reqwest::Client) -> Vec<Value> {
    let (dns, api) = tokio::join!(scoped_dns(client), net::text(client, "https://api.anthropic.com/", 16384));
    let api = api.is_ok_and(|(status, _)| (200..500).contains(&status));
    vec![item("dns", "代理内 DNS", dns, if dns { "通过代理执行加密 DNS 验证" } else { "代理内的 DNS 查询未通过" }.into()),
         item("api_route", "Anthropic HTTPS", api, if api { "已通过专用代理验证目标 TLS" } else { "目标 TLS 或 HTTPS 请求失败" }.into())]
}

fn exit_detail(exit: &Value) -> String {
    if exit["ok"] == true {
        format!("{} · {} · {}", exit["ip"].as_str().unwrap_or(""),
                exit["country"].as_str().unwrap_or(""), exit["city"].as_str().unwrap_or(""))
    } else {
        exit["reason"].as_str().unwrap_or("出口查询结果无效").into()
    }
}

async fn check_with_client(
    port: u16,
    expected: Option<&str>,
    env: &Value,
    client: &reqwest::Client,
    cooldowns: &Value,
    scoped_mode: ScopedMode,
) -> Value {
    let task = async {
        if expected == Some(net::APP_SCOPE) {
            scoped_check(port, env, client, cooldowns, scoped_mode).await
        } else {
            check_inner(port, expected, env, client, cooldowns).await
        }
    };
    match timeout(Duration::from_secs(12), task).await {
        Ok(report) => report,
        Err(_) => failure("VPN 整轮检查超时（12 秒），无法确认本地必检状态，保持阻断"),
    }
}

pub fn parse_request_auth(
    input: &Value,
    app_port: u16,
) -> Result<(Option<u16>, Option<net::ProxyAuth>)> {
    let cm_core = match input.get("cm_core") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(v)) => *v,
        Some(_) => return Err("无效 cm_core 参数".into()),
    };
    let proxy_auth = net::ProxyAuth::from_json(&input["proxy_auth"])?;
    let internal_port = net::parse_internal_port(&input["internal_port"], app_port)?;
    if cm_core {
        if !net::gateway_port_allowed(app_port) {
            return Err("无效应用网关端口".into());
        }
        if internal_port.is_some() || proxy_auth.is_some() {
            return Err("cm_core 模式不允许附带内部端口或代理认证凭据".into());
        }
        return Ok((Some(app_port), None));
    }
    if internal_port.is_some() && proxy_auth.is_none() {
        return Err("内部代理端口需要认证凭据".into());
    }
    Ok((internal_port, proxy_auth))
}

fn vpn_client(port: u16, managed: bool, auth: Option<&net::ProxyAuth>) -> Result<reqwest::Client> {
    if managed {
        net::client_with_auth(port, 6, 10, auth)
    } else {
        net::client_with_auth(port, 4, 8, auth)
    }
}

fn resolve_target_and_mode(
    port: u16,
    expected: Option<&str>,
    internal_port: Option<u16>,
    auth: Option<&net::ProxyAuth>,
) -> Result<(u16, ScopedMode)> {
    let managed = expected == Some(net::APP_SCOPE);
    let explicit_cm_core = managed && internal_port == Some(port) && auth.is_none();
    if let Some(ip) = internal_port {
        if !net::gateway_port_allowed(ip) || (!explicit_cm_core && (ip == port || auth.is_none())) {
            return Err("无效内部网关端口或缺少代理认证凭据".into());
        }
    }
    if managed {
        if auth.is_some() {
            Ok((
                internal_port.unwrap_or(net::MANAGED_UPSTREAM),
                ScopedMode::AuthenticatedManaged,
            ))
        } else if explicit_cm_core || net::managed_root().is_none() {
            if !net::gateway_port_allowed(port) {
                return Err("应用代理配置或网关端口校验失败".into());
            }
            Ok((port, ScopedMode::CmCore))
        } else {
            Ok((net::MANAGED_UPSTREAM, ScopedMode::LegacyManaged))
        }
    } else {
        Ok((
            internal_port.unwrap_or(net::UPSTREAM),
            ScopedMode::LegacyManaged,
        ))
    }
}

pub async fn check(port: u16, expected: Option<&str>, env: &Value) -> Value {
    check_with_options(port, expected, env, None, None).await
}

pub async fn check_with_options(
    port: u16,
    expected: Option<&str>,
    env: &Value,
    internal_port: Option<u16>,
    auth: Option<&net::ProxyAuth>,
) -> Value {
    let managed = expected == Some(net::APP_SCOPE);
    let (target, scoped_mode) = match resolve_target_and_mode(port, expected, internal_port, auth) {
        Ok(pair) => pair,
        Err(reason) => return failure(&reason),
    };
    match vpn_client(target, managed, auth) {
        Ok(client) => check_with_client(port, expected, env, &client, &Value::Null, scoped_mode).await,
        Err(reason) => failure(&reason),
    }
}

pub async fn run(port: u16, expected: Option<&str>) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    if !net::gateway_port_allowed(port) || expected.is_none() { return Err("无效检测入口".into()); }
    let managed = expected == Some(net::APP_SCOPE);
    let (default_upstream, _) = resolve_target_and_mode(port, expected, None, None)?;
    let mut client_port = default_upstream;
    let mut client_auth: Option<net::ProxyAuth> = None;
    let mut client = vpn_client(default_upstream, managed, None)?;
    let mut reader = BufReader::new(tokio::io::stdin());
    let mut output = tokio::io::stdout();
    loop {
        let mut bytes = Vec::new();
        let count = (&mut reader).take(8193).read_until(b'\n', &mut bytes).await.map_err(|_| "检测指令读取失败")?;
        if count == 0 { return Ok(()); }
        if bytes.len() > 8192 || !bytes.ends_with(b"\n") { return Err("检测指令过长或不完整".into()); }
        let input: Value = serde_json::from_slice(&bytes).map_err(|_| "检测指令无效")?;
        let (internal_port, proxy_auth) = parse_request_auth(&input, port)?;
        let (target_port, scoped_mode) =
            resolve_target_and_mode(port, expected, internal_port, proxy_auth.as_ref())?;
        if input["retry_exit"] == true || target_port != client_port || proxy_auth != client_auth {
            // Retry with fresh sockets, or rebuild when target port / credentials change.
            client = vpn_client(target_port, managed, proxy_auth.as_ref())?;
            client_port = target_port;
            client_auth = proxy_auth;
        }
        let report = check_with_client(
            port,
            expected,
            &input["proxy_env"],
            &client,
            &input["exit_cooldowns"],
            scoped_mode,
        )
        .await;
        output.write_all(format!("{report}\n").as_bytes()).await.map_err(|_| "检测输出已关闭")?;
        output.flush().await.map_err(|_| "检测输出已关闭")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_fallback_requires_public_ip_and_known_country() {
        assert_eq!(trace_exit("ip=1.1.1.1\nloc=US\n").unwrap()["ok"], true);
        assert_eq!(trace_exit("ip=1.1.1.1\nloc=CN\n").unwrap()["ok"], false);
        for body in ["ip=127.0.0.1\nloc=US", "ip=1.1.1.1", "loc=US",
            "ip=1.1.1.1\nloc=XX", "ip=1.1.1.1\nloc=ZZ", "ip=1.1.1.1\nloc=unknown",
            "ip=1.1.1.1\nloc=US\nloc=CN", "ip=1.1.1.1\nip=8.8.8.8\nloc=US"] {
            assert!(trace_exit(body).is_err(), "{body}");
        }
    }

    #[test]
    fn application_dns_requires_a_public_answer() {
        assert!(public_dns_answer(
            r#"{"Status":0,"Answer":[{"type":1,"data":"1.1.1.1"}]}"#
        ));
        assert!(!public_dns_answer(
            r#"{"Status":0,"Answer":[{"type":1,"data":"192.168.1.1"}]}"#
        ));
        assert!(!public_dns_answer(r#"{"Status":3,"Answer":[]}"#));
    }
    fn env(port: u16) -> Value {
        let mut map = serde_json::Map::new();
        for key in PROXY_KEYS {
            map.insert(key.into(), json!(format!("http://127.0.0.1:{port}")));
        }
        map.insert("NO_PROXY".into(), json!(""));
        map.insert("no_proxy".into(), json!(""));
        Value::Object(map)
    }
    #[test]
    fn proxy_is_exact_and_never_inherits_bypass() {
        let mut e = env(55065);
        assert!(proxy_ok(&e, 55065));
        e["NO_PROXY"] = json!("*");
        assert!(!proxy_ok(&e, 55065));
        e = env(55065);
        e["Https_PrOxY"] = json!("http://elsewhere:80");
        assert!(!proxy_ok(&e, 55065));
        assert!(!proxy_ok(&json!({}), 55065));
    }
    #[test]
    fn country_unknown_is_failure_and_non_mullvad_is_allowed() {
        assert_eq!(
            exit_result(
                &json!({"ip":"8.8.8.8","country":"US","mullvad_exit_ip":false}),
                "test"
            )
            .unwrap()["ok"],
            true
        );
        assert_eq!(
            exit_result(&json!({"ip":"8.8.8.8","country":"China"}), "test").unwrap()["ok"],
            false
        );
        for data in [
            json!({}),
            json!({"ip":"127.0.0.1","country":"US"}),
            json!({"ip":"8.8.8.8","country":"unknown"}),
        ] {
            assert!(exit_result(&data, "test").is_err());
        }
    }
    #[test]
    fn no_private_or_reserved_exit() {
        for ip in [
            "127.0.0.1",
            "198.18.0.43",
            "100.64.0.1",
            "192.168.1.1",
            "::1",
            "2001:db8::1",
            "fc00::1",
        ] {
            assert!(!global(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "198.29.102.179", "2606:4700:4700::1111"] {
            assert!(global(ip.parse().unwrap()));
        }
    }
    #[test]
    fn split_clash_default_is_valid_but_other_api_routes_are_not() {
        assert!(routes_ok("en0", "utun4", "utun4", "utun4"));
        assert!(!routes_ok("en0", "utun4", "en0", "utun4"));
        assert!(!routes_ok("", "utun4", "utun4", "utun4"));
    }

    #[test]
    fn request_auth_parser_supports_legacy_and_authenticated_sessions() {
        assert_eq!(
            parse_request_auth(&json!({"proxy_env": {}}), 55065).unwrap(),
            (None, None)
        );
        let auth = net::ProxyAuth::new("layer2-user", "layer2-pass").unwrap();
        assert_eq!(
            parse_request_auth(
                &json!({"proxy_auth": {"user": "layer2-user", "pass": "layer2-pass"}}),
                55065
            )
            .unwrap(),
            (None, Some(auth.clone()))
        );
        assert_eq!(
            parse_request_auth(
                &json!({"internal_port": 55123, "proxy_auth": {"user": "layer2-user", "pass": "layer2-pass"}}),
                55065
            )
            .unwrap(),
            (Some(55123), Some(auth))
        );
        for bad in [
            json!({"internal_port": 55123}),
            json!({"internal_port": 55065, "proxy_auth": {"user": "u", "pass": "p"}}),
            json!({"internal_port": 7893, "proxy_auth": {"user": "u", "pass": "p"}}),
            json!({"internal_port": 17893, "proxy_auth": {"user": "u", "pass": "p"}}),
            json!({"proxy_auth": "raw"}),
        ] {
            assert!(parse_request_auth(&bad, 55065).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn authenticated_managed_scoped_check_still_enforces_proxy_env_and_port() {
        let client = net::client_with_auth(17893, 1, 1, None).unwrap();
        let bad_env = scoped_check(
            55065,
            &json!({}),
            &client,
            &Value::Null,
            ScopedMode::AuthenticatedManaged,
        )
        .await;
        assert_eq!(bad_env["ok"], false);
        let bad_port = scoped_check(
            net::MANAGED_UPSTREAM,
            &env(net::MANAGED_UPSTREAM),
            &client,
            &Value::Null,
            ScopedMode::AuthenticatedManaged,
        )
        .await;
        assert_eq!(bad_port["ok"], false);
    }

    #[test]
    fn request_auth_parser_supports_cm_core_and_rejects_invalid_combinations() {
        assert_eq!(
            parse_request_auth(&json!({"proxy_env": {}, "cm_core": true}), 55065).unwrap(),
            (Some(55065), None)
        );
        assert_eq!(
            resolve_target_and_mode(55065, Some(net::APP_SCOPE), Some(55065), None).unwrap(),
            (55065, ScopedMode::CmCore)
        );
        // cm_core sentinel MUST fail closed on non-app-only devices (external TUN).
        assert!(resolve_target_and_mode(55065, None, Some(55065), None).is_err());
        assert!(resolve_target_and_mode(55065, Some("utun4"), Some(55065), None).is_err());

        for bad in [
            json!({"cm_core": "true"}),
            json!({"cm_core": 1}),
            json!({"cm_core": true, "proxy_auth": {"user": "u", "pass": "p"}}),
            json!({"cm_core": true, "internal_port": 55123}),
        ] {
            assert!(parse_request_auth(&bad, 55065).is_err(), "{bad}");
        }
        assert!(parse_request_auth(&json!({"cm_core": true}), net::UPSTREAM).is_err());
        assert!(parse_request_auth(&json!({"cm_core": true}), net::MANAGED_UPSTREAM).is_err());
    }

    #[tokio::test]
    async fn cm_core_app_only_routes_directly_to_app_port_without_clash_verge_or_mihomo() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_clone.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });

        let report = check_with_options(port, Some(net::APP_SCOPE), &env(port), Some(port), None).await;
        server.abort();

        // Must have routed CONNECT probes directly to 127.0.0.1:<port> without failing
        // on missing verge-mihomo.sock / clash-verge.yaml / :7893 / :17893!
        assert!(
            hits.load(Ordering::SeqCst) >= 1,
            "cm-core app-only must connect directly to 127.0.0.1:{port}; report={report}"
        );
        assert_eq!(report["device"], net::APP_SCOPE);
        assert_eq!(report["backend"], "rust");
        let checks = report["checks"].as_array().expect("5 checks");
        assert_eq!(checks.len(), 5);
        assert_eq!(checks[0]["key"], "scope");
        assert_eq!(checks[0]["ok"], true);
        assert_eq!(checks[4]["key"], "proxy");
        assert_eq!(checks[4]["ok"], true);
    }
}
